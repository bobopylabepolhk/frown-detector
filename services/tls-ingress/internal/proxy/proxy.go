package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"frown-detector/tls-ingress/internal/asn"
	"frown-detector/tls-ingress/internal/config"
	"frown-detector/tls-ingress/internal/http2fp"
	"frown-detector/tls-ingress/internal/ja4"
	"frown-detector/tls-ingress/internal/signer"
	"frown-detector/tls-ingress/internal/tcpinfo"
	"frown-detector/tls-ingress/internal/verifiedbot"
)

const (
	// maxConcurrentHandshakes bounds in-flight ClientHello peeks + TLS handshakes.
	maxConcurrentHandshakes = 1024
)

type connMetaKey struct{}

// ConnMeta carries transport telemetry gathered at TCP accept and TLS handshake time.
type ConnMeta struct {
	RemoteIP   net.IP
	TCP        tcpinfo.Metrics
	ClientInfo *ja4.ClientHelloInfo
	JA4        string
	JA4Error   string
	ECHOffered bool
	H2Akamai   string
	H2Sniffer  *http2fp.ConnectionSniffer
	TLSState   *tls.ConnectionState
	TLSRTTUS   uint32
	HasTLSRTT  bool
}

// Server wraps the TLS-terminating collector ingress HTTP server and reverse proxy.
type Server struct {
	cfg         *config.Config
	logger      *slog.Logger
	classifier  asn.Classifier
	verifiedBot *verifiedbot.Verifier
	signer      *signer.Signer
	httpServer  *http.Server
	h2Server    *http.Server
	proxy       *httputil.ReverseProxy

	h2Once     sync.Once
	h2Listener *chanListener
	metaByConn sync.Map // map[net.Conn]*ConnMeta
}

// NewServer constructs a configured ingress Server.
func NewServer(cfg *config.Config, classifier asn.Classifier, logger *slog.Logger) *Server {
	if classifier == nil {
		classifier = asn.NewLocalClassifier(nil)
	}
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		cfg:        cfg,
		logger:     logger,
		classifier: classifier,
		verifiedBot: verifiedbot.New(verifiedbot.Options{
			EnableFCrDNS:  cfg.VerifiedBotEnableFCrDNS,
			FCrDNSTimeout: cfg.VerifiedBotFCrDNSTimeout,
			CacheHMACKey:  []byte(cfg.DailyIPSalt),
		}),
		signer: signer.New(cfg.InternalEdgeHMACKey, cfg.DailyIPSalt, cfg.TenantPepper, cfg.PassTransientIP),
	}

	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   cfg.UpstreamTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ResponseHeaderTimeout: cfg.UpstreamTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		// Ensure upstream receives original host and never mutates client encoding unexpectedly.
		ForceAttemptHTTP2: false,
	}

	rp := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Preserve client-supplied first-party CNAME Host header while targeting UPSTREAM_URL.
			originalHost := pr.In.Host
			pr.SetURL(cfg.UpstreamURL)
			pr.Out.Host = originalHost

			// Copy X-Forwarded-Proto accurately; deliberately do NOT set raw client IP
			// in X-Forwarded-For / X-Real-IP to enforce Zero-PII storage discipline.
			proto := "http"
			if pr.In.TLS != nil {
				proto = "https"
			}
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Real-IP")
			stripConnectionXFDHeaders(pr.Out.Header)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// Never log remote IP or raw request headers.
			logger.Error("upstream_proxy_error",
				"method", r.Method,
				"path", sanitizePath(r.URL.Path),
				"host", sanitizeHostForLog(r.Host),
				"error", scrubIPs(err.Error()),
			)
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		},
	}
	s.proxy = rp

	errorLog := log.New(&ipScrubWriter{logger: logger}, "", 0)
	handler := s.buildHandler()
	connCtxFn := func(ctx context.Context, c net.Conn) context.Context {
		if val, ok := s.metaByConn.Load(c); ok {
			return context.WithValue(ctx, connMetaKey{}, val.(*ConnMeta))
		}
		return ctx
	}
	connStateFn := func(c net.Conn, state http.ConnState) {
		if state == http.StateClosed || state == http.StateHijacked {
			s.metaByConn.Delete(c)
		}
	}

	s.httpServer = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ErrorLog:          errorLog,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
		ConnContext:       connCtxFn,
		ConnState:         connStateFn,
	}

	var h2Protos http.Protocols
	h2Protos.SetHTTP1(false)
	h2Protos.SetUnencryptedHTTP2(true)
	s.h2Server = &http.Server{
		Handler:           handler,
		Protocols:         &h2Protos,
		ErrorLog:          errorLog,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		ReadTimeout:       cfg.ReadTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
		ConnContext:       connCtxFn,
		ConnState:         connStateFn,
	}

	return s
}

func (s *Server) ensureH2Listener(addr net.Addr) *chanListener {
	s.h2Once.Do(func() {
		s.h2Listener = newChanListener(addr, &s.metaByConn)
		go func() {
			_ = s.h2Server.Serve(s.h2Listener)
		}()
	})
	return s.h2Listener
}

// SetVerifiedBotVerifier replaces the Layer 0 verified bot/agent verifier used by the server.
func (s *Server) SetVerifiedBotVerifier(v *verifiedbot.Verifier) {
	s.verifiedBot = v
}

// ListenAndServe starts the ingress listener (TLS with ClientHello JA4 peeking and
// explicit NO-ECH policy, or plaintext only when ALLOW_INSECURE_NO_TLS=true).
func (s *Server) ListenAndServe(ctx context.Context) error {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			// Enable Linux IP_RECVTTL / IPV6_RECVHOPLIMIT where supported; no-op elsewhere.
			if err := tcpinfo.ConfigureSocket(network, address, c); err != nil {
				s.logger.Warn("socket_option_unavailable", "network", network, "error", err.Error())
			}
			return nil
		},
	}

	rawLn, err := lc.Listen(ctx, "tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}

	var serveLn net.Listener
	if s.cfg.AllowInsecureNoTLS && s.cfg.TLSCertFile == "" {
		s.logger.Warn("starting_without_tls_insecure_dev_mode", "addr", s.cfg.ListenAddr)
		serveLn = &plainListener{
			Listener: rawLn,
			srv:      s,
		}
	} else {
		cert, err := tls.LoadX509KeyPair(s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
		if err != nil {
			_ = rawLn.Close()
			return err
		}
		// Explicitly enforce NO ECH (EncryptedClientHelloKeys: nil) for RKN/TSPU compatibility.
		tlsCfg := ja4.NewNoECHTLSConfig([]tls.Certificate{cert})
		serveLn = newTLSJA4Listener(rawLn, tlsCfg, s)
	}

	return s.Serve(serveLn)
}

// Serve runs the HTTP server on an already-bound listener (useful for integration tests).
func (s *Server) Serve(ln net.Listener) error {
	err := s.httpServer.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully drains active connections within the configured ShutdownTimeout.
func (s *Server) Shutdown(ctx context.Context) error {
	err1 := s.httpServer.Shutdown(ctx)
	var err2 error
	if s.h2Server != nil {
		err2 = s.h2Server.Shutdown(ctx)
	}
	return errors.Join(err1, err2)
}

// Handler exposes the wrapped http.Handler for direct unit/integration testing.
func (s *Server) Handler() http.Handler {
	return s.httpServer.Handler
}

func (s *Server) buildHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		// Lightweight health endpoints do not proxy upstream and never log IPs.
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","service":"tls-ingress"}`))
			return
		}

		// Always strip client-supplied X-FD-Edge-* and reserved metadata headers immediately,
		// and prevent client Connection headers from stripping ingress-signed X-FD-* headers.
		signer.StripClientEdgeHeaders(r.Header)
		stripConnectionXFDHeaders(r.Header)

		// Enforce allowed first-party CNAME host allowlist when configured.
		if !s.cfg.IsAllowedHost(r.Host) {
			http.Error(w, "host not allowed", http.StatusMisdirectedRequest)
			return
		}

		meta := metaFromRequest(r)
		if r.TLS == nil && meta.TLSState != nil {
			r.TLS = meta.TLSState
		}

		h2Akamai := meta.H2Akamai
		var wireHeaderOrder []string
		if meta.H2Sniffer != nil {
			if fp, _ := meta.H2Sniffer.Fingerprint(); fp != nil {
				if fp.AkamaiString != "" {
					h2Akamai = fp.AkamaiString
				}
				if len(fp.RegularHeaderOrder) > 0 {
					wireHeaderOrder = fp.RegularHeaderOrder
				}
			}
		}

		asnRes := s.classifier.Lookup(meta.RemoteIP)
		ja4h := http2fp.ComputeJA4H(r, wireHeaderOrder)

		var vbRes verifiedbot.Result
		if s.verifiedBot != nil {
			vbRes = s.verifiedBot.Verify(r.Context(), meta.RemoteIP, r.UserAgent())
		}

		sigMeta := signer.Metadata{
			ClientIP:              meta.RemoteIP,
			JA4:                   meta.JA4,
			JA4H:                  ja4h,
			H2:                    h2Akamai,
			TCPTTL:                meta.TCP.TTL,
			HasTCPTTL:             meta.TCP.TTLAvailable,
			TCPRTTUS:              meta.TCP.RTTMicros,
			HasTCPRTTUS:           meta.TCP.Available,
			TLSRTTUS:              meta.TLSRTTUS,
			HasTLSRTTUS:           meta.HasTLSRTT,
			ASN:                   asnRes.ASN,
			ASNType:               string(asnRes.ASNType),
			GeoCC:                 asnRes.GeoCC,
			GeoRegion:             asnRes.GeoRegion,
			VerifiedAgent:         vbRes.Name,
			VerifiedAgentCategory: vbRes.Category,
			VerifiedAgentMethod:   vbRes.Method,
			Timestamp:             time.Now(),
		}

		s.signer.Apply(r.Header, sigMeta)

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		s.proxy.ServeHTTP(rec, r)

		// Zero-raw-IP structured audit log: only truncated IP HMAC prefix, never RemoteAddr/IP.
		ipHMACPrefix := r.Header.Get(signer.HeaderIPHMAC)
		if len(ipHMACPrefix) > 8 {
			ipHMACPrefix = ipHMACPrefix[:8]
		}
		s.logger.Info("ingress_request",
			"method", r.Method,
			"path", sanitizePath(r.URL.Path),
			"host", sanitizeHostForLog(r.Host),
			"proto", r.Proto,
			"status", rec.status,
			"latency_ms", time.Since(start).Milliseconds(),
			"ja4", meta.JA4,
			"ja4h", ja4h,
			"h2", h2Akamai,
			"ech_offered", meta.ECHOffered,
			"asn", asnRes.ASN,
			"asn_type", string(asnRes.ASNType),
			"geo_cc", asnRes.GeoCC,
			"tcp_info_avail", meta.TCP.Available,
			"tls_rtt_us", meta.TLSRTTUS,
			"ip_hmac_prefix", ipHMACPrefix,
			"verified_agent", vbRes.Name,
			"verified_agent_category", vbRes.Category,
			"verified_agent_method", vbRes.Method,
		)
	})
}

func metaFromRequest(r *http.Request) *ConnMeta {
	if v := r.Context().Value(connMetaKey{}); v != nil {
		if m, ok := v.(*ConnMeta); ok {
			return m
		}
	}
	return &ConnMeta{
		RemoteIP: extractIP(r.RemoteAddr),
	}
}

func extractIP(remoteAddr string) net.IP {
	if remoteAddr == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	host = strings.TrimSpace(host)
	if idx := strings.IndexByte(host, '%'); idx != -1 {
		host = host[:idx]
	}
	return net.ParseIP(host)
}

func sanitizeHostForLog(host string) string {
	h := config.NormalizeHost(host)
	if h == "" {
		return ""
	}
	ipPart := h
	if idx := strings.IndexByte(ipPart, '%'); idx != -1 {
		ipPart = ipPart[:idx]
	}
	if net.ParseIP(ipPart) != nil {
		return "[ip-redacted]"
	}
	return h
}

func stripConnectionXFDHeaders(h http.Header) {
	for k, vals := range h {
		if !strings.EqualFold(k, "connection") {
			continue
		}
		var kept []string
		for _, v := range vals {
			for _, tok := range strings.Split(v, ",") {
				t := strings.TrimSpace(tok)
				if t == "" || strings.HasPrefix(strings.ToLower(t), "x-fd-") {
					continue
				}
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(h, k)
		} else {
			h[k] = []string{strings.Join(kept, ", ")}
		}
	}
}

var (
	ipv4LogRe = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b`)
	ipv6LogRe = regexp.MustCompile(`\[[0-9a-fA-F:]+(?:%[a-zA-Z0-9._-]+)?\](?::\d{1,5})?|(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}`)
)

func scrubIPs(s string) string {
	s = ipv6LogRe.ReplaceAllString(s, "[redacted-ip]")
	s = ipv4LogRe.ReplaceAllString(s, "[redacted-ip]")
	return s
}

type ipScrubWriter struct {
	logger *slog.Logger
}

func (w *ipScrubWriter) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(scrubIPs(string(p)))
	if msg != "" && w.logger != nil {
		w.logger.Warn("http_server_error", "msg", msg)
	}
	return len(p), nil
}

func sanitizePath(p string) string {
	// Strip query strings (already excluded by r.URL.Path) and cap length.
	if len(p) > 256 {
		return p[:256]
	}
	return p
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

// plainListener attaches TCP_INFO metadata to plaintext dev connections.
type plainListener struct {
	net.Listener
	srv *Server
}

func (l *plainListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tcpMetrics := tcpinfo.Inspect(c)
	l.srv.metaByConn.Store(c, &ConnMeta{
		RemoteIP: extractIP(c.RemoteAddr().String()),
		TCP:      tcpMetrics,
	})
	return c, nil
}

// tlsJA4Listener peeks TLS ClientHello bytes concurrently, computes JA4 + detects ECH,
// executes Go's native TLS handshake (NO ECH), measures TCP->TLS RTT, and hands the
// real *tls.Conn to http.Server so native HTTP/2 ALPN works seamlessly.
//
// NOTE on raw HTTP/2 frame capture: Go's bundled net/http HTTP/2 server consumes the
// decrypted stream inside *tls.Conn directly. Package internal/http2fp provides the full
// passive frame parser (SETTINGS/WINDOW_UPDATE/PRIORITY/pseudo-headers) and JA4H builder;
// JA4H is computed live on every request here, and H2 Akamai strings populate whenever
// raw preface bytes are provided by an upstream H2 sniffer or test adapter.
type tlsJA4Listener struct {
	inner     net.Listener
	tlsConfig *tls.Config
	srv       *Server
	readyCh   chan net.Conn
	errCh     chan error
	doneCh    chan struct{}
	closeOnce sync.Once
	sem       chan struct{}
}

func newTLSJA4Listener(inner net.Listener, tlsCfg *tls.Config, srv *Server) *tlsJA4Listener {
	l := &tlsJA4Listener{
		inner:     inner,
		tlsConfig: tlsCfg,
		srv:       srv,
		readyCh:   make(chan net.Conn, 128),
		errCh:     make(chan error, 1),
		doneCh:    make(chan struct{}),
		sem:       make(chan struct{}, maxConcurrentHandshakes),
	}
	go l.acceptLoop()
	return l
}

func (l *tlsJA4Listener) acceptLoop() {
	for {
		rawConn, err := l.inner.Accept()
		if err != nil {
			select {
			case <-l.doneCh:
				return
			case l.errCh <- err:
			default:
			}
			return
		}

		// Non-blocking concurrency cap prevents Slowloris handshake exhaustion.
		select {
		case l.sem <- struct{}{}:
			go l.handleConn(rawConn)
		default:
			_ = rawConn.Close()
		}
	}
}

func (l *tlsJA4Listener) handleConn(rawConn net.Conn) {
	defer func() { <-l.sem }()

	acceptTime := tcpinfo.MeasureAcceptTime()
	tcpMetrics := tcpinfo.Inspect(rawConn)
	tcpMetrics.AcceptTime = acceptTime

	meta := &ConnMeta{
		RemoteIP: extractIP(rawConn.RemoteAddr().String()),
		TCP:      tcpMetrics,
	}

	peekConn, info, peekErr := ja4.PeekClientHello(rawConn, l.srv.cfg.TLSHandshakeTimeout)
	if info != nil {
		meta.ClientInfo = info
		meta.JA4 = info.JA4
		meta.ECHOffered = info.ECHOffered
	} else if peekErr != nil {
		meta.JA4Error = peekErr.Error()
	}

	tlsConn := tls.Server(peekConn, l.tlsConfig)
	ctx, cancel := context.WithTimeout(context.Background(), l.srv.cfg.TLSHandshakeTimeout)
	err := tlsConn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		_ = tlsConn.Close()
		return
	}

	// Compute TCP->TLS completion delta in microseconds (split-TCP proxy detector signal).
	elapsed := time.Since(acceptTime)
	if elapsed >= 0 {
		us := elapsed.Microseconds()
		if us > int64(^uint32(0)) {
			us = int64(^uint32(0))
		}
		meta.TLSRTTUS = uint32(us)
		meta.HasTLSRTT = true
	}

	// Re-read TCP_INFO after handshake completes so Linux kernel has populated tcpi_rtt.
	postTCP := tcpinfo.Inspect(rawConn)
	if postTCP.Available {
		meta.TCP.Available = true
		meta.TCP.RTTMicros = postTCP.RTTMicros
		meta.TCP.RTTVarMicros = postTCP.RTTVarMicros
		meta.TCP.SendMSS = postTCP.SendMSS
		meta.TCP.RcvSpace = postTCP.RcvSpace
	}
	if postTCP.TTLAvailable && !meta.TCP.TTLAvailable {
		meta.TCP.TTLAvailable = true
		meta.TCP.TTL = postTCP.TTL
	}

	cs := tlsConn.ConnectionState()
	meta.TLSState = &cs

	if cs.NegotiatedProtocol == "h2" {
		l.spliceH2(tlsConn, meta)
		return
	}

	l.srv.metaByConn.Store(tlsConn, meta)

	select {
	case l.readyCh <- tlsConn:
	case <-l.doneCh:
		l.srv.metaByConn.Delete(tlsConn)
		_ = tlsConn.Close()
	}
}

// spliceH2 pipes a decrypted HTTP/2 *tls.Conn through an in-memory net.Pipe() into
// Go's native unencrypted HTTP/2 server so internal/http2fp.ConnectionSniffer observes
// the raw client preface, SETTINGS, WINDOW_UPDATE, PRIORITY, and initial HEADERS frames
// before the request handler runs.
func (l *tlsJA4Listener) spliceH2(tlsConn *tls.Conn, meta *ConnMeta) {
	sniffer := &http2fp.ConnectionSniffer{}
	meta.H2Sniffer = sniffer

	innerClient, innerServer := net.Pipe()
	l.srv.metaByConn.Store(innerServer, meta)

	h2Ln := l.srv.ensureH2Listener(l.Addr())
	select {
	case h2Ln.ch <- innerServer:
	case <-h2Ln.doneCh:
		l.srv.metaByConn.Delete(innerServer)
		_ = innerServer.Close()
		_ = innerClient.Close()
		_ = tlsConn.Close()
		return
	case <-l.doneCh:
		l.srv.metaByConn.Delete(innerServer)
		_ = innerServer.Close()
		_ = innerClient.Close()
		_ = tlsConn.Close()
		return
	}

	// Client -> Server: sniff raw HTTP/2 bytes BEFORE forwarding synchronously to innerClient.
	go func() {
		defer func() {
			_ = innerClient.Close()
			_ = tlsConn.Close()
		}()
		buf := make([]byte, 16*1024)
		for {
			n, err := tlsConn.Read(buf)
			if n > 0 {
				sniffer.Append(buf[:n])
				if _, werr := innerClient.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// Server -> Client: relay HTTP/2 responses directly.
	go func() {
		defer func() {
			_ = tlsConn.Close()
			_ = innerClient.Close()
		}()
		_, _ = io.Copy(tlsConn, innerClient)
	}()
}

func (l *tlsJA4Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.readyCh:
		return c, nil
	case err := <-l.errCh:
		return nil, err
	case <-l.doneCh:
		return nil, net.ErrClosed
	}
}

func (l *tlsJA4Listener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.doneCh)
		err = l.inner.Close()
		for {
			select {
			case c := <-l.readyCh:
				l.srv.metaByConn.Delete(c)
				_ = c.Close()
			default:
				return
			}
		}
	})
	return err
}

func (l *tlsJA4Listener) Addr() net.Addr {
	return l.inner.Addr()
}

type chanListener struct {
	ch         chan net.Conn
	doneCh     chan struct{}
	closeOnce  sync.Once
	addr       net.Addr
	metaByConn *sync.Map
}

func newChanListener(addr net.Addr, metaByConn *sync.Map) *chanListener {
	return &chanListener{
		ch:         make(chan net.Conn, 128),
		doneCh:     make(chan struct{}),
		addr:       addr,
		metaByConn: metaByConn,
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.doneCh:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.doneCh)
		for {
			select {
			case c := <-l.ch:
				if l.metaByConn != nil {
					l.metaByConn.Delete(c)
				}
				_ = c.Close()
			default:
				return
			}
		}
	})
	return nil
}

func (l *chanListener) Addr() net.Addr {
	if l.addr != nil {
		return l.addr
	}
	return pipeAddr{}
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "h2-internal" }
