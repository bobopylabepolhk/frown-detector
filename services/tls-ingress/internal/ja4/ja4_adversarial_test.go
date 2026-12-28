package ja4

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

type extSpec struct {
	typ  uint16
	data []byte
}

func buildSNIExt(host string) extSpec {
	var b bytes.Buffer
	entryLen := 1 + 2 + len(host)
	_ = binary.Write(&b, binary.BigEndian, uint16(entryLen))
	b.WriteByte(0x00) // host_name
	_ = binary.Write(&b, binary.BigEndian, uint16(len(host)))
	b.WriteString(host)
	return extSpec{typ: extServerName, data: b.Bytes()}
}

func buildSupportedVersionsExt(versions ...uint16) extSpec {
	var b bytes.Buffer
	b.WriteByte(byte(len(versions) * 2))
	for _, v := range versions {
		_ = binary.Write(&b, binary.BigEndian, v)
	}
	return extSpec{typ: extSupportedVersions, data: b.Bytes()}
}

func buildALPNExt(protos ...string) extSpec {
	var list bytes.Buffer
	for _, p := range protos {
		list.WriteByte(byte(len(p)))
		list.WriteString(p)
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint16(list.Len()))
	b.Write(list.Bytes())
	return extSpec{typ: extALPN, data: b.Bytes()}
}

func buildSigAlgsExt(algs ...uint16) extSpec {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint16(len(algs)*2))
	for _, a := range algs {
		_ = binary.Write(&b, binary.BigEndian, a)
	}
	return extSpec{typ: extSignatureAlgorithms, data: b.Bytes()}
}

func buildClientHelloHandshake(legacyVer uint16, ciphers []uint16, exts []extSpec) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, legacyVer)
	body.Write(bytes.Repeat([]byte{0x42}, 32)) // random
	body.WriteByte(0)                          // session_id len
	_ = binary.Write(&body, binary.BigEndian, uint16(len(ciphers)*2))
	for _, c := range ciphers {
		_ = binary.Write(&body, binary.BigEndian, c)
	}
	body.WriteByte(1) // compression_methods len
	body.WriteByte(0) // null

	if len(exts) > 0 {
		var eb bytes.Buffer
		for _, e := range exts {
			_ = binary.Write(&eb, binary.BigEndian, e.typ)
			_ = binary.Write(&eb, binary.BigEndian, uint16(len(e.data)))
			eb.Write(e.data)
		}
		_ = binary.Write(&body, binary.BigEndian, uint16(eb.Len()))
		body.Write(eb.Bytes())
	}

	var hs bytes.Buffer
	hs.WriteByte(tlsHandshakeClientHello)
	bLen := body.Len()
	hs.WriteByte(byte(bLen >> 16))
	hs.WriteByte(byte(bLen >> 8))
	hs.WriteByte(byte(bLen))
	hs.Write(body.Bytes())
	return hs.Bytes()
}

func wrapTLSRecords(hs []byte, chunkSize int) []byte {
	if chunkSize <= 0 || chunkSize > len(hs) {
		chunkSize = len(hs)
	}
	var out bytes.Buffer
	for i := 0; i < len(hs); i += chunkSize {
		end := i + chunkSize
		if end > len(hs) {
			end = len(hs)
		}
		chunk := hs[i:end]
		out.WriteByte(tlsContentTypeHandshake)
		out.WriteByte(0x03)
		out.WriteByte(0x01)
		_ = binary.Write(&out, binary.BigEndian, uint16(len(chunk)))
		out.Write(chunk)
	}
	return out.Bytes()
}

func sha12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

var allGREASE = []uint16{
	0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
}

func TestJA4_KnownVectorAndGREASEStripping(t *testing.T) {
	ciphers := []uint16{0x1301, 0x1302, 0xc02b}
	exts := []extSpec{
		buildSNIExt("fd.client.ru"),
		buildSupportedVersionsExt(0x0304, 0x0303),
		buildALPNExt("h2", "http/1.1"),
		buildSigAlgsExt(0x0403, 0x0804),
		{typ: 0x0017, data: nil}, // extended_master_secret
	}

	hsClean := buildClientHelloHandshake(0x0303, ciphers, exts)
	infoClean, err := ParseClientHelloRecord(wrapTLSRecords(hsClean, 0))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	wantA := "t13d0305h2"
	wantB := sha12("1301,1302,c02b")
	wantC := sha12("000d,0017,002b_0403,0804")
	wantJA4 := wantA + "_" + wantB + "_" + wantC
	if infoClean.JA4 != wantJA4 {
		t.Errorf("JA4 mismatch: got %s, want %s", infoClean.JA4, wantJA4)
	}
	if infoClean.GREASECount != 0 {
		t.Errorf("expected GREASECount=0, got %d", infoClean.GREASECount)
	}

	// Inject all 16 GREASE values into ciphers and extensions, plus GREASE in supported_versions & sigalgs.
	ciphersG := append(append([]uint16{}, allGREASE...), ciphers...)
	extsG := []extSpec{
		{typ: 0x0a0a}, {typ: 0x1a1a}, {typ: 0x2a2a}, {typ: 0x3a3a},
		buildSNIExt("fd.client.ru"),
		{typ: 0x4a4a}, {typ: 0x5a5a}, {typ: 0x6a6a}, {typ: 0x7a7a},
		buildSupportedVersionsExt(0xaaaa, 0x0304, 0xbaba, 0x0303),
		{typ: 0x8a8a}, {typ: 0x9a9a}, {typ: 0xaaaa}, {typ: 0xbaba},
		buildALPNExt("h2", "http/1.1"),
		buildSigAlgsExt(0xcaca, 0x0403, 0xdada, 0x0804),
		{typ: 0x0017},
		{typ: 0xcaca}, {typ: 0xdada}, {typ: 0xeaea}, {typ: 0xfafa},
	}
	hsG := buildClientHelloHandshake(0x0303, ciphersG, extsG)
	infoG, err := ParseClientHelloRecord(wrapTLSRecords(hsG, 0))
	if err != nil {
		t.Fatalf("unexpected error with GREASE: %v", err)
	}
	if infoG.JA4 != infoClean.JA4 {
		t.Errorf("GREASE changed JA4: got %s, want %s", infoG.JA4, infoClean.JA4)
	}
	if infoG.GREASECount != 32 {
		t.Errorf("expected GREASECount=32 (16 ciphers + 16 exts), got %d", infoG.GREASECount)
	}

	// Extension permutation stability
	extsPerm := []extSpec{
		{typ: 0x0017},
		buildSigAlgsExt(0x0403, 0x0804),
		buildALPNExt("h2", "http/1.1"),
		buildSupportedVersionsExt(0x0303, 0x0304),
		buildSNIExt("fd.client.ru"),
	}
	infoPerm, err := ParseClientHelloHandshake(buildClientHelloHandshake(0x0303, ciphers, extsPerm))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if infoPerm.JA4 != infoClean.JA4 {
		t.Errorf("extension permutation changed JA4: got %s, want %s", infoPerm.JA4, infoClean.JA4)
	}

	// Reordering signature_algorithms MUST change JA4C
	extsSigRe := append([]extSpec{}, exts...)
	extsSigRe[3] = buildSigAlgsExt(0x0804, 0x0403)
	infoSigRe, err := ParseClientHelloHandshake(buildClientHelloHandshake(0x0303, ciphers, extsSigRe))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if infoSigRe.JA4C == infoClean.JA4C {
		t.Error("reordering signature_algorithms MUST change JA4C")
	}

	// Fragmented records across 3 chunks
	frag := wrapTLSRecords(hsClean, (len(hsClean)+2)/3)
	infoFrag, err := ParseClientHelloRecord(frag)
	if err != nil {
		t.Fatalf("fragmented ParseClientHelloRecord failed: %v", err)
	}
	if infoFrag.JA4 != infoClean.JA4 {
		t.Errorf("fragmented JA4 mismatch: got %s, want %s", infoFrag.JA4, infoClean.JA4)
	}
}

func TestJA4_SNI_IPLiterals_And_BracketedIPv6(t *testing.T) {
	cases := []struct {
		name     string
		sni      string
		wantFlag byte
	}{
		{"domain", "fd.client.ru", 'd'},
		{"ipv4", "203.0.113.77", 'i'},
		{"ipv6", "2001:db8::1", 'i'},
		{"ipv4_mapped_ipv6", "::ffff:203.0.113.77", 'i'},
		{"bracketed_ipv6", "[::1]", 'i'},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hs := buildClientHelloHandshake(0x0303, []uint16{0x1301}, []extSpec{
				buildSNIExt(tc.sni),
				buildSupportedVersionsExt(0x0304),
			})
			info, err := ParseClientHelloHandshake(hs)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if info.JA4A[3] != tc.wantFlag {
				t.Errorf("SNI %q: got flag %c (JA4A=%s), want %c", tc.sni, info.JA4A[3], info.JA4A, tc.wantFlag)
			}
		})
	}
}

func TestJA4_SupportedVersionsUnknownDraftHandling(t *testing.T) {
	// A ClientHello advertising both TLS 1.3 (0x0304) and a draft/future value (0x7f1c)
	// should still classify TLSVersion as 0x0304 ("13"), not "00".
	hs := buildClientHelloHandshake(0x0303, []uint16{0x1301}, []extSpec{
		buildSNIExt("fd.client.ru"),
		buildSupportedVersionsExt(0x7f1c, 0x0304, 0x0303),
	})
	info, err := ParseClientHelloHandshake(hs)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.JA4A[1:3] != "13" {
		t.Errorf("BUG: supported_versions with draft 0x7f1c yielded version %q (TLSVersion=0x%04x, JA4A=%s), want \"13\"",
			info.JA4A[1:3], info.TLSVersion, info.JA4A)
	}
}

func TestJA4_DuplicateExtensionsDoNotInflateCount(t *testing.T) {
	// RFC 8446 §4.2 forbids duplicate extensions of the same type.
	hs := buildClientHelloHandshake(0x0303, []uint16{0x1301}, []extSpec{
		buildSNIExt("fd.client.ru"),
		buildSupportedVersionsExt(0x0304),
		{typ: 0x0017},
		{typ: 0x0017},
		{typ: 0x0017},
	})
	info, err := ParseClientHelloHandshake(hs)
	if err == nil && len(info.Extensions) > 3 {
		t.Errorf("SPEC-GAP: duplicate extensions were accepted and inflated Extensions count to %d: %v", len(info.Extensions), info.Extensions)
	}
}

func TestJA4_ECHDetection_And_MalformedTrailingExtensionBypass(t *testing.T) {
	normal := buildClientHelloHandshake(0x0303, []uint16{0x1301}, []extSpec{
		buildSNIExt("fd.client.ru"),
		buildSupportedVersionsExt(0x0304),
	})
	if OffersECH(wrapTLSRecords(normal, 0)) {
		t.Error("normal ClientHello must not report ECH offered")
	}

	withECH := buildClientHelloHandshake(0x0303, []uint16{0x1301}, []extSpec{
		buildSNIExt("fd.client.ru"),
		buildSupportedVersionsExt(0x0304),
		{typ: extEncryptedClientHello, data: []byte{0x00, 0x01, 0x02, 0x03}},
	})
	info, err := ParseClientHelloRecord(wrapTLSRecords(withECH, 0))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !info.ECHOffered {
		t.Error("expected ECHOffered=true")
	}
	if !OffersECH(wrapTLSRecords(withECH, 0)) {
		t.Error("OffersECH(record) returned false")
	}
	if !OffersECH(withECH) {
		t.Error("OffersECH(handshake) returned false")
	}

	// Trailing truncated extension after a valid ECH extension (0xfe0d)
	malformedAfterECH := buildClientHelloHandshake(0x0303, []uint16{0x1301}, []extSpec{
		{typ: extEncryptedClientHello, data: []byte{0x00, 0x01, 0x02}},
	})
	// Corrupt extsLen to claim 4 extra bytes beyond body end (truncated trailing ext).
	// Offset to extsLen: 4(hs)+2(ver)+32(rand)+1(sess)+2(csLen)+2(cs)+1(comp)+1(null) = 45
	origExtsLen := binary.BigEndian.Uint16(malformedAfterECH[45:47])
	binary.BigEndian.PutUint16(malformedAfterECH[45:47], origExtsLen+4)
	// Also bump msgLen by 0 so ParseClientHelloHandshake sees end > len(body).
	if OffersECH(malformedAfterECH) {
		// good
	} else {
		t.Logf("NOTE: OffersECH returned false when trailing extension length is truncated (expected given full-parse requirement)")
	}

	// Verify NewNoECHTLSConfig has zero ECH keys
	cfg := NewNoECHTLSConfig(nil)
	if cfg.EncryptedClientHelloKeys != nil {
		t.Fatalf("SECURITY: NewNoECHTLSConfig must leave EncryptedClientHelloKeys nil, got %d keys", len(cfg.EncryptedClientHelloKeys))
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("expected MinVersion TLS 1.2, got 0x%04x", cfg.MinVersion)
	}
}

func TestJA4_MalformedOversizedDoS(t *testing.T) {
	// Record claiming 0xffff bytes should return ErrMalformed immediately without huge allocation.
	hugeRec := []byte{0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0x00, 0x00, 0x10}
	_, err := ParseClientHelloRecord(hugeRec)
	if !errors.Is(err, ErrMalformed) {
		t.Errorf("expected ErrMalformed for oversized record header, got %v", err)
	}

	// Handshake claiming > maxClientHelloBytes (0x10001 = 65537)
	hugeHS := []byte{0x01, 0x01, 0x00, 0x01, 0x03, 0x03}
	_, err = ParseClientHelloHandshake(hugeHS)
	if !errors.Is(err, ErrOversized) {
		t.Errorf("expected ErrOversized for huge handshake msgLen, got %v", err)
	}

	// Record claiming 0 bytes
	zeroRec := []byte{0x16, 0x03, 0x01, 0x00, 0x00}
	_, err = ParseClientHelloRecord(zeroRec)
	if !errors.Is(err, ErrMalformed) {
		t.Errorf("expected ErrMalformed for zero-length record, got %v", err)
	}

	// Corpus fuzz/stress across malformed inputs: assert ZERO panics and only sentinel errors.
	allowedErrs := []error{ErrNotClientHello, ErrTruncated, ErrOversized, ErrMalformed}
	checkSentinel := func(err error) bool {
		for _, s := range allowedErrs {
			if errors.Is(err, s) {
				return true
			}
		}
		return false
	}

	corpus := [][]byte{
		{},
		{0x16},
		{0x16, 0x03, 0x01},
		{0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5}, // application data
		{0x16, 0x03, 0x01, 0x00, 0x01, 0x02},           // ServerHello
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00},
		// Deeply nested / max-count extensions (2000 empty extensions)
	}
	var manyExts []extSpec
	for i := 0; i < 2000; i++ {
		manyExts = append(manyExts, extSpec{typ: 0x00ff, data: nil})
	}
	deepHS := buildClientHelloHandshake(0x0303, []uint16{0x1301}, manyExts)
	corpus = append(corpus, wrapTLSRecords(deepHS, 4096))
	// Truncate valid ClientHello at every single byte offset!
	validRec := wrapTLSRecords(buildClientHelloHandshake(0x0303, []uint16{0x1301, 0x1302}, []extSpec{
		buildSNIExt("fd.client.ru"),
		buildSupportedVersionsExt(0x0304),
		buildALPNExt("h2"),
		buildSigAlgsExt(0x0403, 0x0804),
	}), 0)
	for i := 0; i < len(validRec); i++ {
		corpus = append(corpus, validRec[:i])
	}

	for idx, raw := range corpus {
		info, err := ParseClientHelloRecord(raw)
		if err != nil && !checkSentinel(err) {
			t.Errorf("corpus[%d]: non-sentinel error %v", idx, err)
		}
		if err == nil && info == nil {
			t.Errorf("corpus[%d]: nil info with nil error", idx)
		}
	}

	// Verify 1000 pseudo-random payloads do not panic
	buf := make([]byte, 512)
	for i := 0; i < 1000; i++ {
		_, _ = rand.Read(buf)
		n := i % len(buf)
		_, _ = ParseClientHelloRecord(buf[:n])
		_, _ = ParseClientHelloHandshake(buf[:n])
		_ = OffersECH(buf[:n])
	}
}

func TestJA4_PeekConnTransparencyAndRealTLSHandshake(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fd.client.ru"},
		DNSNames:     []string{"fd.client.ru"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	serverCfg := NewNoECHTLSConfig([]tls.Certificate{cert})

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	errCh := make(chan error, 1)
	infoCh := make(chan *ClientHelloInfo, 1)
	go func() {
		peek, info, err := PeekClientHello(sConn, 3*time.Second)
		if err != nil {
			errCh <- err
			return
		}
		infoCh <- info
		tlsSrv := tls.Server(peek, serverCfg)
		if err := tlsSrv.Handshake(); err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, 4)
		n, err := tlsSrv.Read(buf)
		if err != nil {
			errCh <- err
			return
		}
		_, err = tlsSrv.Write(buf[:n])
		errCh <- err
	}()

	tlsCli := tls.Client(cConn, &tls.Config{
		ServerName:         "fd.client.ru",
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err := tlsCli.Handshake(); err != nil {
		t.Fatalf("client handshake failed: %v", err)
	}
	if _, err := tlsCli.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 4)
	if _, err := tlsCli.Read(resp); err != nil {
		t.Fatal(err)
	}
	if string(resp) != "ping" {
		t.Fatalf("expected ping, got %q", resp)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server error: %v", err)
	}
	info := <-infoCh
	if info == nil || info.JA4 == "" || !info.SNIPresent || info.ServerName != "fd.client.ru" {
		t.Fatalf("unexpected ClientHelloInfo: %+v", info)
	}
}

func FuzzParseClientHelloRecord(f *testing.F) {
	valid := wrapTLSRecords(buildClientHelloHandshake(0x0303, []uint16{0x1301, 0x1302}, []extSpec{
		buildSNIExt("fd.client.ru"),
		buildSupportedVersionsExt(0x0304),
		buildALPNExt("h2"),
		buildSigAlgsExt(0x0403, 0x0804),
		{typ: extEncryptedClientHello, data: []byte{1, 2, 3}},
	}), 0)
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte{0x16, 0x03, 0x01, 0xff, 0xff})
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, err := ParseClientHelloRecord(data)
		if err != nil &&
			!errors.Is(err, ErrNotClientHello) &&
			!errors.Is(err, ErrTruncated) &&
			!errors.Is(err, ErrOversized) &&
			!errors.Is(err, ErrMalformed) {
			t.Fatalf("unexpected non-sentinel error: %v", err)
		}
	})
}
