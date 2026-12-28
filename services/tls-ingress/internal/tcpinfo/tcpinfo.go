package tcpinfo

import (
	"net"
	"syscall"
	"time"
)

// Metrics holds TCP/IP transport telemetry extracted from an accepted socket.
type Metrics struct {
	// Available indicates whether kernel-level TCP_INFO was successfully read.
	Available bool

	// TTLAvailable indicates whether incoming IP TTL / IPv6 Hop Limit was captured.
	TTLAvailable bool

	// RTTMicros is kernel-smoothed TCP RTT (TCP_INFO.tcpi_rtt) in microseconds.
	RTTMicros uint32

	// RTTVarMicros is kernel-smoothed RTT variance (TCP_INFO.tcpi_rttvar) in microseconds.
	RTTVarMicros uint32

	// SendMSS is TCP sender maximum segment size (bytes).
	SendMSS uint32

	// RcvSpace is TCP receive window space (bytes).
	RcvSpace uint32

	// TTL is the observed incoming IPv4 TTL or IPv6 Hop Limit (0 if unavailable).
	TTL uint8

	// AcceptTime records the monotonic timestamp when the TCP connection was accepted.
	AcceptTime time.Time

	// Platform identifies the collector backend ("linux-tcpinfo" or "portable-fallback").
	Platform string
}

// Inspect extracts transport telemetry from conn. On non-Linux platforms,
// it returns a portable fallback with Available=false and Platform="portable-fallback".
func Inspect(conn net.Conn) Metrics {
	return inspectPlatform(conn)
}

// ConfigureSocket enables passive socket options (IP_RECVTTL / IPV6_RECVHOPLIMIT)
// on the listening TCP socket where supported by the operating system.
func ConfigureSocket(network, address string, rawConn syscall.RawConn) error {
	return configureSocketPlatform(network, address, rawConn)
}

// ReadTTL attempts to read the incoming IP TTL / Hop Limit on conn via ancillary
// socket control messages when supported. On non-Linux platforms it returns (0, false).
func ReadTTL(conn net.Conn) (uint8, bool) {
	return readTTLPlatform(conn)
}

// MeasureAcceptTime captures the current monotonic timestamp.
func MeasureAcceptTime() time.Time {
	return time.Now()
}
