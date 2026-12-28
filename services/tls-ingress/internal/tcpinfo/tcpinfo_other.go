//go:build !linux

package tcpinfo

import (
	"net"
	"syscall"
	"time"
)

// inspectPlatform is the portable non-Linux fallback. Windows/macOS do not expose
// Linux TCP_INFO or IP_RECVTTL ancillaries via the same socket options, so it
// explicitly reports Available=false and TTLAvailable=false with a valid AcceptTime.
func inspectPlatform(_ net.Conn) Metrics {
	return Metrics{
		Available:    false,
		TTLAvailable: false,
		RTTMicros:    0,
		RTTVarMicros: 0,
		SendMSS:      0,
		RcvSpace:     0,
		TTL:          0,
		AcceptTime:   time.Now(),
		Platform:     "portable-fallback",
	}
}

func configureSocketPlatform(_, _ string, _ syscall.RawConn) error {
	return nil
}

func readTTLPlatform(_ net.Conn) (uint8, bool) {
	return 0, false
}
