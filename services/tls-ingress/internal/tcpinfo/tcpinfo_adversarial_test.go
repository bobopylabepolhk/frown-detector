package tcpinfo

import (
	"net"
	"runtime"
	"testing"
)

func TestTCPInfo_PlatformFallback(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	m := Inspect(c1)
	if m.AcceptTime.IsZero() {
		t.Error("expected non-zero AcceptTime")
	}
	if runtime.GOOS != "linux" {
		if m.Available || m.TTLAvailable {
			t.Errorf("expected Available=false and TTLAvailable=false on %s, got %+v", runtime.GOOS, m)
		}
		if m.Platform != "portable-fallback" {
			t.Errorf("expected Platform=portable-fallback on %s, got %q", runtime.GOOS, m.Platform)
		}
		if ttl, ok := ReadTTL(c1); ok || ttl != 0 {
			t.Errorf("expected (0, false) from ReadTTL on %s, got (%d, %v)", runtime.GOOS, ttl, ok)
		}
	}
}
