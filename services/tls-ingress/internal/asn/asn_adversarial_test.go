package asn

import (
	"net"
	"sync"
	"testing"
)

type stubGeo struct {
	cc     string
	region string
	ok     bool
}

func (g stubGeo) LookupGeo(_ net.IP) (string, string, bool) {
	return g.cc, g.region, g.ok
}

func TestASN_RussianMobileCGNAT_And_Datacenters(t *testing.T) {
	c := NewLocalClassifier(nil)

	ruMobile := []uint32{8359, 25159, 31133, 3216, 16345, 29226, 42610, 49392, 41330, 39191}
	for _, a := range ruMobile {
		res := c.ClassifyASN(a)
		if res.ASNType != TypeMobileCGNAT || res.GeoCC != "RU" {
			t.Errorf("AS%d: expected mobile_cgnat/RU, got %s/%s", a, res.ASNType, res.GeoCC)
		}
		if !c.IsRussianMobileCGNAT(a) {
			t.Errorf("AS%d: expected IsRussianMobileCGNAT=true", a)
		}
	}

	dcs := []uint32{16509, 14618, 15169, 396982, 8075, 14061, 24940, 16276, 49505, 200350, 9123}
	for _, a := range dcs {
		res := c.ClassifyASN(a)
		if res.ASNType != TypeDatacenter {
			t.Errorf("AS%d: expected datacenter, got %s", a, res.ASNType)
		}
		if c.IsRussianMobileCGNAT(a) {
			t.Errorf("AS%d: datacenter must NOT be classified as RU mobile CGNAT", a)
		}
	}

	// Unknown ASN
	if res := c.ClassifyASN(65530); res.ASNType != TypeUnknown {
		t.Errorf("expected unknown for AS65530, got %s", res.ASNType)
	}
}

func TestASN_CIDRLongestPrefixAndIPv4MappedIPv6(t *testing.T) {
	c := NewLocalClassifier(stubGeo{cc: "DE", region: "BER", ok: true})

	// Register /16 datacenter and more-specific /24 RU mobile CGNAT
	if err := c.RegisterCIDR("198.51.0.0/16", Result{ASN: 24940, GeoCC: "FI"}); err != nil {
		t.Fatal(err)
	}
	if err := c.RegisterCIDR("198.51.100.0/24", Result{ASN: 25159, GeoRegion: "MOW"}); err != nil {
		t.Fatal(err)
	}
	// Invalid CIDR rejected
	if err := c.RegisterCIDR("not-a-cidr", Result{ASN: 1}); err == nil {
		t.Error("expected error for invalid CIDR")
	}

	// /24 beats /16 regardless of registration order
	res := c.Lookup(net.ParseIP("198.51.100.42"))
	if res.ASN != 25159 || res.ASNType != TypeMobileCGNAT || res.GeoCC != "RU" || res.GeoRegion != "MOW" {
		t.Errorf("expected /24 MTS mobile match, got %+v", res)
	}

	// IPv4-mapped IPv6 matches IPv4 CIDR
	resMapped := c.Lookup(net.ParseIP("::ffff:198.51.100.42"))
	if resMapped.ASN != 25159 || resMapped.ASNType != TypeMobileCGNAT {
		t.Errorf("IPv4-mapped IPv6 failed to match /24 IPv4 CIDR: %+v", resMapped)
	}

	// /16 fallback fills GeoRegion from stubGeo WITHOUT overwriting explicit GeoCC="FI"
	res16 := c.Lookup(net.ParseIP("198.51.200.1"))
	if res16.ASN != 24940 || res16.GeoCC != "FI" || res16.GeoRegion != "BER" {
		t.Errorf("expected /16 FI + stubGeo BER, got %+v", res16)
	}

	// Nil and invalid IP slices
	if r := c.Lookup(nil); r.ASNType != TypeUnknown {
		t.Errorf("expected unknown for nil IP, got %+v", r)
	}
	if r := c.Lookup(net.IP{1, 2, 3}); r.ASNType != TypeUnknown {
		t.Errorf("expected unknown for invalid IP, got %+v", r)
	}

	// Explicit TypeUnknown override should not be silently overwritten? Document behavior.
	if err := c.RegisterCIDR("203.0.113.0/24", Result{ASN: 25159, ASNType: TypeUnknown}); err != nil {
		t.Fatal(err)
	}
	resOverride := c.Lookup(net.ParseIP("203.0.113.5"))
	if resOverride.ASNType != TypeUnknown {
		t.Errorf("BUG: explicit CIDR override ASNType=TypeUnknown was overwritten to %s", resOverride.ASNType)
	}

	// Concurrent RegisterCIDR + Lookup safety
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = c.RegisterCIDR("192.0.2.0/24", Result{ASN: 31133})
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				_ = c.Lookup(net.ParseIP("192.0.2.1"))
			}
		}()
	}
	wg.Wait()
}
