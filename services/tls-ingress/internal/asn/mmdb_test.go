package asn

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func mmdbEncodeControl(typ, size int) []byte {
	sizeField := size
	var extSize []byte
	if size >= 29 {
		sizeField = 29
		extSize = []byte{byte(size - 29)}
	}
	if typ < 8 {
		return append([]byte{byte((typ << 5) | sizeField)}, extSize...)
	}
	return append([]byte{byte(sizeField), byte(typ - 7)}, extSize...)
}

func mmdbEncodeString(s string) []byte {
	var b bytes.Buffer
	b.Write(mmdbEncodeControl(2, len(s)))
	b.WriteString(s)
	return b.Bytes()
}

func mmdbEncodeUint32(v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	var b bytes.Buffer
	b.Write(mmdbEncodeControl(6, 4))
	b.Write(buf[:])
	return b.Bytes()
}

func mmdbEncodeMap(kv ...mmdbKV) []byte {
	var b bytes.Buffer
	b.Write(mmdbEncodeControl(7, len(kv)))
	for _, entry := range kv {
		b.Write(mmdbEncodeString(entry.k))
		b.Write(entry.v)
	}
	return b.Bytes()
}

func mmdbEncodeArray(items ...[]byte) []byte {
	var b bytes.Buffer
	b.Write(mmdbEncodeControl(11, len(items)))
	for _, item := range items {
		b.Write(item)
	}
	return b.Bytes()
}

type mmdbKV struct {
	k string
	v []byte
}

func buildTestMMDB(t *testing.T, ipVersion uint32, targetIP net.IP, rec []byte) []byte {
	t.Helper()
	var bits []byte
	if ipVersion == 4 {
		bits = targetIP.To4()
	} else {
		bits = targetIP.To16()
	}
	// Create a simple linear trie matching the exact target IP.
	nodeCount := uint32(len(bits) * 8)
	dataRecVal := nodeCount + mmdbDataSectionSeparator + 0 // offset 0 in data section

	var tree bytes.Buffer
	for i := 0; i < int(nodeCount); i++ {
		bit := (bits[i>>3] >> (7 - (i & 7))) & 1
		next := uint32(i + 1)
		if i == int(nodeCount)-1 {
			next = dataRecVal
		}
		left, right := nodeCount, nodeCount // missing
		if bit == 0 {
			left = next
		} else {
			right = next
		}
		// 24-bit record size
		tree.Write([]byte{
			byte(left >> 16), byte(left >> 8), byte(left),
			byte(right >> 16), byte(right >> 8), byte(right),
		})
	}

	meta := mmdbEncodeMap(
		mmdbKV{k: "node_count", v: mmdbEncodeUint32(nodeCount)},
		mmdbKV{k: "record_size", v: mmdbEncodeUint32(24)},
		mmdbKV{k: "ip_version", v: mmdbEncodeUint32(ipVersion)},
	)

	var out bytes.Buffer
	out.Write(tree.Bytes())
	out.Write(make([]byte, mmdbDataSectionSeparator))
	out.Write(rec)
	out.Write(mmdbMetaMarker)
	out.Write(meta)
	return out.Bytes()
}

func TestMMDB_ParseAndLookup(t *testing.T) {
	rec := mmdbEncodeMap(
		mmdbKV{k: "autonomous_system_number", v: mmdbEncodeUint32(25159)},
		mmdbKV{k: "autonomous_system_organization", v: mmdbEncodeString("MTS Mobile")},
		mmdbKV{k: "country", v: mmdbEncodeMap(mmdbKV{k: "iso_code", v: mmdbEncodeString("RU")})},
		mmdbKV{k: "subdivisions", v: mmdbEncodeArray(mmdbEncodeMap(mmdbKV{k: "iso_code", v: mmdbEncodeString("MOW")}))},
	)

	// IPv4 DB
	raw4 := buildTestMMDB(t, 4, net.ParseIP("198.51.100.42"), rec)
	m4, err := ParseMMDB(raw4)
	if err != nil {
		t.Fatalf("ParseMMDB(v4) failed: %v", err)
	}
	res := m4.Lookup(net.ParseIP("198.51.100.42"))
	if res.ASN != 25159 || res.ASNType != TypeMobileCGNAT || res.GeoCC != "RU" || res.GeoRegion != "MOW" {
		t.Fatalf("unexpected v4 MMDB result: %+v", res)
	}
	if miss := m4.Lookup(net.ParseIP("198.51.100.43")); miss.ASNType != TypeUnknown {
		t.Fatalf("expected unknown on miss, got %+v", miss)
	}

	// IPv6 DB with IPv4-compatible ::/96 lookup
	var compat [16]byte
	copy(compat[12:], net.ParseIP("203.0.113.7").To4())
	raw6 := buildTestMMDB(t, 6, net.IP(compat[:]), rec)
	tmp := filepath.Join(t.TempDir(), "test.mmdb")
	if err := os.WriteFile(tmp, raw6, 0600); err != nil {
		t.Fatal(err)
	}
	m6, err := LoadMMDB(tmp)
	if err != nil {
		t.Fatalf("LoadMMDB(v6) failed: %v", err)
	}
	res6 := m6.Lookup(net.ParseIP("203.0.113.7"))
	if res6.ASN != 25159 || res6.ASNType != TypeMobileCGNAT || res6.GeoCC != "RU" || res6.GeoRegion != "MOW" {
		t.Fatalf("unexpected v6 compat MMDB result: %+v", res6)
	}

	// Corrupt MMDB rejected
	if _, err := ParseMMDB([]byte("not an mmdb")); err == nil {
		t.Fatal("expected error for invalid MMDB")
	}
}
