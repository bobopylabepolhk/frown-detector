package asn

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
)

var (
	mmdbMetaMarker = []byte("\xab\xcd\xefMaxMind.com")

	// ErrInvalidMMDB indicates a malformed or unsupported MaxMind DB file.
	ErrInvalidMMDB = errors.New("asn: invalid MMDB file")
)

const (
	mmdbDataSectionSeparator = 16
	mmdbMaxSearchMetaBytes   = 128 * 1024
	mmdbMaxDecodeDepth       = 32
)

// MMDBClassifier implements Classifier and GeoLookup backed by an offline MaxMind DB
// (.mmdb) file (such as GeoLite2-ASN, GeoLite2-City, or DB-IP) layered over LocalClassifier.
type MMDBClassifier struct {
	data       []byte
	nodeCount  uint32
	recordSize uint32
	ipVersion  uint16
	treeSize   int
	dataStart  int
	local      *LocalClassifier
}

// LoadMMDB reads and parses an offline .mmdb file into memory.
func LoadMMDB(path string) (*MMDBClassifier, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseMMDB(raw)
}

// ParseMMDB parses raw MaxMind DB (.mmdb) bytes without external dependencies.
func ParseMMDB(raw []byte) (*MMDBClassifier, error) {
	searchStart := 0
	if len(raw) > mmdbMaxSearchMetaBytes {
		searchStart = len(raw) - mmdbMaxSearchMetaBytes
	}
	idx := bytes.LastIndex(raw[searchStart:], mmdbMetaMarker)
	if idx < 0 {
		return nil, fmt.Errorf("%w: metadata marker not found", ErrInvalidMMDB)
	}
	metaOffset := searchStart + idx + len(mmdbMetaMarker)
	metaVal, _, err := decodeMMDBValue(raw[metaOffset:], 0, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: metadata decode failed: %v", ErrInvalidMMDB, err)
	}
	metaMap, ok := metaVal.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: metadata is not a map", ErrInvalidMMDB)
	}

	nodeCount := toUint32(metaMap["node_count"])
	recordSize := toUint32(metaMap["record_size"])
	ipVersion := uint16(toUint32(metaMap["ip_version"]))
	if nodeCount == 0 || (recordSize != 24 && recordSize != 28 && recordSize != 32) {
		return nil, fmt.Errorf("%w: unsupported node_count=%d record_size=%d", ErrInvalidMMDB, nodeCount, recordSize)
	}
	if ipVersion != 4 && ipVersion != 6 {
		return nil, fmt.Errorf("%w: unsupported ip_version=%d", ErrInvalidMMDB, ipVersion)
	}

	nodeBytes := int(recordSize*2) / 8
	treeSize := int(nodeCount) * nodeBytes
	dataStart := treeSize + mmdbDataSectionSeparator
	if dataStart > len(raw) {
		return nil, fmt.Errorf("%w: truncated tree/data section", ErrInvalidMMDB)
	}

	m := &MMDBClassifier{
		data:       raw,
		nodeCount:  nodeCount,
		recordSize: recordSize,
		ipVersion:  ipVersion,
		treeSize:   treeSize,
		dataStart:  dataStart,
	}
	m.local = NewLocalClassifier(m)
	return m, nil
}

// Local returns the underlying LocalClassifier for optional CIDR overrides.
func (m *MMDBClassifier) Local() *LocalClassifier {
	return m.local
}

// LookupGeo implements GeoLookup for coarse country/region resolution.
func (m *MMDBClassifier) LookupGeo(ip net.IP) (cc, region string, ok bool) {
	rec := m.lookupRecord(ip)
	if rec == nil {
		return "", "", false
	}
	cc, region = extractGeo(rec)
	if cc == "" && region == "" {
		return "", "", false
	}
	return cc, region, true
}

// Lookup resolves ASN, ASNType, GeoCC, GeoRegion, and Provider using local CIDR overrides
// first, then the loaded MMDB trie, enriched with LocalClassifier's ASN heuristics.
func (m *MMDBClassifier) Lookup(ip net.IP) Result {
	res := Result{ASNType: TypeUnknown}
	if ip == nil {
		return res
	}
	// Check explicit local CIDR overrides first (if any were registered).
	if localRes := m.local.Lookup(ip); localRes.ASN != 0 || localRes.ASNType != TypeUnknown {
		return localRes
	}
	rec := m.lookupRecord(ip)
	if rec == nil {
		return res
	}
	if asnNum := toUint32(rec["autonomous_system_number"]); asnNum != 0 {
		res.ASN = asnNum
		classified := m.local.ClassifyASN(asnNum)
		if classified.ASNType != TypeUnknown {
			res.ASNType = classified.ASNType
			res.Provider = classified.Provider
			res.GeoCC = classified.GeoCC
		}
	}
	if org, ok := rec["autonomous_system_organization"].(string); ok && org != "" && res.Provider == "" {
		res.Provider = org
	}
	cc, region := extractGeo(rec)
	if res.GeoCC == "" {
		res.GeoCC = cc
	}
	if res.GeoRegion == "" {
		res.GeoRegion = region
	}
	return res
}

func (m *MMDBClassifier) lookupRecord(ip net.IP) map[string]any {
	if ip == nil {
		return nil
	}
	if m.ipVersion == 4 {
		ip4 := ip.To4()
		if ip4 == nil {
			return nil
		}
		return m.walkTrie(ip4)
	}
	// In IPv6 MMDB databases (including GeoLite2), IPv4 addresses are stored under ::/96
	// (96 zero bits + 4 IPv4 bytes). Fall back to IPv4-mapped ::ffff:0:0/96 if needed.
	if ip4 := ip.To4(); ip4 != nil {
		var compat [16]byte
		copy(compat[12:], ip4)
		if rec := m.walkTrie(compat[:]); rec != nil {
			return rec
		}
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return nil
	}
	return m.walkTrie(ip16)
}

func (m *MMDBClassifier) walkTrie(bits []byte) map[string]any {
	node := uint32(0)
	nodeBytes := int(m.recordSize*2) / 8
	for i := 0; i < len(bits)*8; i++ {
		if node >= m.nodeCount {
			break
		}
		bit := (bits[i>>3] >> (7 - (i & 7))) & 1
		off := int(node) * nodeBytes
		if off+nodeBytes > m.treeSize {
			return nil
		}
		node = m.readNodeRecord(off, bit)
		if node == m.nodeCount {
			return nil
		}
		if node > m.nodeCount {
			dataOff := int(node-m.nodeCount) - mmdbDataSectionSeparator
			if dataOff < 0 || m.dataStart+dataOff >= len(m.data) {
				return nil
			}
			val, _, err := decodeMMDBValue(m.data[m.dataStart:], dataOff, 0)
			if err != nil {
				return nil
			}
			rec, _ := val.(map[string]any)
			return rec
		}
	}
	return nil
}

func (m *MMDBClassifier) readNodeRecord(off int, side byte) uint32 {
	b := m.data[off:]
	switch m.recordSize {
	case 24:
		if side == 0 {
			return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return uint32(b[3])<<16 | uint32(b[4])<<8 | uint32(b[5])
	case 28:
		mid := b[3]
		if side == 0 {
			return uint32(mid&0xf0)<<20 | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return uint32(mid&0x0f)<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
	case 32:
		if side == 0 {
			return binary.BigEndian.Uint32(b[0:4])
		}
		return binary.BigEndian.Uint32(b[4:8])
	default:
		return m.nodeCount
	}
}

func extractGeo(rec map[string]any) (cc, region string) {
	if country, ok := rec["country"].(map[string]any); ok {
		if iso, ok := country["iso_code"].(string); ok {
			cc = iso
		}
	}
	if cc == "" {
		if regCountry, ok := rec["registered_country"].(map[string]any); ok {
			if iso, ok := regCountry["iso_code"].(string); ok {
				cc = iso
			}
		}
	}
	if subs, ok := rec["subdivisions"].([]any); ok && len(subs) > 0 {
		if sub0, ok := subs[0].(map[string]any); ok {
			if iso, ok := sub0["iso_code"].(string); ok {
				region = iso
			}
		}
	}
	return cc, region
}

func decodeMMDBValue(sec []byte, offset, depth int) (any, int, error) {
	if depth > mmdbMaxDecodeDepth || offset < 0 || offset >= len(sec) {
		return nil, offset, ErrInvalidMMDB
	}
	ctrl := sec[offset]
	offset++
	typ := ctrl >> 5
	if typ == 0 {
		if offset >= len(sec) {
			return nil, offset, ErrInvalidMMDB
		}
		typ = sec[offset] + 7
		offset++
	}

	// Pointer type (1)
	if typ == 1 {
		ptrSize := (ctrl >> 3) & 0x03
		val3 := uint32(ctrl & 0x07)
		var ptr uint32
		switch ptrSize {
		case 0:
			if offset+1 > len(sec) {
				return nil, offset, ErrInvalidMMDB
			}
			ptr = (val3 << 8) + uint32(sec[offset])
			offset++
		case 1:
			if offset+2 > len(sec) {
				return nil, offset, ErrInvalidMMDB
			}
			ptr = (val3 << 16) + uint32(binary.BigEndian.Uint16(sec[offset:offset+2])) + 2048
			offset += 2
		case 2:
			if offset+3 > len(sec) {
				return nil, offset, ErrInvalidMMDB
			}
			ptr = (val3 << 24) + (uint32(sec[offset])<<16 | uint32(sec[offset+1])<<8 | uint32(sec[offset+2])) + 526336
			offset += 3
		case 3:
			if offset+4 > len(sec) {
				return nil, offset, ErrInvalidMMDB
			}
			ptr = binary.BigEndian.Uint32(sec[offset : offset+4])
			offset += 4
		}
		val, _, err := decodeMMDBValue(sec, int(ptr), depth+1)
		return val, offset, err
	}

	size := int(ctrl & 0x1f)
	if size == 29 {
		if offset+1 > len(sec) {
			return nil, offset, ErrInvalidMMDB
		}
		size = 29 + int(sec[offset])
		offset++
	} else if size == 30 {
		if offset+2 > len(sec) {
			return nil, offset, ErrInvalidMMDB
		}
		size = 285 + int(binary.BigEndian.Uint16(sec[offset:offset+2]))
		offset += 2
	} else if size == 31 {
		if offset+3 > len(sec) {
			return nil, offset, ErrInvalidMMDB
		}
		size = 65821 + (int(sec[offset])<<16 | int(sec[offset+1])<<8 | int(sec[offset+2]))
		offset += 3
	}

	switch typ {
	case 2: // utf8_string
		if offset+size > len(sec) {
			return nil, offset, ErrInvalidMMDB
		}
		return string(sec[offset : offset+size]), offset + size, nil
	case 4: // bytes
		if offset+size > len(sec) {
			return nil, offset, ErrInvalidMMDB
		}
		out := make([]byte, size)
		copy(out, sec[offset:offset+size])
		return out, offset + size, nil
	case 5, 6, 9: // uint16, uint32, uint64
		if offset+size > len(sec) || size > 8 {
			return nil, offset, ErrInvalidMMDB
		}
		var v uint64
		for i := 0; i < size; i++ {
			v = (v << 8) | uint64(sec[offset+i])
		}
		return v, offset + size, nil
	case 7: // map
		out := make(map[string]any, size)
		for i := 0; i < size; i++ {
			kVal, next, err := decodeMMDBValue(sec, offset, depth+1)
			if err != nil {
				return nil, next, err
			}
			k, ok := kVal.(string)
			if !ok {
				return nil, next, ErrInvalidMMDB
			}
			v, next, err := decodeMMDBValue(sec, next, depth+1)
			if err != nil {
				return nil, next, err
			}
			out[k] = v
			offset = next
		}
		return out, offset, nil
	case 8: // int32
		if offset+size > len(sec) || size > 4 {
			return nil, offset, ErrInvalidMMDB
		}
		var v int32
		for i := 0; i < size; i++ {
			v = (v << 8) | int32(sec[offset+i])
		}
		return v, offset + size, nil
	case 11: // array
		out := make([]any, 0, size)
		for i := 0; i < size; i++ {
			v, next, err := decodeMMDBValue(sec, offset, depth+1)
			if err != nil {
				return nil, next, err
			}
			out = append(out, v)
			offset = next
		}
		return out, offset, nil
	case 14: // boolean
		return size != 0, offset, nil
	case 3, 10, 12, 15: // double, uint128, cache container, float (skip)
		if offset+size > len(sec) {
			return nil, offset, ErrInvalidMMDB
		}
		return nil, offset + size, nil
	case 13: // end marker
		return nil, offset, nil
	default:
		return nil, offset, ErrInvalidMMDB
	}
}

func toUint32(v any) uint32 {
	switch n := v.(type) {
	case uint64:
		return uint32(n)
	case uint32:
		return n
	case int32:
		if n < 0 {
			return 0
		}
		return uint32(n)
	case int:
		if n < 0 {
			return 0
		}
		return uint32(n)
	default:
		return 0
	}
}
