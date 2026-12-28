package asn

import (
	"net"
	"sync"
)

// Type categorizes an Autonomous System for risk scoring and CGNAT false-positive protection.
type Type string

const (
	TypeDatacenter  Type = "datacenter"
	TypeMobileCGNAT Type = "mobile_cgnat"
	TypeResidential Type = "residential"
	TypeCorporate   Type = "corporate"
	TypeEducation   Type = "education"
	TypeUnknown     Type = "unknown"
)

// Result contains the resolved ASN and coarse geolocation metadata for an IP address.
type Result struct {
	ASN       uint32
	ASNType   Type
	GeoCC     string
	GeoRegion string
	Provider  string
}

// Classifier resolves an IP address to its ASN category and coarse geolocation.
type Classifier interface {
	Lookup(ip net.IP) Result
}

// GeoLookup is an optional interface for pluggable offline MMDB/geo databases.
type GeoLookup interface {
	LookupGeo(ip net.IP) (cc, region string, ok bool)
}

type asnEntry struct {
	asnType  Type
	provider string
	cc       string
}

// Built-in Russian mobile CGNAT and major datacenter ASN classification table.
// NOTE: AS25159 is historically associated with MTS mobile CGNAT/GPRS pools (and sometimes
// referenced in shared RU mobile routing docs); MegaFon's primary mobile ASN is AS31133.
var defaultASNTable = map[uint32]asnEntry{
	// Russian mobile CGNAT carriers (protected from raw IP-count banning)
	8359:  {asnType: TypeMobileCGNAT, provider: "MTS", cc: "RU"},
	25159: {asnType: TypeMobileCGNAT, provider: "MTS-Mobile-CGNAT", cc: "RU"},
	31133: {asnType: TypeMobileCGNAT, provider: "MegaFon", cc: "RU"},
	3216:  {asnType: TypeMobileCGNAT, provider: "Beeline-VimpelCom", cc: "RU"},
	16345: {asnType: TypeMobileCGNAT, provider: "Beeline-Mobile", cc: "RU"},
	29226: {asnType: TypeMobileCGNAT, provider: "Beeline-Broadband", cc: "RU"},
	42610: {asnType: TypeMobileCGNAT, provider: "Tele2-RU", cc: "RU"},
	49392: {asnType: TypeMobileCGNAT, provider: "Yota-Scartel", cc: "RU"},
	41330: {asnType: TypeMobileCGNAT, provider: "Motiv-Mobile", cc: "RU"},
	39191: {asnType: TypeMobileCGNAT, provider: "Tattelecom-Mobile", cc: "RU"},

	// Major Russian residential ISPs
	12389: {asnType: TypeResidential, provider: "Rostelecom", cc: "RU"},
	25513: {asnType: TypeResidential, provider: "MGTS", cc: "RU"},
	35807: {asnType: TypeResidential, provider: "SkyNet-SPb", cc: "RU"},
	41733: {asnType: TypeResidential, provider: "ER-Telecom-DomRu", cc: "RU"},
	42632: {asnType: TypeResidential, provider: "Ufanet", cc: "RU"},

	// Common cloud / VPS / datacenter ASNs
	16509:  {asnType: TypeDatacenter, provider: "AWS", cc: ""},
	14618:  {asnType: TypeDatacenter, provider: "AWS-US", cc: ""},
	15169:  {asnType: TypeDatacenter, provider: "Google-Cloud", cc: ""},
	396982: {asnType: TypeDatacenter, provider: "Google-Cloud", cc: ""},
	8075:   {asnType: TypeDatacenter, provider: "Microsoft-Azure", cc: ""},
	14061:  {asnType: TypeDatacenter, provider: "DigitalOcean", cc: ""},
	24940:  {asnType: TypeDatacenter, provider: "Hetzner", cc: ""},
	16276:  {asnType: TypeDatacenter, provider: "OVH", cc: ""},
	20473:  {asnType: TypeDatacenter, provider: "Vultr-Choopa", cc: ""},
	63949:  {asnType: TypeDatacenter, provider: "Linode-Akamai", cc: ""},
	9009:   {asnType: TypeDatacenter, provider: "M247", cc: ""},
	12876:  {asnType: TypeDatacenter, provider: "Scaleway", cc: ""},
	51167:  {asnType: TypeDatacenter, provider: "Contabo", cc: ""},
	31898:  {asnType: TypeDatacenter, provider: "Oracle-Cloud", cc: ""},
	49505:  {asnType: TypeDatacenter, provider: "Selectel", cc: "RU"},
	200350: {asnType: TypeDatacenter, provider: "Yandex-Cloud", cc: "RU"},
	9123:   {asnType: TypeDatacenter, provider: "Timeweb-Cloud", cc: "RU"},
	44050:  {asnType: TypeDatacenter, provider: "PinDC-RU", cc: "RU"},
	197695: {asnType: TypeDatacenter, provider: "RegRu-Hosting", cc: "RU"},
}

type cidrRule struct {
	network         *net.IPNet
	result          Result
	explicitUnknown bool
}

// LocalClassifier provides fast, lock-safe in-memory CIDR + ASN classification
// with an optional pluggable GeoLookup backend.
type LocalClassifier struct {
	mu     sync.RWMutex
	ranges []cidrRule
	asns   map[uint32]asnEntry
	geo    GeoLookup
}

// NewLocalClassifier initializes a classifier preloaded with built-in RU mobile CGNAT,
// residential ISP, and common datacenter ASN heuristics.
func NewLocalClassifier(geo GeoLookup) *LocalClassifier {
	table := make(map[uint32]asnEntry, len(defaultASNTable))
	for k, v := range defaultASNTable {
		table[k] = v
	}
	return &LocalClassifier{
		asns: table,
		geo:  geo,
	}
}

// RegisterCIDR adds an IPv4/IPv6 CIDR mapping to the local in-memory classifier.
func (c *LocalClassifier) RegisterCIDR(cidr string, res Result) error {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return err
	}
	explicitUnknown := res.ASNType == TypeUnknown
	if res.ASNType == "" && res.ASN != 0 {
		if classified := c.ClassifyASN(res.ASN); classified.ASNType != TypeUnknown {
			res.ASNType = classified.ASNType
			if res.Provider == "" {
				res.Provider = classified.Provider
			}
			if res.GeoCC == "" {
				res.GeoCC = classified.GeoCC
			}
		}
	}
	if res.ASNType == "" {
		res.ASNType = TypeUnknown
	}
	c.mu.Lock()
	c.ranges = append(c.ranges, cidrRule{network: ipNet, result: res, explicitUnknown: explicitUnknown})
	c.mu.Unlock()
	return nil
}

// ClassifyASN looks up an ASN number in the built-in heuristic table.
func (c *LocalClassifier) ClassifyASN(asn uint32) Result {
	c.mu.RLock()
	entry, ok := c.asns[asn]
	c.mu.RUnlock()
	if !ok {
		return Result{ASN: asn, ASNType: TypeUnknown}
	}
	return Result{
		ASN:      asn,
		ASNType:  entry.asnType,
		GeoCC:    entry.cc,
		Provider: entry.provider,
	}
}

// IsRussianMobileCGNAT returns true when asn belongs to a known RU mobile CGNAT operator.
func (c *LocalClassifier) IsRussianMobileCGNAT(asn uint32) bool {
	c.mu.RLock()
	entry, ok := c.asns[asn]
	c.mu.RUnlock()
	return ok && entry.asnType == TypeMobileCGNAT && entry.cc == "RU"
}

// Lookup resolves ip against registered CIDR ranges (longest prefix match wins),
// then falls back to the optional GeoLookup provider.
func (c *LocalClassifier) Lookup(ip net.IP) Result {
	res := Result{ASNType: TypeUnknown}
	if ip == nil {
		return res
	}

	c.mu.RLock()
	bestBits := -1
	explicitUnknown := false
	for _, rule := range c.ranges {
		if rule.network.Contains(ip) {
			ones, _ := rule.network.Mask.Size()
			if ones > bestBits {
				bestBits = ones
				res = rule.result
				explicitUnknown = rule.explicitUnknown
			}
		}
	}
	geo := c.geo
	c.mu.RUnlock()

	if res.ASNType == "" {
		res.ASNType = TypeUnknown
	}
	if res.ASN != 0 && res.ASNType == TypeUnknown && !explicitUnknown {
		classified := c.ClassifyASN(res.ASN)
		if classified.ASNType != TypeUnknown {
			res.ASNType = classified.ASNType
			if res.Provider == "" {
				res.Provider = classified.Provider
			}
			if res.GeoCC == "" {
				res.GeoCC = classified.GeoCC
			}
		}
	}
	if geo != nil && (res.GeoCC == "" || res.GeoRegion == "") {
		if cc, region, ok := geo.LookupGeo(ip); ok {
			if res.GeoCC == "" {
				res.GeoCC = cc
			}
			if res.GeoRegion == "" {
				res.GeoRegion = region
			}
		}
	}

	return res
}
