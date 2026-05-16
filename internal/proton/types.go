// Package proton defines the data shapes returned by the ProtonVPN API and
// shared constants used by the auth helper invocation. The Go binary never
// performs SRP — that lives in auth_helper.py — but it deserialises the
// helper's stdout (which is the raw Proton API response) into these types.
package proton

// API endpoint constants. Mirrored from protonvpn.py for parity with the
// reference Python implementation. The Python helper is the only place that
// actually issues HTTP requests; these are reproduced here for documentation
// and so callers can pass them around if needed.
const (
	AppVersion       = "linux-vpn-cli@4.15.2"
	UserAgent        = "ProtonVPN/4.15.2 (Linux)"
	LogicalsEndpoint = "/vpn/v1/logicals?SecureCoreFilter=all&WithIpV6=1"
)

// Feature bitmask values used in LogicalServer.Features. Matches the Python
// ServerFeatureEnum.
const (
	FeatureSecureCore = 1 << 0 // 1
	FeatureTor        = 1 << 1 // 2
	FeatureP2P        = 1 << 2 // 4
	FeatureStreaming  = 1 << 3 // 8
	FeatureIPv6       = 1 << 4 // 16 (documentation only; IPv6 filter uses EntryIPv6 field directly)
)

// PhysicalServer mirrors the fields of an entry in Proton's
// LogicalServers[].Servers list. Only fields used by the transform layer are
// kept; the JSON decoder is tolerant of additional fields via the default
// encoding/json behaviour.
type PhysicalServer struct {
	EntryIP         string `json:"EntryIP"`
	EntryIPv6       string `json:"EntryIPv6"`
	Domain          string `json:"Domain"`
	Status          int    `json:"Status"`
	X25519PublicKey string `json:"X25519PublicKey"`
}

// LogicalServer mirrors a single entry in Proton's API LogicalServers list.
type LogicalServer struct {
	Name     string           `json:"Name"`
	City     string           `json:"City"`
	Features int              `json:"Features"`
	Tier     int              `json:"Tier"`
	Load     int              `json:"Load"`
	Servers  []PhysicalServer `json:"Servers"`
}

// APIResponse is the top-level shape of Proton's /vpn/v1/logicals response.
type APIResponse struct {
	LogicalServers []LogicalServer `json:"LogicalServers"`

	// Raw retains the full original JSON object so callers can persist the
	// untouched API response to disk for caching. Populated by DecodeAPI.
	Raw map[string]any `json:"-"`
}
