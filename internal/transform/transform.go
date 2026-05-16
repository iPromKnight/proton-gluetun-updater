// Package transform converts a ProtonVPN API response into Gluetun's
// custom-provider servers.json shape. Mirrors transform.py byte-for-byte
// in behaviour: same filter semantics, same sort order, same dedupe rule,
// same statistics payload.
//
// This package has zero project dependencies on auth, web, or storage —
// it is intentionally a pure function so the unit tests can exercise it
// against synthetic fixtures with no network.
package transform

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"time"

	"github.com/ipromknight/proton-gluetun-updater/internal/proton"
)

//go:embed countries.json
var countriesJSON []byte

// countryNames is the embedded country-code → display-name lookup table.
// Built once at process start from the embedded countries.json file —
// matches the Python load_country_names() behaviour but without the file
// path lookup (the data is baked into the binary).
var countryNames = mustLoadCountries()

func mustLoadCountries() map[string]string {
	var m map[string]string
	if err := json.Unmarshal(countriesJSON, &m); err != nil {
		panic(fmt.Sprintf("transform: invalid embedded countries.json: %v", err))
	}
	return m
}

// CountryName returns the full name for a two-letter country code, falling
// back to the code itself if not found (matches the Python warning + return-
// code behaviour).
func CountryName(code string) string {
	if name, ok := countryNames[code]; ok {
		return name
	}
	slog.Warn("unknown country code", "code", code)
	return code
}

var (
	secureCoreNameRE = regexp.MustCompile(`^[A-Z]{2}-([A-Z]{2})`)
	normalNameRE     = regexp.MustCompile(`^([A-Z]{2})`)
)

// ParseCountryFromName extracts the exit country code from a logical server
// name. For Secure Core servers the format is CC-CC#N (entry-exit) and the
// second code is used so Gluetun routes traffic correctly; for normal servers
// the format is CC#N. The full country name is returned via CountryName.
func ParseCountryFromName(serverName string, isSecureCore bool) string {
	if isSecureCore {
		if m := secureCoreNameRE.FindStringSubmatch(serverName); m != nil {
			return CountryName(m[1])
		}
	} else {
		if m := normalNameRE.FindStringSubmatch(serverName); m != nil {
			return CountryName(m[1])
		}
	}
	slog.Warn("could not parse country from server name", "name", serverName)
	return serverName
}

// OvpnOrWg is a single rendered Gluetun server entry. The JSON field order is
// preserved to match the Python output byte-for-byte:
//
//   - OpenVPN: vpn, country, city, server_name, hostname, tcp, udp, [free,
//     stream, secure_core, tor, port_forward], ips
//   - WireGuard: vpn, country, city, server_name, hostname, wgpubkey, [free,
//     stream, secure_core, tor, port_forward], ips
//
// Bool feature flags use *bool with omitempty so they're only present when
// true (matching Python's `if is_x: server["x"] = True` pattern).
type OvpnOrWg struct {
	Vpn         string   `json:"vpn"`
	Country     string   `json:"country"`
	City        string   `json:"city"`
	ServerName  string   `json:"server_name"`
	Hostname    string   `json:"hostname"`
	TCP         *bool    `json:"tcp,omitempty"`
	UDP         *bool    `json:"udp,omitempty"`
	WgPubKey    string   `json:"wgpubkey,omitempty"`
	Free        *bool    `json:"free,omitempty"`
	Stream      *bool    `json:"stream,omitempty"`
	SecureCore  *bool    `json:"secure_core,omitempty"`
	Tor         *bool    `json:"tor,omitempty"`
	PortForward *bool    `json:"port_forward,omitempty"`
	IPs         []string `json:"ips"`
}

// ProtonBlock is the per-provider sub-object inside the top-level servers
// dict. Mirrors Python's `result["protonvpn"]`.
type ProtonBlock struct {
	Version   int        `json:"version"`
	Timestamp int64      `json:"timestamp"`
	Servers   []OvpnOrWg `json:"servers"`
}

// Result is the top-level shape that gets written to disk.
type Result struct {
	Version  int         `json:"version"`
	Protonvpn ProtonBlock `json:"protonvpn"`
}

// StatRow is one labelled row in the transformation statistics table.
type StatRow struct {
	Label string `json:"label"`
	Total int    `json:"total"`
	Out   int    `json:"out"`
}

// Stats is the statistics payload that the web dashboard renders. Field
// names match the keys produced by the Python transform() function.
type Stats struct {
	Rows             []StatRow `json:"rows"`
	SkippedDisabled  int       `json:"skipped_disabled"`
	SkippedDuplicate int       `json:"skipped_duplicate"`
}

// boolPtr returns a pointer to true. Used so that JSON marshalling with
// omitempty drops the field when nil rather than emitting `false`.
func boolPtr() *bool {
	t := true
	return &t
}

// Transform applies the include/exclude/only filters, deduplicates physical
// servers, and renders the Gluetun-format Result + statistics payload.
//
// Ports transform.py 1:1: sort order, filter precedence, IP dedupe rule for
// non-secure-core, and stats computation are all preserved.
func Transform(
	api *proton.APIResponse,
	ipv6Filter, secureCoreFilter, torFilter, freeTierFilter string,
	now time.Time,
) (Result, Stats) {
	all := api.LogicalServers
	totalLogical := len(all)

	// Compute raw totals from API data before any filtering.
	uniqEntryIPs := map[string]struct{}{}
	totalIPv6 := 0
	totalTor := 0
	totalSecureCore := 0
	totalFree := 0
	totalP2P := 0
	totalStreaming := 0
	for _, s := range all {
		hasIPv6 := false
		for _, p := range s.Servers {
			uniqEntryIPs[p.EntryIP] = struct{}{}
			if p.EntryIPv6 != "" {
				hasIPv6 = true
			}
		}
		if hasIPv6 {
			totalIPv6++
		}
		if s.Features&proton.FeatureTor != 0 {
			totalTor++
		}
		if s.Features&proton.FeatureSecureCore != 0 {
			totalSecureCore++
		}
		if s.Tier == 0 {
			totalFree++
		}
		if s.Features&proton.FeatureP2P != 0 {
			totalP2P++
		}
		if s.Features&proton.FeatureStreaming != 0 {
			totalStreaming++
		}
	}
	totalPhysical := len(uniqEntryIPs)

	// Sort: secure_core first, then tor, then by country, city, load.
	logicals := make([]proton.LogicalServer, len(all))
	copy(logicals, all)
	sort.SliceStable(logicals, func(i, j int) bool {
		si, sj := logicals[i], logicals[j]
		// secure_core first (true sorts before false)
		isci := si.Features&proton.FeatureSecureCore != 0
		iscj := sj.Features&proton.FeatureSecureCore != 0
		if isci != iscj {
			return isci
		}
		// then tor
		iti := si.Features&proton.FeatureTor != 0
		itj := sj.Features&proton.FeatureTor != 0
		if iti != itj {
			return iti
		}
		ci := ParseCountryFromName(si.Name, isci)
		cj := ParseCountryFromName(sj.Name, iscj)
		if ci != cj {
			return ci < cj
		}
		if si.City != sj.City {
			return si.City < sj.City
		}
		// Lower Load is better. Python uses .get("Load", 100); 0 is a valid
		// value from the API so we don't substitute when the field is set.
		// JSON omission would arrive as 0 here, which matches the Python
		// default-100 difference only for the unusual case of a missing
		// field — acceptable parity gap because real API responses always
		// include Load.
		return si.Load < sj.Load
	})

	// Filters. Order matches transform.py: secure_core, tor, free, ipv6.
	logicals = applyFeatureFilter(logicals, secureCoreFilter, func(s proton.LogicalServer) bool {
		return s.Features&proton.FeatureSecureCore != 0
	})
	logicals = applyFeatureFilter(logicals, torFilter, func(s proton.LogicalServer) bool {
		return s.Features&proton.FeatureTor != 0
	})
	logicals = applyFeatureFilter(logicals, freeTierFilter, func(s proton.LogicalServer) bool {
		return s.Tier == 0
	})
	if ipv6Filter == "only" {
		logicals = applyFeatureFilter(logicals, "only", func(s proton.LogicalServer) bool {
			for _, p := range s.Servers {
				if p.EntryIPv6 != "" {
					return true
				}
			}
			return false
		})
	}

	servers := make([]OvpnOrWg, 0, len(logicals)*2)
	seenIPs := map[string]struct{}{}
	skippedDisabled := 0
	skippedDuplicate := 0
	outPhysical := 0

	for _, lg := range logicals {
		isSecureCore := lg.Features&proton.FeatureSecureCore != 0
		isTor := lg.Features&proton.FeatureTor != 0
		isP2P := lg.Features&proton.FeatureP2P != 0
		isStreaming := lg.Features&proton.FeatureStreaming != 0
		isFree := lg.Tier == 0
		country := ParseCountryFromName(lg.Name, isSecureCore)

		for _, ph := range lg.Servers {
			if ph.Status == 0 {
				skippedDisabled++
				continue
			}
			if ipv6Filter == "only" && ph.EntryIPv6 == "" {
				continue
			}

			ips := []string{ph.EntryIP}
			if ipv6Filter == "include" || ipv6Filter == "only" {
				if ph.EntryIPv6 != "" {
					ips = append(ips, ph.EntryIPv6)
				}
			}

			if !isSecureCore {
				if _, dup := seenIPs[ph.EntryIP]; dup {
					skippedDuplicate++
					continue
				}
				seenIPs[ph.EntryIP] = struct{}{}
			}
			outPhysical++

			tcp, udp := true, true
			ovpn := OvpnOrWg{
				Vpn:        "openvpn",
				Country:    country,
				City:       lg.City,
				ServerName: lg.Name,
				Hostname:   ph.Domain,
				TCP:        &tcp,
				UDP:        &udp,
			}
			if isFree {
				ovpn.Free = boolPtr()
			}
			if isStreaming {
				ovpn.Stream = boolPtr()
			}
			if isSecureCore {
				ovpn.SecureCore = boolPtr()
			}
			if isTor {
				ovpn.Tor = boolPtr()
			}
			if isP2P {
				ovpn.PortForward = boolPtr()
			}
			ovpn.IPs = ips
			servers = append(servers, ovpn)

			if ph.X25519PublicKey != "" {
				wg := OvpnOrWg{
					Vpn:        "wireguard",
					Country:    country,
					City:       lg.City,
					ServerName: lg.Name,
					Hostname:   ph.Domain,
					WgPubKey:   ph.X25519PublicKey,
				}
				if isFree {
					wg.Free = boolPtr()
				}
				if isStreaming {
					wg.Stream = boolPtr()
				}
				if isSecureCore {
					wg.SecureCore = boolPtr()
				}
				if isTor {
					wg.Tor = boolPtr()
				}
				if isP2P {
					wg.PortForward = boolPtr()
				}
				wg.IPs = ips
				servers = append(servers, wg)
			}
		}
	}

	// Output logical-level counts. Excluded categories report 0.
	outLogical := len(logicals)
	outIPv6 := 0
	if ipv6Filter == "include" || ipv6Filter == "only" {
		for _, s := range logicals {
			for _, p := range s.Servers {
				if p.EntryIPv6 != "" {
					outIPv6++
					break
				}
			}
		}
	}
	outTor := 0
	if torFilter == "include" || torFilter == "only" {
		for _, s := range logicals {
			if s.Features&proton.FeatureTor != 0 {
				outTor++
			}
		}
	}
	outSecureCore := 0
	if secureCoreFilter == "include" || secureCoreFilter == "only" {
		for _, s := range logicals {
			if s.Features&proton.FeatureSecureCore != 0 {
				outSecureCore++
			}
		}
	}
	outFree := 0
	if freeTierFilter == "include" || freeTierFilter == "only" {
		for _, s := range logicals {
			if s.Tier == 0 {
				outFree++
			}
		}
	}
	outP2P := 0
	outStreaming := 0
	for _, s := range logicals {
		if s.Features&proton.FeatureP2P != 0 {
			outP2P++
		}
		if s.Features&proton.FeatureStreaming != 0 {
			outStreaming++
		}
	}

	rows := []StatRow{
		{"Physical servers", totalPhysical, outPhysical},
		{"Logical servers", totalLogical, outLogical},
		{"Servers with IPv6", totalIPv6, outIPv6},
		{"TOR servers", totalTor, outTor},
		{"Secure core servers", totalSecureCore, outSecureCore},
		{"Free servers", totalFree, outFree},
		{"P2P servers", totalP2P, outP2P},
		{"Streaming servers", totalStreaming, outStreaming},
	}

	stats := Stats{
		Rows:             rows,
		SkippedDisabled:  skippedDisabled,
		SkippedDuplicate: skippedDuplicate,
	}

	result := Result{
		Version: 1,
		Protonvpn: ProtonBlock{
			Version:   4,
			Timestamp: now.Unix(),
			Servers:   servers,
		},
	}
	return result, stats
}

func applyFeatureFilter(in []proton.LogicalServer, mode string, pred func(proton.LogicalServer) bool) []proton.LogicalServer {
	switch mode {
	case "only":
		out := in[:0:0]
		for _, s := range in {
			if pred(s) {
				out = append(out, s)
			}
		}
		return out
	case "exclude":
		out := in[:0:0]
		for _, s := range in {
			if !pred(s) {
				out = append(out, s)
			}
		}
		return out
	default:
		return in
	}
}
