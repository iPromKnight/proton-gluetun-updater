package transform

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ipromknight/proton-gluetun-updater/internal/proton"
)

// synthetic builds a small but representative API response. Mix of: a regular
// premium server (US-NY), a secure-core (IS-US), a TOR server (CH-TOR), a free
// server (NL-FREE), a duplicate-IP physical server, a disabled server, and a
// server with IPv6.
func synthetic() *proton.APIResponse {
	raw := `{
		"LogicalServers": [
			{
				"Name": "US-NY#1", "City": "New York", "Features": 4, "Tier": 2, "Load": 30,
				"Servers": [
					{"EntryIP": "1.1.1.1", "Domain": "ny-01.example.com", "Status": 1, "X25519PublicKey": "wgkeyABC"},
					{"EntryIP": "1.1.1.1", "Domain": "ny-02.example.com", "Status": 1, "X25519PublicKey": "wgkeyABC2"}
				]
			},
			{
				"Name": "IS-US#1", "City": "Reykjavik", "Features": 1, "Tier": 2, "Load": 10,
				"Servers": [
					{"EntryIP": "2.2.2.2", "EntryIPv6": "2001:db8::2", "Domain": "is-us.example.com", "Status": 1, "X25519PublicKey": "wgkeyDEF"}
				]
			},
			{
				"Name": "CH#TOR-1", "City": "Zurich", "Features": 2, "Tier": 2, "Load": 50,
				"Servers": [
					{"EntryIP": "3.3.3.3", "Domain": "ch-tor.example.com", "Status": 1}
				]
			},
			{
				"Name": "NL-FREE#1", "City": "Amsterdam", "Features": 0, "Tier": 0, "Load": 70,
				"Servers": [
					{"EntryIP": "4.4.4.4", "Domain": "nl-free.example.com", "Status": 1}
				]
			},
			{
				"Name": "DE#1", "City": "Berlin", "Features": 8, "Tier": 2, "Load": 20,
				"Servers": [
					{"EntryIP": "5.5.5.5", "Domain": "de-disabled.example.com", "Status": 0}
				]
			}
		]
	}`
	api, err := proton.DecodeAPI([]byte(raw))
	if err != nil {
		panic(err)
	}
	return api
}

func TestTransform_BasicShape(t *testing.T) {
	api := synthetic()
	now := time.Unix(1_700_000_000, 0)
	result, stats := Transform(api, "exclude", "include", "include", "include", now)

	if result.Version != 1 {
		t.Errorf("want top-level version=1, got %d", result.Version)
	}
	if result.Protonvpn.Version != 4 {
		t.Errorf("want protonvpn.version=4, got %d", result.Protonvpn.Version)
	}
	if result.Protonvpn.Timestamp != 1_700_000_000 {
		t.Errorf("timestamp not propagated; got %d", result.Protonvpn.Timestamp)
	}

	if stats.SkippedDisabled != 1 {
		t.Errorf("want SkippedDisabled=1 (DE-1 is Status=0), got %d", stats.SkippedDisabled)
	}
	if stats.SkippedDuplicate != 1 {
		t.Errorf("want SkippedDuplicate=1 (US-NY 1.1.1.1 dup), got %d", stats.SkippedDuplicate)
	}

	// Expect: US-NY (1 OVPN + 1 WG = 2), IS-US (1 OVPN + 1 WG = 2),
	// CH-TOR (1 OVPN, no WG), NL-FREE (1 OVPN, no WG). DE-1 is disabled.
	if got := len(result.Protonvpn.Servers); got != 6 {
		t.Errorf("want 6 server entries; got %d", got)
	}
}

func TestTransform_SortOrder(t *testing.T) {
	api := synthetic()
	now := time.Unix(1_700_000_000, 0)
	result, _ := Transform(api, "exclude", "include", "include", "include", now)

	// Secure core first, then tor, then by country/city/load.
	first := result.Protonvpn.Servers[0]
	if first.SecureCore == nil || !*first.SecureCore {
		t.Errorf("want first server to be secure_core; got %+v", first)
	}
	// Find first non-secure-core: should be tor next (CH-TOR-1 → country Switzerland)
	for _, s := range result.Protonvpn.Servers {
		if s.SecureCore == nil {
			if s.Tor == nil || !*s.Tor {
				t.Errorf("after secure_core, first non-SC should be TOR; got %+v", s)
			}
			break
		}
	}
}

func TestTransform_FilterOnly(t *testing.T) {
	api := synthetic()
	now := time.Unix(1_700_000_000, 0)
	result, _ := Transform(api, "exclude", "only", "include", "include", now)
	// Only IS-US (secure core) — has OVPN + WG = 2
	if got := len(result.Protonvpn.Servers); got != 2 {
		t.Errorf("secure_core=only: want 2, got %d", got)
	}
	for _, s := range result.Protonvpn.Servers {
		if s.SecureCore == nil || !*s.SecureCore {
			t.Errorf("non-secure-core leaked through secure_core=only: %+v", s)
		}
	}
}

func TestTransform_FilterExclude(t *testing.T) {
	api := synthetic()
	now := time.Unix(1_700_000_000, 0)
	result, _ := Transform(api, "exclude", "exclude", "exclude", "exclude", now)
	// Exclude SC, TOR, free → only US-NY (1 OVPN + 1 WG) — DE-1 is disabled
	for _, s := range result.Protonvpn.Servers {
		if s.SecureCore != nil {
			t.Errorf("secure_core leaked: %+v", s)
		}
		if s.Tor != nil {
			t.Errorf("tor leaked: %+v", s)
		}
		if s.Free != nil {
			t.Errorf("free leaked: %+v", s)
		}
	}
}

func TestTransform_IPv6Include(t *testing.T) {
	api := synthetic()
	now := time.Unix(1_700_000_000, 0)
	result, _ := Transform(api, "include", "include", "include", "include", now)
	foundIPv6 := false
	for _, s := range result.Protonvpn.Servers {
		if s.ServerName == "IS-US#1" {
			if len(s.IPs) != 2 {
				t.Errorf("want IS-US to have 2 IPs (v4+v6); got %d", len(s.IPs))
			}
			foundIPv6 = true
		}
	}
	if !foundIPv6 {
		t.Errorf("IS-US not in output")
	}
}

func TestTransform_IPv6Only(t *testing.T) {
	api := synthetic()
	now := time.Unix(1_700_000_000, 0)
	result, _ := Transform(api, "only", "include", "include", "include", now)
	for _, s := range result.Protonvpn.Servers {
		if s.ServerName != "IS-US#1" {
			t.Errorf("ipv6=only leaked non-v6 server: %+v", s)
		}
	}
}

func TestTransform_PortForwardOnP2P(t *testing.T) {
	api := synthetic()
	now := time.Unix(1_700_000_000, 0)
	result, _ := Transform(api, "exclude", "include", "include", "include", now)
	for _, s := range result.Protonvpn.Servers {
		if s.ServerName == "US-NY#1" {
			if s.PortForward == nil || !*s.PortForward {
				t.Errorf("US-NY has Features=P2P; want port_forward=true; got %+v", s)
			}
		}
	}
}

func TestTransform_DeduplicationKeepsSecureCore(t *testing.T) {
	// Build a tiny fixture where two SC servers share an EntryIP — they
	// should NOT be deduplicated (Python rule).
	raw := `{
		"LogicalServers": [
			{
				"Name": "IS-US#1", "City": "Reykjavik", "Features": 1, "Tier": 2, "Load": 10,
				"Servers": [
					{"EntryIP": "9.9.9.9", "Domain": "is-us.example.com", "Status": 1}
				]
			},
			{
				"Name": "IS-CH#1", "City": "Reykjavik", "Features": 1, "Tier": 2, "Load": 12,
				"Servers": [
					{"EntryIP": "9.9.9.9", "Domain": "is-ch.example.com", "Status": 1}
				]
			}
		]
	}`
	api, err := proton.DecodeAPI([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	result, _ := Transform(api, "exclude", "include", "include", "include", time.Now())
	if got := len(result.Protonvpn.Servers); got != 2 {
		t.Errorf("secure-core dedupe MUST NOT apply; want 2 entries, got %d", got)
	}
}

func TestTransform_JSONOmitsFeatureFlagsWhenFalse(t *testing.T) {
	api := synthetic()
	now := time.Unix(1_700_000_000, 0)
	result, _ := Transform(api, "exclude", "include", "include", "include", now)
	// Find the NL-FREE OVPN entry — it has Features=0, Tier=0, so only "free"
	// should be present among the feature flags.
	var nlFree map[string]any
	out, _ := json.Marshal(result.Protonvpn.Servers)
	var arr []map[string]any
	_ = json.Unmarshal(out, &arr)
	for _, s := range arr {
		if s["server_name"] == "NL-FREE#1" && s["vpn"] == "openvpn" {
			nlFree = s
			break
		}
	}
	if nlFree == nil {
		t.Fatalf("NL-FREE not found")
	}
	if _, has := nlFree["tor"]; has {
		t.Errorf("free server should not have 'tor' field; got %+v", nlFree)
	}
	if _, has := nlFree["secure_core"]; has {
		t.Errorf("free server should not have 'secure_core' field")
	}
	if _, has := nlFree["port_forward"]; has {
		t.Errorf("non-p2p server should not have 'port_forward' field")
	}
	if v, has := nlFree["free"]; !has || v != true {
		t.Errorf("free server must have 'free':true; got %v", v)
	}
}

func TestTransform_StatsRows(t *testing.T) {
	api := synthetic()
	now := time.Unix(1_700_000_000, 0)
	_, stats := Transform(api, "exclude", "include", "include", "include", now)
	wantLabels := []string{
		"Physical servers", "Logical servers", "Servers with IPv6",
		"TOR servers", "Secure core servers", "Free servers",
		"P2P servers", "Streaming servers",
	}
	if len(stats.Rows) != len(wantLabels) {
		t.Fatalf("want %d rows, got %d", len(wantLabels), len(stats.Rows))
	}
	for i, want := range wantLabels {
		if stats.Rows[i].Label != want {
			t.Errorf("row %d: want label %q, got %q", i, want, stats.Rows[i].Label)
		}
	}
}

func TestValidateServersJSON_Valid(t *testing.T) {
	api := synthetic()
	result, _ := Transform(api, "exclude", "include", "include", "include", time.Now())
	out, _ := json.Marshal(result)
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	if err := ValidateServersJSON(m, "test"); err != nil {
		t.Errorf("valid result rejected: %v", err)
	}
}

func TestValidateServersJSON_Invalid(t *testing.T) {
	cases := []struct {
		name string
		data map[string]any
	}{
		{"missing version", map[string]any{}},
		{"version not int", map[string]any{"version": "1"}},
		{"provider not object", map[string]any{"version": 1, "x": "y"}},
		{"provider missing version", map[string]any{"version": 1, "x": map[string]any{}}},
		{"servers not list", map[string]any{
			"version": 1,
			"x": map[string]any{
				"version": 1, "timestamp": 1, "servers": "nope",
			},
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := ValidateServersJSON(c.data, "case"); err == nil {
				t.Errorf("want error, got nil")
			}
		})
	}
}
