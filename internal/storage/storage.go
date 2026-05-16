// Package storage owns all filesystem I/O: the persistent filter config
// (config.yaml), the raw API response cache (serverlist.<epoch>.json with
// 3-file rotation), and the atomic write helper. Mirrors storage.py.
package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// CacheMaxAge is the freshness window for the raw API cache. After this,
// the next scheduler tick will fetch a fresh copy. Mirrors _CACHE_MAX_AGE_SECONDS.
const CacheMaxAge = 12 * time.Hour

// Config is the persisted filter / mode configuration. The field names map
// directly to the YAML keys produced by the Python implementation.
type Config struct {
	IP6         string `yaml:"ip6"`
	SecureCore  string `yaml:"secure_core"`
	Tor         string `yaml:"tor"`
	FreeTier    string `yaml:"free_tier"`
	GluetunJSON string `yaml:"gluetun_json"`
	AutoFetch   string `yaml:"auto_fetch"`
}

// FilterDefaults is the source-of-truth default value for each key. Used both
// to seed a brand-new config.yaml and to fall back when an existing file
// contains an invalid value.
var FilterDefaults = Config{
	IP6:         "exclude",
	SecureCore:  "include",
	Tor:         "include",
	FreeTier:    "include",
	GluetunJSON: "none",
	AutoFetch:   "off",
}

// FilterChoices is the set of valid values for each config key.
var FilterChoices = map[string][]string{
	"ip6":          {"include", "exclude", "only"},
	"secure_core":  {"include", "exclude", "only"},
	"tor":          {"include", "exclude", "only"},
	"free_tier":    {"include", "exclude", "only"},
	"gluetun_json": {"none", "replace", "update"},
	"auto_fetch":   {"off", "on"},
}

func inChoices(key, value string) bool {
	for _, c := range FilterChoices[key] {
		if c == value {
			return true
		}
	}
	return false
}

// AtomicWrite writes content to path via a temp file in the same directory
// followed by an os.Rename. Mirrors _atomic_write — same temp-file semantics,
// same cleanup-on-error.
func AtomicWrite(path string, content []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".*.tmp")
	if err != nil {
		return fmt.Errorf("create temp: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

// configHeader is the comment block that lives at the top of config.yaml.
// Reproduced byte-for-byte from storage.py so the file output is identical.
const configHeader = `# ProtonVPN Gluetun Updater — filter configuration
# ip6, secure_core, tor, free_tier: include | exclude | only
# gluetun_json: none | replace | update
# auto_fetch: off (run once, fetch manually) | on (recurring fetch with session keep-alive)
`

// SaveConfig writes config to <dir>/config.yaml with the header comment.
// YAML keys are sorted alphabetically to match the Python sort_keys=True flag.
func SaveConfig(configFile string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(configFile), 0o755); err != nil {
		return err
	}
	// yaml.v3 by default emits keys in the order of the struct fields. To get
	// alphabetically sorted output (matching Python's sort_keys=True), build
	// an explicit ordered map.
	type kv struct {
		k, v string
	}
	pairs := []kv{
		{"auto_fetch", c.AutoFetch},
		{"free_tier", c.FreeTier},
		{"gluetun_json", c.GluetunJSON},
		{"ip6", c.IP6},
		{"secure_core", c.SecureCore},
		{"tor", c.Tor},
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].k < pairs[j].k })

	var buf strings.Builder
	buf.WriteString(configHeader)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	node := yaml.Node{Kind: yaml.MappingNode}
	for _, p := range pairs {
		node.Content = append(node.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: p.k},
			&yaml.Node{Kind: yaml.ScalarNode, Value: p.v, Style: 0},
		)
	}
	if err := enc.Encode(&node); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return AtomicWrite(configFile, []byte(buf.String()))
}

// LoadOrCreateConfig loads <cacheDir>/config.yaml, seeding it from envDefaults
// if absent. Invalid values are silently replaced with the package default,
// and the file is rewritten in place — matches Python's _load_or_create_filter_config.
func LoadOrCreateConfig(cacheDir string, envDefaults Config) (Config, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return FilterDefaults, err
	}
	configFile := filepath.Join(cacheDir, "config.yaml")

	if _, err := os.Stat(configFile); errors.Is(err, fs.ErrNotExist) {
		// First run: seed from env, then persist.
		seed := mergeWithEnvDefaults(envDefaults)
		if err := SaveConfig(configFile, seed); err != nil {
			return seed, err
		}
		slog.Info("created filter config", "path", configFile)
		return seed, nil
	}

	data, err := os.ReadFile(configFile)
	if err != nil {
		slog.Warn("could not read config.yaml — using defaults", "error", err)
		return FilterDefaults, nil
	}

	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		slog.Warn("could not parse config.yaml — using defaults", "error", err)
		return FilterDefaults, nil
	}

	needsRewrite := false
	cfg := FilterDefaults

	for _, key := range []string{"ip6", "secure_core", "tor", "free_tier", "gluetun_json", "auto_fetch"} {
		var current string
		switch key {
		case "ip6":
			current = cfg.IP6
		case "secure_core":
			current = cfg.SecureCore
		case "tor":
			current = cfg.Tor
		case "free_tier":
			current = cfg.FreeTier
		case "gluetun_json":
			current = cfg.GluetunJSON
		case "auto_fetch":
			current = cfg.AutoFetch
		}
		raw_val, present := raw[key]
		got := current
		if present {
			got = strings.ToLower(fmt.Sprint(raw_val))
		}
		if !inChoices(key, got) {
			slog.Warn("invalid config.yaml value", "key", key, "got", got, "using", current)
			got = current
			needsRewrite = true
		}
		switch key {
		case "ip6":
			cfg.IP6 = got
		case "secure_core":
			cfg.SecureCore = got
		case "tor":
			cfg.Tor = got
		case "free_tier":
			cfg.FreeTier = got
		case "gluetun_json":
			cfg.GluetunJSON = got
		case "auto_fetch":
			cfg.AutoFetch = got
		}
	}

	// Detect unknown keys — Python removes them by rewriting.
	known := map[string]struct{}{
		"ip6": {}, "secure_core": {}, "tor": {}, "free_tier": {},
		"gluetun_json": {}, "auto_fetch": {},
	}
	for k := range raw {
		if _, ok := known[k]; !ok {
			needsRewrite = true
			break
		}
	}
	if needsRewrite {
		if err := SaveConfig(configFile, cfg); err != nil {
			return cfg, err
		}
	}
	return cfg, nil
}

// mergeWithEnvDefaults validates env-provided defaults against FilterChoices,
// falling back to the package default for any value that doesn't match.
func mergeWithEnvDefaults(env Config) Config {
	out := FilterDefaults
	if inChoices("ip6", env.IP6) {
		out.IP6 = env.IP6
	}
	if inChoices("secure_core", env.SecureCore) {
		out.SecureCore = env.SecureCore
	}
	if inChoices("tor", env.Tor) {
		out.Tor = env.Tor
	}
	if inChoices("free_tier", env.FreeTier) {
		out.FreeTier = env.FreeTier
	}
	if inChoices("gluetun_json", env.GluetunJSON) {
		out.GluetunJSON = env.GluetunJSON
	}
	if inChoices("auto_fetch", env.AutoFetch) {
		out.AutoFetch = env.AutoFetch
	}
	return out
}

// CachedAPI is the value returned by LoadCachedAPI / LoadLatestAPICache. The
// scheduler uses Path's epoch suffix to derive the cache age.
type CachedAPI struct {
	Data []byte // raw JSON bytes
	Path string // absolute path on disk
	TS   int64  // epoch seconds parsed from the filename
}

func cacheGlob(storagePath string) (string, []string, error) {
	cacheDir := filepath.Join(storagePath, "proton")
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return cacheDir, nil, nil
		}
		return cacheDir, nil, err
	}
	var files []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, "serverlist.") && strings.HasSuffix(name, ".json") {
			files = append(files, filepath.Join(cacheDir, name))
		}
	}
	sort.Strings(files)
	return cacheDir, files, nil
}

func parseEpoch(path string) (int64, bool) {
	base := filepath.Base(path)
	stem := strings.TrimSuffix(base, ".json")
	// stem is e.g. "serverlist.1700000000"
	parts := strings.SplitN(stem, ".", 2)
	if len(parts) != 2 {
		return 0, false
	}
	n, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// LoadCachedAPI returns the most recent cache file whose epoch suffix is
// younger than CacheMaxAge, or nil if none qualifies. The data is returned
// as raw JSON bytes so callers can decode lazily.
func LoadCachedAPI(storagePath string) (*CachedAPI, error) {
	_, files, err := cacheGlob(storagePath)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	// iterate newest-first
	for i := len(files) - 1; i >= 0; i-- {
		ts, ok := parseEpoch(files[i])
		if !ok {
			continue
		}
		age := now.Sub(time.Unix(ts, 0))
		if age < CacheMaxAge {
			data, err := os.ReadFile(files[i])
			if err != nil {
				continue
			}
			return &CachedAPI{Data: data, Path: files[i], TS: ts}, nil
		}
	}
	return nil, nil
}

// LoadLatestAPICache returns the most recent cache file regardless of age.
// Used by /reprocess so that re-applying filters to old data still works.
func LoadLatestAPICache(storagePath string) (*CachedAPI, error) {
	_, files, err := cacheGlob(storagePath)
	if err != nil {
		return nil, err
	}
	for i := len(files) - 1; i >= 0; i-- {
		ts, ok := parseEpoch(files[i])
		if !ok {
			continue
		}
		data, err := os.ReadFile(files[i])
		if err != nil {
			continue
		}
		return &CachedAPI{Data: data, Path: files[i], TS: ts}, nil
	}
	return nil, nil
}

// SaveAPICache persists raw JSON bytes to <storagePath>/proton/serverlist.<epoch>.json
// and rotates out everything except the 3 newest files.
func SaveAPICache(storagePath string, data []byte) (string, error) {
	cacheDir := filepath.Join(storagePath, "proton")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return "", err
	}
	ts := time.Now().Unix()
	dest := filepath.Join(cacheDir, fmt.Sprintf("serverlist.%d.json", ts))
	if err := os.WriteFile(dest, data, 0o644); err != nil {
		return "", err
	}
	slog.Info("saved API response", "path", dest)

	_, files, _ := cacheGlob(storagePath)
	if len(files) > 3 {
		for _, old := range files[:len(files)-3] {
			if err := os.Remove(old); err == nil {
				slog.Info("rotated out old cache file", "name", filepath.Base(old))
			}
		}
	}
	return dest, nil
}

// JSONIndent2 marshals v as pretty-printed JSON with 2-space indent, matching
// the Python output. Used by both the orchestrator (servers-proton.json) and
// the reprocess path.
func JSONIndent2(v any) ([]byte, error) {
	return json.MarshalIndent(v, "", "  ")
}
