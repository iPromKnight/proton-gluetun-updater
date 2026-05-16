package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAtomicWrite_CreatesFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")
	if err := AtomicWrite(path, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Errorf("want 'hello'; got %q", got)
	}
}

func TestAtomicWrite_NoTempLeftover(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.txt")
	if err := AtomicWrite(path, []byte("x")); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("want 1 file (final), got %d: %v", len(entries), entries)
	}
}

func TestSaveAPICache_Rotation(t *testing.T) {
	dir := t.TempDir()
	// Pre-seed 3 old cache files so the new one triggers rotation of the oldest.
	cacheDir := filepath.Join(dir, "proton")
	_ = os.MkdirAll(cacheDir, 0o755)
	for _, ts := range []int64{1000, 2000, 3000} {
		path := filepath.Join(cacheDir, fmt.Sprintf("serverlist.%d.json", ts))
		if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Write a new cache file
	if _, err := SaveAPICache(dir, []byte(`{"new":true}`)); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(cacheDir)
	if len(entries) != 3 {
		t.Errorf("want 3 cache files after rotation; got %d: %v", len(entries), entries)
	}
	// The oldest (ts=1000) must be gone.
	if _, err := os.Stat(filepath.Join(cacheDir, "serverlist.1000.json")); err == nil {
		t.Errorf("oldest cache file should have been rotated out")
	}
}

func TestLoadCachedAPI_FreshOnly(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "proton")
	_ = os.MkdirAll(cacheDir, 0o755)
	// One ancient (24 h), one fresh (1 min).
	ancient := time.Now().Add(-24 * time.Hour).Unix()
	fresh := time.Now().Add(-1 * time.Minute).Unix()
	for _, ts := range []int64{ancient, fresh} {
		path := filepath.Join(cacheDir, fmt.Sprintf("serverlist.%d.json", ts))
		_ = os.WriteFile(path, []byte(`{"ts":1}`), 0o644)
	}
	got, err := LoadCachedAPI(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatalf("want a fresh cache hit; got nil")
	}
	if got.TS != fresh {
		t.Errorf("want fresh ts=%d; got %d", fresh, got.TS)
	}
}

func TestLoadCachedAPI_NoneFresh(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "proton")
	_ = os.MkdirAll(cacheDir, 0o755)
	ancient := time.Now().Add(-24 * time.Hour).Unix()
	_ = os.WriteFile(filepath.Join(cacheDir, fmt.Sprintf("serverlist.%d.json", ancient)),
		[]byte("{}"), 0o644)
	got, err := LoadCachedAPI(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Errorf("want nil (no fresh cache); got %+v", got)
	}
}

func TestLoadLatestAPICache_IgnoresAge(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "proton")
	_ = os.MkdirAll(cacheDir, 0o755)
	ancient := time.Now().Add(-24 * time.Hour).Unix()
	_ = os.WriteFile(filepath.Join(cacheDir, fmt.Sprintf("serverlist.%d.json", ancient)),
		[]byte("{}"), 0o644)
	got, err := LoadLatestAPICache(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Errorf("want a hit (even though stale); got nil")
	}
}

func TestLoadOrCreateConfig_SeedsFromEnv(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "proton")
	env := Config{
		IP6: "include", SecureCore: "exclude", Tor: "only",
		FreeTier: "exclude", GluetunJSON: "update", AutoFetch: "on",
	}
	got, err := LoadOrCreateConfig(cacheDir, env)
	if err != nil {
		t.Fatal(err)
	}
	if got != env {
		t.Errorf("seed mismatch; want %+v got %+v", env, got)
	}
	// File must exist and round-trip
	if _, err := os.Stat(filepath.Join(cacheDir, "config.yaml")); err != nil {
		t.Errorf("config.yaml not created: %v", err)
	}
	got2, err := LoadOrCreateConfig(cacheDir, FilterDefaults)
	if err != nil {
		t.Fatal(err)
	}
	if got2 != env {
		t.Errorf("round-trip mismatch; want %+v got %+v", env, got2)
	}
}

func TestLoadOrCreateConfig_InvalidValueFallsBack(t *testing.T) {
	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "proton")
	_ = os.MkdirAll(cacheDir, 0o755)
	// Write a config with a bogus value
	_ = os.WriteFile(filepath.Join(cacheDir, "config.yaml"),
		[]byte("ip6: bogus\nsecure_core: include\ntor: include\nfree_tier: include\ngluetun_json: none\nauto_fetch: off\n"),
		0o644)
	got, err := LoadOrCreateConfig(cacheDir, FilterDefaults)
	if err != nil {
		t.Fatal(err)
	}
	if got.IP6 != "exclude" {
		t.Errorf("invalid ip6 should fall back to 'exclude'; got %q", got.IP6)
	}
}
