// Package scheduler runs the main fetch/transform/write loop. It owns the
// force-fetch signal channel and the auto-fetch jitter timing. Mirrors the
// orchestration logic in protonvpn_gluetun_updater.py's main().
package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"os"
	"path/filepath"
	"time"

	"github.com/ipromknight/proton-gluetun-updater/internal/auth"
	"github.com/ipromknight/proton-gluetun-updater/internal/proton"
	"github.com/ipromknight/proton-gluetun-updater/internal/state"
	"github.com/ipromknight/proton-gluetun-updater/internal/storage"
	"github.com/ipromknight/proton-gluetun-updater/internal/transform"
)

// Config bundles the inputs needed to run a fetch cycle.
type Config struct {
	Username     string
	Password     string
	StoragePath  string
	DeferAuth    bool
	Status       *state.Status
	Auth         *auth.Orchestrator
	ForceFetch   <-chan struct{}
}

// Scheduler is the running fetch loop.
type Scheduler struct {
	cfg Config
}

// New wires up a Scheduler with the given config.
func New(cfg Config) *Scheduler {
	return &Scheduler{cfg: cfg}
}

// Run blocks until ctx is cancelled. Mirrors the structure of the Python main
// loop: optional initial cache-skip, force-fetch handling, error backoff,
// post-fetch sleep with jitter.
func (s *Scheduler) Run(ctx context.Context) {
	cfg := s.cfg

	// If deferred auth, sit idle until the first force-fetch.
	authenticated := !cfg.DeferAuth
	if cfg.DeferAuth {
		cfg.Status.SetState(state.Idle)
		slog.Info("DEFER_AUTH: skipping startup authentication — use Fetch Now to connect")
	}

	firstRun := true
	// pendingForce carries a force signal across loop iterations when
	// waitForWakeup consumed the signal but the outer loop hasn't yet acted
	// on it. Without this the channel-drain on each iteration would lose the
	// signal and the scheduler would fall back to using the cache — making
	// /refresh indistinguishable from /reprocess. See bug #1.
	pendingForce := false

	for ctx.Err() == nil {
		// Drain any pending force signal before deciding what to do.
		force := pendingForce
		pendingForce = false
		select {
		case <-cfg.ForceFetch:
			force = true
		default:
		}

		// Deferred-auth gate: if not yet authenticated and not forced, sit idle.
		if !authenticated && !force {
			cfg.Status.SetState(state.Idle)
			wokeForce, ok := waitForWakeup(ctx, cfg.ForceFetch, 0)
			if !ok {
				return
			}
			pendingForce = wokeForce
			continue
		}
		if !authenticated && force {
			// First manual trigger after DEFER_AUTH — fall through to fetch
			authenticated = true
		}

		// First-run cache-skip: if a cache file < 12 h exists and not forced,
		// don't fetch; populate stats from cache and slip straight to sleep.
		if firstRun && !force {
			if cached, _ := storage.LoadCachedAPI(cfg.StoragePath); cached != nil {
				if applyCacheStats(cfg, cached) {
					firstRun = false
					goto post
				}
			}
		}

		// Normal fetch path.
		firstRun = false
		if err := runFetch(ctx, cfg, force); err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return
			}
			slog.Error("fetch failed, backing off 5 min", "error", err)
			cfg.Status.SetError(err.Error())
			wokeForce, ok := waitForWakeup(ctx, cfg.ForceFetch, 5*time.Minute)
			if !ok {
				return
			}
			pendingForce = wokeForce
			continue
		}

	post:
		if ctx.Err() != nil {
			return
		}

		cfg.Status.RLock()
		mode := cfg.Status.Config.AutoFetch
		cfg.Status.RUnlock()

		if mode == "off" {
			cfg.Status.Lock()
			cfg.Status.State = state.Idle
			cfg.Status.NextRunTime = nil
			cfg.Status.Unlock()
			slog.Info("idle — use Fetch Now to update")
			wokeForce, ok := waitForWakeup(ctx, cfg.ForceFetch, 0)
			if !ok {
				return
			}
			pendingForce = wokeForce
			continue
		}

		// Auto-fetch: sleep until cache age = 12 h, plus 0-4 h jitter.
		sleepDur := computeSleep(cfg.StoragePath)
		next := time.Now().Add(sleepDur)
		cfg.Status.Lock()
		cfg.Status.State = state.Sleeping
		cfg.Status.NextRunTime = &next
		cfg.Status.Unlock()
		slog.Info("sleeping until next fetch", "duration", sleepDur, "next_run", next.Format(time.RFC3339))
		wokeForce, ok := waitForWakeup(ctx, cfg.ForceFetch, sleepDur)
		if !ok {
			return
		}
		pendingForce = wokeForce
	}
}

// runFetch executes a single fetch + transform + write cycle.
func runFetch(ctx context.Context, cfg Config, force bool) error {
	cfg.Status.Lock()
	cfg.Status.State = state.Running
	cfg.Status.LastError = ""
	cfg.Status.NextRunTime = nil
	curCfg := cfg.Status.Config
	cfg.Status.Unlock()

	var apiBytes []byte
	var cachePath string
	fetchedFresh := false

	// Try cache first (skipped on force).
	if !force {
		if cached, _ := storage.LoadCachedAPI(cfg.StoragePath); cached != nil {
			ageMin := int(time.Since(time.Unix(cached.TS, 0)).Minutes())
			slog.Info("using cached server list", "age_min", ageMin, "path", filepath.Base(cached.Path))
			apiBytes = cached.Data
			cachePath = cached.Path
		}
	} else {
		slog.Info("force-fetch requested — bypassing cache")
	}

	if apiBytes == nil {
		// Cold path: invoke auth helper.
		cfg.Status.SetState(state.Authenticating)
		tfaTimeout := 15 * time.Minute
		if cfg.Status.Snapshot().RunCount > 0 {
			tfaTimeout = 5 * time.Minute
		}
		raw, err := cfg.Auth.Fetch(ctx, auth.FetchOptions{
			Username:   cfg.Username,
			Password:   cfg.Password,
			TFATimeout: tfaTimeout,
			OnWaitingForCode: func() {
				cfg.Status.SetState(state.WaitingTFA)
				t := true
				cfg.Status.Lock()
				cfg.Status.TFA.Required = &t
				cfg.Status.Unlock()
			},
		})
		if err != nil {
			if errors.Is(err, auth.ErrTFATimeout) {
				cfg.Status.Lock()
				cfg.Status.TFA.NeedsIntervention = true
				cfg.Status.TFA.ReauthFailures++
				cfg.Status.Unlock()
			}
			return fmt.Errorf("auth/fetch: %w", err)
		}
		apiBytes = raw
		cfg.Status.Lock()
		cfg.Status.TFA.ReauthFailures = 0
		f := false
		if cfg.Status.TFA.Required == nil {
			cfg.Status.TFA.Required = &f
		}
		cfg.Status.Unlock()
		path, err := storage.SaveAPICache(cfg.StoragePath, apiBytes)
		if err != nil {
			slog.Warn("failed to write cache file", "error", err)
		} else {
			cachePath = path
		}
		fetchedFresh = true
	}
	_ = cachePath

	cfg.Status.SetState(state.Running)

	api, err := proton.DecodeAPI(apiBytes)
	if err != nil {
		return fmt.Errorf("decode API: %w", err)
	}

	result, stats := transform.Transform(api,
		curCfg.IP6, curCfg.SecureCore, curCfg.Tor, curCfg.FreeTier,
		time.Now(),
	)
	if err := writeOutputs(cfg.StoragePath, curCfg, result); err != nil {
		return err
	}

	now := time.Now()
	count := len(result.Protonvpn.Servers)
	cfg.Status.Lock()
	if fetchedFresh {
		cfg.Status.LastRunTime = &now
		cfg.Status.RunCount++
	}
	cfg.Status.LastServerCount = &count
	cfg.Status.LastStats = &stats
	cfg.Status.Unlock()
	return nil
}

// writeOutputs writes servers-proton.json and, depending on cfg.GluetunJSON,
// also touches servers.json. Mirrors the orchestration in
// protonvpn_gluetun_updater.run_update.
func writeOutputs(storagePath string, cfg storage.Config, result transform.Result) error {
	out, err := storage.JSONIndent2(result)
	if err != nil {
		return err
	}
	outFile := filepath.Join(storagePath, "servers-proton.json")
	if err := storage.AtomicWrite(outFile, out); err != nil {
		return err
	}
	slog.Info("wrote server list",
		"count", len(result.Protonvpn.Servers), "path", outFile)

	if cfg.GluetunJSON == "none" {
		return nil
	}

	serversJSON := filepath.Join(storagePath, "servers.json")
	// Round-trip the result through map[string]any so the validator can be
	// applied to both the new content and the existing file uniformly.
	var resultMap map[string]any
	if err := json.Unmarshal(out, &resultMap); err != nil {
		return err
	}
	if err := transform.ValidateServersJSON(resultMap, "servers-proton.json output"); err != nil {
		return err
	}
	if cfg.GluetunJSON == "replace" {
		if err := storage.AtomicWrite(serversJSON, out); err != nil {
			return err
		}
		slog.Info("replaced servers.json", "path", serversJSON)
		return nil
	}
	// update mode: merge protonvpn into existing
	existing := map[string]any{"version": float64(1)}
	data, err := os.ReadFile(serversJSON)
	if err == nil {
		var m map[string]any
		if jErr := json.Unmarshal(data, &m); jErr == nil {
			existing = m
		} else {
			slog.Warn("could not parse existing servers.json — creating fresh", "error", jErr)
		}
	}
	if err := transform.ValidateServersJSON(existing, "existing servers.json"); err != nil {
		return err
	}
	existing["protonvpn"] = resultMap["protonvpn"]
	merged, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		return err
	}
	var mergedCheck map[string]any
	if err := json.Unmarshal(merged, &mergedCheck); err != nil {
		return err
	}
	if err := transform.ValidateServersJSON(mergedCheck, "merged servers.json"); err != nil {
		return err
	}
	if err := storage.AtomicWrite(serversJSON, merged); err != nil {
		return err
	}
	slog.Info("updated protonvpn servers in servers.json", "path", serversJSON)
	return nil
}

// applyCacheStats populates LastRunTime, LastServerCount, and LastStats from a
// cache file when the orchestrator wants to skip the initial fetch.
func applyCacheStats(cfg Config, cached *storage.CachedAPI) bool {
	api, err := proton.DecodeAPI(cached.Data)
	if err != nil {
		slog.Warn("startup: could not decode cached API", "error", err)
		return false
	}
	cfg.Status.RLock()
	curCfg := cfg.Status.Config
	cfg.Status.RUnlock()
	_, stats := transform.Transform(api,
		curCfg.IP6, curCfg.SecureCore, curCfg.Tor, curCfg.FreeTier,
		time.Now(),
	)

	// Best-effort: read the existing servers-proton.json so we can report its
	// server count via /status without re-writing the file.
	outFile := filepath.Join(cfg.StoragePath, "servers-proton.json")
	data, err := os.ReadFile(outFile)
	if err != nil {
		slog.Warn("startup: could not populate stats from cache", "error", err)
		return false
	}
	var existing transform.Result
	if err := json.Unmarshal(data, &existing); err != nil {
		slog.Warn("startup: could not parse existing output", "error", err)
		return false
	}
	count := len(existing.Protonvpn.Servers)
	tsTime := time.Unix(cached.TS, 0)
	cfg.Status.Lock()
	cfg.Status.LastServerCount = &count
	cfg.Status.LastStats = &stats
	cfg.Status.LastRunTime = &tsTime
	cfg.Status.Unlock()
	ageMin := int(time.Since(tsTime).Minutes())
	slog.Info("startup: cache is fresh, skipping initial fetch", "age_min", ageMin)
	return true
}

// computeSleep returns the sleep duration after a successful fetch:
//   - if a cache file exists: max(60 s, cache_expires_in) + 0–4 h jitter
//   - otherwise: 12–36 h uniform random (matches Python fallback)
func computeSleep(storagePath string) time.Duration {
	cached, _ := storage.LoadLatestAPICache(storagePath)
	if cached != nil {
		cacheExpiresIn := storage.CacheMaxAge - time.Since(time.Unix(cached.TS, 0))
		base := cacheExpiresIn
		if base < 60*time.Second {
			base = 60 * time.Second
		}
		jitter := time.Duration(rand.Float64() * float64(4*time.Hour))
		return base + jitter
	}
	hours := 12 + rand.Float64()*24
	return time.Duration(hours * float64(time.Hour))
}

// waitForWakeup blocks until ctx is cancelled, a force-fetch arrives, or
// timeout fires (when timeout > 0). Pass timeout=0 to wait indefinitely.
// Returns (wokeViaForce, ok). ok is false only when ctx was cancelled
// (caller should exit); wokeViaForce is true when the wake-up was a
// force-fetch signal so the caller can propagate it into the next iteration's
// force flag. Without this, the signal would be consumed silently and the
// next runFetch call would fall back to the cache.
func waitForWakeup(ctx context.Context, force <-chan struct{}, timeout time.Duration) (bool, bool) {
	if timeout <= 0 {
		select {
		case <-ctx.Done():
			return false, false
		case <-force:
			return true, true
		}
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false, false
	case <-force:
		return true, true
	case <-t.C:
		return false, true
	}
}

// ReprocessFromCache re-runs the transform against the latest cache file and
// writes output files. Returns (false, nil) when no cache file exists (→ 404).
// Used as the http.Handler callback for POST /reprocess.
func ReprocessFromCache(storagePath string, status *state.Status) (bool, error) {
	cached, err := storage.LoadLatestAPICache(storagePath)
	if err != nil {
		return false, err
	}
	if cached == nil {
		return false, nil
	}
	api, err := proton.DecodeAPI(cached.Data)
	if err != nil {
		return false, fmt.Errorf("decode cached API: %w", err)
	}
	status.RLock()
	curCfg := status.Config
	status.RUnlock()
	result, stats := transform.Transform(api,
		curCfg.IP6, curCfg.SecureCore, curCfg.Tor, curCfg.FreeTier,
		time.Now(),
	)
	if err := writeOutputs(storagePath, curCfg, result); err != nil {
		return false, err
	}
	count := len(result.Protonvpn.Servers)
	status.Lock()
	status.LastServerCount = &count
	status.LastStats = &stats
	status.Unlock()
	return true, nil
}
