// Package server hosts the web dashboard and the JSON control endpoints.
// Mirrors web.py — same endpoint contracts, same response shapes, same
// status codes, same 512-byte body cap.
package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ipromknight/proton-gluetun-updater/internal/auth"
	"github.com/ipromknight/proton-gluetun-updater/internal/state"
	"github.com/ipromknight/proton-gluetun-updater/internal/storage"
)

//go:embed index.html
var indexHTML []byte

// RefreshCooldown is the minimum interval between two /refresh-triggered
// fetches. Mirrors _REFRESH_COOLDOWN_SECS in web.py.
const RefreshCooldown = 5 * time.Minute

// MaxBodyBytes caps request body reads to prevent DoS. Matches the 512-byte
// limit applied in web.py's _read_http_request.
const MaxBodyBytes = 512

// ReprocessFunc is the callback invoked by POST /reprocess. Implementations
// re-run the transform against the latest cache and write the output files.
// Returning (false, nil) means "no cache file available" (→ 404).
type ReprocessFunc func() (bool, error)

// Deps is the wiring contract between the orchestrator and the HTTP layer.
// The scheduler owns force-fetch by setting ForceFetch (a single-slot signal
// channel) so the server stays stateless beyond its handlers.
type Deps struct {
	Status      *state.Status
	Broker      *auth.Broker
	ForceFetch  chan<- struct{}
	Reprocess   ReprocessFunc
	StoragePath string // resolved storage directory (parent of cacheDir/proton)
}

// New constructs an *http.Server bound to host:port with all routes wired.
// Caller is responsible for calling srv.Shutdown on stop.
func New(host string, port int, deps Deps) *http.Server {
	mux := http.NewServeMux()
	registerRoutes(mux, deps)
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
}

func registerRoutes(mux *http.ServeMux, deps Deps) {
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		snap := deps.Status.Snapshot()
		if snap.ConfigurationError || snap.TFA.NeedsIntervention {
			body := map[string]any{
				"healthy":               false,
				"configuration_error":   snap.ConfigurationError,
				"needs_tfa_intervention": snap.TFA.NeedsIntervention,
			}
			writeJSON(w, http.StatusServiceUnavailable, body)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"healthy": true})
	})

	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		// Only handle the literal root — other paths fall through to 404.
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexHTML)
	})

	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		writeStatus(w, deps)
	})

	mux.HandleFunc("POST /config", func(w http.ResponseWriter, r *http.Request) {
		handleConfig(w, r, deps)
	})

	mux.HandleFunc("POST /reprocess", func(w http.ResponseWriter, r *http.Request) {
		handleReprocess(w, r, deps)
	})

	mux.HandleFunc("POST /refresh", func(w http.ResponseWriter, r *http.Request) {
		handleRefresh(w, r, deps)
	})

	mux.HandleFunc("POST /2fa", func(w http.ResponseWriter, r *http.Request) {
		handleTFA(w, r, deps)
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	data, err := json.Marshal(body)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeJSONRaw(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeText(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// readBody enforces the 512-byte cap that the Python parser applies in
// _read_http_request. Anything beyond MaxBodyBytes is silently discarded.
func readBody(r *http.Request) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes))
}

func fmtUptime(start time.Time) string {
	secs := int(time.Since(start).Seconds())
	h, rem := secs/3600, secs%3600
	m, s := rem/60, rem%60
	return fmt.Sprintf("%dh %dm %ds", h, m, s)
}

func fmtTS(ts *time.Time) any {
	if ts == nil {
		return nil
	}
	return ts.Local().Format("2006-01-02 15:04:05")
}

func tsOrNil(ts *time.Time) any {
	if ts == nil {
		return nil
	}
	return ts.Unix()
}

func intPtrOrNil(p *int) any {
	if p == nil {
		return nil
	}
	return *p
}

func boolPtrOrNil(p *bool) any {
	if p == nil {
		return nil
	}
	return *p
}

func writeStatus(w http.ResponseWriter, deps Deps) {
	snap := deps.Status.Snapshot()

	payload := map[string]any{
		"state":                  snap.State,
		"uptime":                 fmtUptime(snap.StartTime),
		"last_run_time":          tsOrNil(snap.LastRunTime),
		"next_run_time":          tsOrNil(snap.NextRunTime),
		"last_run":               fmtTS(snap.LastRunTime),
		"next_run":               fmtTS(snap.NextRunTime),
		"server_count":           intPtrOrNil(snap.LastServerCount),
		"run_count":              snap.RunCount,
		"last_error":             nilIfEmpty(snap.LastError),
		"tfa_waiting":            deps.Broker.Waiting(),
		"tfa_required":           boolPtrOrNil(snap.TFA.Required),
		"tfa_message":            nilIfEmpty(deps.Broker.Message()),
		"configuration_error":    snap.ConfigurationError,
		"stats":                  snap.LastStats,
		"needs_tfa_intervention": snap.TFA.NeedsIntervention,
		"reauth_failures":        snap.TFA.ReauthFailures,
		"ipv6_routable":          boolPtrOrNil(snap.IPv6Routable),
		"config": map[string]any{
			"ip6":          snap.Config.IP6,
			"secure_core":  snap.Config.SecureCore,
			"tor":          snap.Config.Tor,
			"free_tier":    snap.Config.FreeTier,
			"gluetun_json": snap.Config.GluetunJSON,
			"auto_fetch":   snap.Config.AutoFetch,
		},
	}
	writeJSON(w, http.StatusOK, payload)
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// parseFormCapped parses a form-encoded body with the same 512-byte limit
// the Python implementation applies. Returns the parsed query values.
func parseFormCapped(r *http.Request) (map[string][]string, error) {
	body, err := readBody(r)
	if err != nil {
		return nil, err
	}
	// Reset the body for url.ParseQuery via http.Request.ParseForm-like path.
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	return r.PostForm, nil
}

func handleConfig(w http.ResponseWriter, r *http.Request, deps Deps) {
	form, err := parseFormCapped(r)
	if err != nil {
		writeText(w, http.StatusBadRequest, "Invalid form body")
		return
	}

	// Lock once for the whole read-modify-write cycle.
	deps.Status.Lock()
	current := deps.Status.Config

	// Support partial updates: keys absent from the form body keep their
	// current value. Mirrors web.py.
	type field struct {
		key string
		get func() string
		set func(string)
	}
	fields := []field{
		{"ip6", func() string { return current.IP6 }, func(v string) { current.IP6 = v }},
		{"secure_core", func() string { return current.SecureCore }, func(v string) { current.SecureCore = v }},
		{"tor", func() string { return current.Tor }, func(v string) { current.Tor = v }},
		{"free_tier", func() string { return current.FreeTier }, func(v string) { current.FreeTier = v }},
		{"gluetun_json", func() string { return current.GluetunJSON }, func(v string) { current.GluetunJSON = v }},
		{"auto_fetch", func() string { return current.AutoFetch }, func(v string) { current.AutoFetch = v }},
	}

	var errs []string
	for _, f := range fields {
		vals, ok := form[f.key]
		if !ok || len(vals) == 0 {
			continue
		}
		v := strings.ToLower(strings.TrimSpace(vals[0]))
		valid := false
		for _, c := range storage.FilterChoices[f.key] {
			if c == v {
				valid = true
				break
			}
		}
		if !valid {
			errs = append(errs, fmt.Sprintf("'%s' must be one of %v, got '%s'",
				f.key, storage.FilterChoices[f.key], v))
			continue
		}
		f.set(v)
	}

	if len(errs) > 0 {
		deps.Status.Unlock()
		writeText(w, http.StatusBadRequest, strings.Join(errs, "; "))
		return
	}

	if deps.Status.CacheDir == "" {
		deps.Status.Unlock()
		writeText(w, http.StatusServiceUnavailable, "Storage path not yet initialised.")
		return
	}
	cacheDir := deps.Status.CacheDir

	deps.Status.Config = current
	deps.Status.Unlock()

	if err := storage.SaveConfig(filepath.Join(cacheDir, "config.yaml"), current); err != nil {
		slog.Error("could not persist config", "error", err)
		writeText(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONRaw(w, http.StatusOK, []byte(`{"ok":true}`))
}

func handleReprocess(w http.ResponseWriter, r *http.Request, deps Deps) {
	snap := deps.Status.Snapshot()
	if snap.CacheDir == "" {
		writeText(w, http.StatusServiceUnavailable, "Storage path not yet initialised.")
		return
	}
	switch snap.State {
	case state.Running, state.Authenticating, state.WaitingTFA:
		writeText(w, http.StatusConflict, "An update is already in progress.")
		return
	}
	ok, err := deps.Reprocess()
	if err != nil {
		slog.Error("reprocess error", "error", err)
		writeText(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeText(w, http.StatusNotFound, "No cached server list found — use Fetch Now first.")
		return
	}
	writeJSONRaw(w, http.StatusOK, []byte(`{"ok":true}`))
}

func handleRefresh(w http.ResponseWriter, r *http.Request, deps Deps) {
	snap := deps.Status.Snapshot()
	switch snap.State {
	case state.Sleeping, state.Idle, state.Error:
		// Cooldown is measured from LastRunTime — matches web.py.
		var elapsed time.Duration
		if snap.LastRunTime != nil {
			elapsed = time.Since(*snap.LastRunTime)
		} else {
			elapsed = RefreshCooldown
		}
		if elapsed < RefreshCooldown {
			retryAfter := int((RefreshCooldown - elapsed).Seconds()) + 1
			w.Header().Set("Retry-After", fmt.Sprintf("%d", retryAfter))
			writeText(w, http.StatusTooManyRequests,
				fmt.Sprintf("Cooldown active — last fetch was %ds ago. Try again in %ds.",
					int(elapsed.Seconds()), retryAfter))
			return
		}
		select {
		case deps.ForceFetch <- struct{}{}:
		default:
			// signal already pending — that's fine
		}
		writeJSONRaw(w, http.StatusOK, []byte(`{"ok":true}`))
	case state.Running, state.Authenticating, state.WaitingTFA:
		writeText(w, http.StatusConflict, "An update is already in progress.")
	default:
		writeText(w, http.StatusServiceUnavailable, "Not ready yet.")
	}
}

var tfaCodeRE = regexp.MustCompile(`^\d{6,8}$`)

func handleTFA(w http.ResponseWriter, r *http.Request, deps Deps) {
	form, err := parseFormCapped(r)
	if err != nil {
		writeText(w, http.StatusBadRequest, "Invalid form body")
		return
	}
	raw := ""
	if vs, ok := form["code"]; ok && len(vs) > 0 {
		raw = vs[0]
	}
	// strip all whitespace (matches Python "".join(form.get("code")...split()))
	code := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, raw)
	if !tfaCodeRE.MatchString(code) {
		writeText(w, http.StatusBadRequest, "Invalid 2FA code: must be 6–8 digits.")
		return
	}
	if !deps.Broker.Submit(code) {
		writeText(w, http.StatusBadRequest, "Not currently waiting for a 2FA code.")
		return
	}
	writeJSONRaw(w, http.StatusOK, []byte(`{"ok":true}`))
}

// Run starts the HTTP server in a goroutine. The returned shutdown function
// gracefully stops the server with a short timeout. Useful in main.go.
func Run(srv *http.Server, ready *sync.WaitGroup) {
	if ready != nil {
		ready.Done()
	}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("web server failed", "error", err)
	}
}

// Shutdown gracefully stops the server with a 5 s drain timeout.
func Shutdown(srv *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		slog.Warn("web server shutdown error", "error", err)
	}
}
