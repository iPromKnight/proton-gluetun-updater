// Command updater is the Go entrypoint for the ProtonVPN → Gluetun sync
// service. It mirrors protonvpn_gluetun_updater.py: same env vars, same
// defaults, same file outputs, same web dashboard. SRP authentication is
// delegated to auth_helper.py (invoked via os/exec) — see internal/auth.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ipromknight/proton-gluetun-updater/internal/auth"
	"github.com/ipromknight/proton-gluetun-updater/internal/scheduler"
	"github.com/ipromknight/proton-gluetun-updater/internal/server"
	"github.com/ipromknight/proton-gluetun-updater/internal/state"
	"github.com/ipromknight/proton-gluetun-updater/internal/storage"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	if err := run(); err != nil {
		slog.Error("fatal", "error", err)
		os.Exit(1)
	}
}

func run() error {
	username := envOrSecret("PROTON_USERNAME", "proton_username")
	password := envOrSecret("PROTON_PASSWORD", "proton_password")

	storagePath := os.Getenv("STORAGE_FILEPATH")
	if storagePath == "" {
		return errors.New("STORAGE_FILEPATH environment variable is required")
	}
	// If STORAGE_FILEPATH points at a file (has an extension), use its
	// parent directory — matches the Python behaviour exactly.
	if ext := filepath.Ext(storagePath); ext != "" {
		parent := filepath.Dir(storagePath)
		slog.Info("STORAGE_FILEPATH looks like a file path; using parent",
			"original", storagePath, "using", parent)
		storagePath = parent
	}

	envDefaults := storage.Config{
		IP6:         envThreeWay("IP6", "exclude"),
		SecureCore:  envThreeWay("SECURE_CORE", "include"),
		Tor:         envThreeWay("TOR", "include"),
		FreeTier:    envThreeWay("FREE_TIER", "include"),
		GluetunJSON: resolveGluetunJSON(),
		AutoFetch:   envEnum("AUTO_FETCH", "off", []string{"off", "on"}),
	}
	cacheDir := filepath.Join(storagePath, "proton")

	cfg, err := storage.LoadOrCreateConfig(cacheDir, envDefaults)
	if err != nil {
		slog.Warn("config load problem — using defaults where needed", "error", err)
	}

	webHost := getenvDefault("WEB_HOST", "127.0.0.1")
	webPort := 8080
	if raw := os.Getenv("WEB_PORT"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			webPort = n
		} else {
			slog.Warn("invalid WEB_PORT — using 8080", "got", raw)
		}
	}
	deferAuth := isTruthy(os.Getenv("DEFER_AUTH"))

	// Resolve auth helper path: prefer ./auth_helper.py next to the binary,
	// fall back to AUTH_HELPER env var. The Dockerfile lays them out side by side.
	helperPath := os.Getenv("AUTH_HELPER_PATH")
	if helperPath == "" {
		// Look up relative to the executable
		exe, err := os.Executable()
		if err == nil {
			candidate := filepath.Join(filepath.Dir(exe), "auth_helper.py")
			if _, err := os.Stat(candidate); err == nil {
				helperPath = candidate
			}
		}
	}
	if helperPath == "" {
		// Last resort: same directory as cwd
		helperPath = "auth_helper.py"
	}
	pythonBin := getenvDefault("PYTHON_BIN", "python3")

	st := state.NewStatus(cfg, cacheDir)
	st.IPv6Routable = boolPtr(probeIPv6())
	slog.Info("ipv6 routability", "routable", *st.IPv6Routable)

	broker := auth.NewBroker()
	helper := &auth.Helper{PythonBin: pythonBin, ScriptPath: helperPath}
	sessCache := auth.NewSessionCache(cacheDir)
	orchestrator := &auth.Orchestrator{
		Helper:       helper,
		SessionCache: sessCache,
		Broker:       broker,
	}

	forceCh := make(chan struct{}, 1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Signal handling: SIGINT / SIGTERM → ctx cancel → graceful shutdown.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		slog.Info("shutdown signal received")
		st.SetState(state.ShuttingDown)
		cancel()
	}()

	// HTTP server.
	deps := server.Deps{
		Status:      st,
		Broker:      broker,
		ForceFetch:  forceCh,
		Reprocess:   func() (bool, error) { return scheduler.ReprocessFromCache(storagePath, st) },
		StoragePath: storagePath,
	}
	srv := server.New(webHost, webPort, deps)
	var ready sync.WaitGroup
	ready.Add(1)
	go server.Run(srv, &ready)
	ready.Wait()
	slog.Info("web dashboard listening", "addr", srv.Addr)

	// Credential precheck (skipped under DEFER_AUTH) — same gating as Python.
	if !deferAuth {
		var missing []string
		if username == "" {
			missing = append(missing, "PROTON_USERNAME (env var or Docker secret: proton_username)")
		}
		if password == "" {
			missing = append(missing, "PROTON_PASSWORD (env var or Docker secret: proton_password)")
		}
		if len(missing) > 0 {
			msg := "Missing required credentials: " + strings.Join(missing, ", ") +
				". Restart the container after setting these environment variables or Docker secrets."
			slog.Error(msg)
			st.Lock()
			st.State = state.Error
			st.LastError = msg
			st.ConfigurationError = true
			st.Unlock()
			<-ctx.Done()
			server.Shutdown(srv)
			return nil
		}
	}

	sched := scheduler.New(scheduler.Config{
		Username:    username,
		Password:    password,
		StoragePath: storagePath,
		DeferAuth:   deferAuth,
		Status:      st,
		Auth:        orchestrator,
		ForceFetch:  forceCh,
	})
	doneSched := make(chan struct{})
	go func() {
		defer close(doneSched)
		sched.Run(ctx)
	}()

	<-ctx.Done()
	st.SetState(state.ShuttingDown)
	server.Shutdown(srv)
	select {
	case <-doneSched:
	case <-time.After(10 * time.Second):
		slog.Warn("scheduler did not exit cleanly within 10s")
	}
	slog.Info("shutdown complete")
	return nil
}

// envOrSecret reads value from environment first, then falls back to a Docker
// secret mounted at /run/secrets/<secret>. Mirrors _read_secret in protonvpn.py.
func envOrSecret(envKey, secretName string) string {
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	data, err := os.ReadFile("/run/secrets/" + secretName)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// envThreeWay returns the value of envKey lowercased if it's one of include /
// exclude / only; otherwise returns the supplied default.
func envThreeWay(envKey, def string) string {
	v := strings.ToLower(os.Getenv(envKey))
	switch v {
	case "include", "exclude", "only":
		return v
	default:
		return def
	}
}

// envEnum returns the lowercased env value if it's in allowed, otherwise def.
func envEnum(envKey, def string, allowed []string) string {
	v := strings.ToLower(os.Getenv(envKey))
	if v == "" {
		return def
	}
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	slog.Warn("invalid env value — using default", "key", envKey, "got", v, "default", def)
	return def
}

// resolveGluetunJSON applies the same precedence as the Python implementation:
// GLUETUN_SERVERS_JSON wins; if unset, REPLACE_GLUETUN_SERVERS_JSON is the
// legacy fallback (mapped to "replace" when truthy).
func resolveGluetunJSON() string {
	v := strings.ToLower(os.Getenv("GLUETUN_SERVERS_JSON"))
	if v == "" {
		legacy := strings.ToLower(os.Getenv("REPLACE_GLUETUN_SERVERS_JSON"))
		if legacy == "1" || legacy == "true" || legacy == "yes" {
			slog.Warn("REPLACE_GLUETUN_SERVERS_JSON is deprecated — use GLUETUN_SERVERS_JSON=replace")
			return "replace"
		}
		return "none"
	}
	switch v {
	case "none", "replace", "update":
		return v
	default:
		slog.Warn("invalid GLUETUN_SERVERS_JSON — using none", "got", v)
		return "none"
	}
}

func isTruthy(s string) bool {
	switch strings.ToLower(s) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func getenvDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// probeIPv6 reports whether the host has a routable IPv6 path. Uses a UDP
// connect to a Cloudflare IPv6 address — no packets are sent. Mirrors
// _probe_ipv6 in protonvpn_gluetun_updater.py.
func probeIPv6() bool {
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.Dial("udp6", "[2606:4700:4700::1111]:80")
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func boolPtr(b bool) *bool { return &b }
