package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"time"
)

// HelperResult is the parsed JSON written to auth_helper.py stdout on success.
// ServerList is the raw API response (top-level Proton object); Session is the
// opaque blob the helper hands back so the next invocation can skip SRP.
type HelperResult struct {
	ServerList json.RawMessage `json:"server_list"`
	Session    map[string]any  `json:"session"`
}

// HelperInput is the JSON shape the helper expects on stdin.
type HelperInput struct {
	Username string         `json:"username,omitempty"`
	Password string         `json:"password,omitempty"`
	TOTPCode string         `json:"totp_code,omitempty"`
	Session  map[string]any `json:"session,omitempty"`
}

// Need2FA is returned by RunHelper when the helper exits with code 2,
// signalling that the orchestrator must collect a TOTP code and retry.
var Need2FA = errors.New("2FA required")

// SessionExpired is returned by RunHelper when the helper exits with code 3,
// signalling that the cached session is no longer valid and a fresh
// credential-based login is required.
var SessionExpired = errors.New("session expired")

// Helper is the bound configuration for invoking auth_helper.py. python binary
// path and helper script path are injectable so tests can swap them.
type Helper struct {
	PythonBin  string // e.g. "python3"
	ScriptPath string // absolute path to auth_helper.py
}

// Run executes the helper with the given input. The supplied context controls
// the overall timeout — callers typically pass 15 min for startup auth and
// 5 min for re-auth, matching the Python TFA windows.
//
// Return contract:
//   - Exit 0  → HelperResult, nil
//   - Exit 2  → nil, Need2FA
//   - Exit 3  → nil, SessionExpired
//   - Other   → nil, error  (stderr from helper attached)
func (h *Helper) Run(ctx context.Context, in HelperInput) (*HelperResult, error) {
	inputJSON, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("marshal helper input: %w", err)
	}

	cmd := exec.CommandContext(ctx, h.PythonBin, h.ScriptPath)
	cmd.Stdin = bytes.NewReader(inputJSON)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	err = cmd.Run()
	dur := time.Since(start)

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			switch exitErr.ExitCode() {
			case 2:
				slog.Debug("auth helper: 2FA required", "duration", dur)
				return nil, Need2FA
			case 3:
				slog.Debug("auth helper: session expired", "duration", dur)
				return nil, SessionExpired
			default:
				stderrTxt := stderr.String()
				return nil, fmt.Errorf("auth helper exit %d: %s", exitErr.ExitCode(), stderrTxt)
			}
		}
		return nil, fmt.Errorf("auth helper invoke failed: %w (stderr: %s)", err, stderr.String())
	}

	var result HelperResult
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		return nil, fmt.Errorf("auth helper produced invalid JSON: %w; stdout=%q stderr=%q",
			err, stdout.String(), stderr.String())
	}
	return &result, nil
}
