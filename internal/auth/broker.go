// Package auth orchestrates the Python auth_helper.py subprocess that performs
// SRP authentication and the (optional) TOTP 2FA challenge. The Go binary
// never speaks SRP itself — it just exchanges JSON with the helper over its
// stdin/stdout.
//
// Three flows are supported:
//
//   - Initial auth (no session cache):
//       1. Spawn helper with {"username", "password"}.
//       2. If helper exits with code 2 → 2FA needed; pop the broker and
//          re-spawn with {"username", "password", "totp_code"}.
//       3. On success, helper prints {"server_list", "session"} on stdout.
//
//   - Cached-session reuse: spawn with {"session": <opaque dict>}. The helper
//     uses the stored token to call the logicals endpoint directly. Exit code
//     3 means the session is expired and the caller should fall back to
//     credentials.
//
//   - 2FA submission: the web layer calls Broker.Submit(code); the auth
//     orchestrator pops the code off the broker before the helper retry.
package auth

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrTFATimeout is returned when no TOTP code arrives within the configured
// window. Matches _TfaTimeoutError in protonvpn.py.
var ErrTFATimeout = errors.New("2FA code not submitted within the allowed window")

// Broker bridges /2fa form submissions to the auth flow. Mirrors _TfaBroker
// in protonvpn.py: a single-slot queue with a "waiting" flag plus a feedback
// message that the dashboard surfaces under the form.
type Broker struct {
	mu      sync.Mutex
	ch      chan string
	waiting bool
	message string
}

// NewBroker constructs an empty broker.
func NewBroker() *Broker {
	return &Broker{ch: make(chan string, 1)}
}

// Wait blocks until a code arrives, ctx is cancelled, or timeout fires.
// Returns ErrTFATimeout on timeout. Sets Waiting() true for the duration.
func (b *Broker) Wait(ctx context.Context, timeout time.Duration) (string, error) {
	b.mu.Lock()
	b.waiting = true
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.waiting = false
		b.mu.Unlock()
	}()

	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case code := <-b.ch:
		return code, nil
	case <-t.C:
		return "", ErrTFATimeout
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Submit posts a code from the HTTP layer. Returns false when no flow is
// currently waiting (matches Python's queue-full / not-waiting guard).
func (b *Broker) Submit(code string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.waiting {
		return false
	}
	select {
	case b.ch <- code:
		b.message = ""
		return true
	default:
		return false
	}
}

// Waiting reports whether the broker is currently blocked on a code.
func (b *Broker) Waiting() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.waiting
}

// Message returns the user-visible feedback string (e.g. "Invalid code").
func (b *Broker) Message() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.message
}

// SetMessage updates the user-visible feedback string. Called by the auth
// orchestrator when the helper reports an invalid code.
func (b *Broker) SetMessage(msg string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.message = msg
}
