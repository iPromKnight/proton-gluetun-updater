package auth

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

// Orchestrator coordinates between the helper subprocess, the session cache,
// and the TFA broker. It encapsulates the retry logic that the Python
// _fetch_server_list + main loop spread across two files.
type Orchestrator struct {
	Helper       *Helper
	SessionCache *SessionCache
	Broker       *Broker
}

// FetchOptions controls a single Fetch invocation.
type FetchOptions struct {
	Username string
	Password string
	// TFATimeout is the maximum time we'll wait for the user to submit a
	// TOTP code via the dashboard. 15 min on cold start / forced fetch,
	// 5 min on automated re-auth.
	TFATimeout time.Duration
	// OnWaitingForCode is invoked just before blocking on the TFA broker so
	// the caller can update runtime state to "waiting_tfa".
	OnWaitingForCode func()
}

// Fetch runs an end-to-end auth + server-list retrieval. It first tries the
// cached session (if any); on cache miss or SessionExpired it falls back to
// credentials, prompting for 2FA via the broker when needed.
//
// Returns the raw API JSON bytes on success.
func (o *Orchestrator) Fetch(ctx context.Context, opts FetchOptions) ([]byte, error) {
	// Attempt 1: cached session
	if sess, err := o.SessionCache.Load(); err == nil && sess != nil {
		slog.Info("attempting fetch with cached session")
		result, err := o.Helper.Run(ctx, HelperInput{Session: sess})
		switch {
		case err == nil:
			// Persist any session updates the helper hands back.
			if result.Session != nil {
				if err := o.SessionCache.Save(result.Session); err != nil {
					slog.Warn("could not persist session cache", "error", err)
				}
			}
			return result.ServerList, nil
		case errors.Is(err, SessionExpired):
			slog.Info("cached session expired — falling back to credentials")
			_ = o.SessionCache.Clear()
			// fall through to credential flow
		case errors.Is(err, Need2FA):
			// Helper signalled the session needs 2FA refresh — treat the
			// cache as stale and re-authenticate cleanly.
			slog.Info("cached session requires fresh 2FA — re-authenticating")
			_ = o.SessionCache.Clear()
		default:
			slog.Warn("cached-session fetch failed, retrying with credentials", "error", err)
			_ = o.SessionCache.Clear()
		}
	}

	// Attempt 2: credentials
	if opts.Username == "" || opts.Password == "" {
		return nil, errors.New("missing credentials")
	}
	in := HelperInput{Username: opts.Username, Password: opts.Password}
	result, err := o.Helper.Run(ctx, in)
	if err == nil {
		if result.Session != nil {
			if err := o.SessionCache.Save(result.Session); err != nil {
				slog.Warn("could not persist session cache", "error", err)
			}
		}
		return result.ServerList, nil
	}
	if !errors.Is(err, Need2FA) {
		return nil, err
	}

	// 2FA challenge loop. Mirrors protonvpn.py: wait for code via broker,
	// retry helper with totp_code included; on "invalid code" stderr,
	// surface the error to the dashboard and loop until either success or
	// the configured timeout expires.
	deadline := time.Now().Add(opts.TFATimeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, ErrTFATimeout
		}
		if opts.OnWaitingForCode != nil {
			opts.OnWaitingForCode()
		}
		code, err := o.Broker.Wait(ctx, remaining)
		if err != nil {
			return nil, err
		}
		in.TOTPCode = code
		result, err := o.Helper.Run(ctx, in)
		if err == nil {
			if result.Session != nil {
				_ = o.SessionCache.Save(result.Session)
			}
			o.Broker.SetMessage("")
			return result.ServerList, nil
		}
		if errors.Is(err, Need2FA) {
			// Helper rejected the code — let the user retry.
			o.Broker.SetMessage("Invalid code — please try again.")
			// clear the code from the input so we don't loop on the same one
			in.TOTPCode = ""
			continue
		}
		return nil, err
	}
}
