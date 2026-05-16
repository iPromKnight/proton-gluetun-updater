// Package state owns the mutable runtime state surfaced on the web dashboard.
// All access is RWMutex-protected so the HTTP handler goroutines and the
// scheduler goroutine can read/write safely. Mirrors state.py (composition
// of _Status + _TfaState).
package state

import (
	"sync"
	"time"

	"github.com/ipromknight/proton-gluetun-updater/internal/storage"
	"github.com/ipromknight/proton-gluetun-updater/internal/transform"
)

// State values match the Python lifecycle. Stored as a plain string so the
// /status JSON response uses the same vocabulary.
const (
	Starting       = "starting"
	Authenticating = "authenticating"
	Running        = "running"
	Sleeping       = "sleeping"
	Idle           = "idle"
	WaitingTFA     = "waiting_tfa"
	Error          = "error"
	ShuttingDown   = "shutting_down"
)

// TFAState mirrors _TfaState in state.py.
type TFAState struct {
	// Required: nil = unknown, false = not needed, true = was required.
	// Pointer used so /status can emit JSON null when unknown.
	Required          *bool
	NeedsIntervention bool
	ReauthFailures    int
}

// Snapshot is a lock-free read-only view of Status, returned by Status.Snapshot.
// Consumers must not mutate fields — the underlying *time.Time / *int / *bool
// values are shared with the live Status.
type Snapshot struct {
	Config             storage.Config
	StartTime          time.Time
	State              string
	LastRunTime        *time.Time
	NextRunTime        *time.Time
	LastServerCount    *int
	LastError          string
	RunCount           int
	LastStats          *transform.Stats
	TFA                TFAState
	ConfigurationError bool
	CacheDir           string
	IPv6Routable       *bool
}

// Status is the thread-safe runtime state aggregator. Use the Snapshot()
// method to obtain a consistent view for serialisation; mutate via the
// helpers below or by acquiring Lock() / Unlock() directly.
type Status struct {
	mu sync.RWMutex

	Config             storage.Config
	StartTime          time.Time
	State              string
	LastRunTime        *time.Time
	NextRunTime        *time.Time
	LastServerCount    *int
	LastError          string
	RunCount           int
	LastStats          *transform.Stats
	TFA                TFAState
	ConfigurationError bool
	CacheDir           string // resolved STORAGE_FILEPATH/proton path
	IPv6Routable       *bool
}

// NewStatus constructs a fresh Status with the given starting config.
func NewStatus(cfg storage.Config, cacheDir string) *Status {
	return &Status{
		Config:    cfg,
		StartTime: time.Now(),
		State:     Starting,
		CacheDir:  cacheDir,
	}
}

// RLock / RUnlock / Lock / Unlock are forwarded for ad-hoc callers.
func (s *Status) RLock()   { s.mu.RLock() }
func (s *Status) RUnlock() { s.mu.RUnlock() }
func (s *Status) Lock()    { s.mu.Lock() }
func (s *Status) Unlock()  { s.mu.Unlock() }

// SetState updates the lifecycle state under the lock.
func (s *Status) SetState(v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.State = v
}

// SetError records a fatal-state error message and switches to "error".
func (s *Status) SetError(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.State = Error
	s.LastError = msg
}

// ClearError sets LastError to empty. Idiomatically called at the start of
// a new fetch cycle.
func (s *Status) ClearError() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.LastError = ""
}

// Snapshot returns a read-only view of the status. Holds the read lock for
// the duration of the copy; callers should not hold any other locks.
func (s *Status) Snapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Snapshot{
		Config:             s.Config,
		StartTime:          s.StartTime,
		State:              s.State,
		LastRunTime:        s.LastRunTime,
		NextRunTime:        s.NextRunTime,
		LastServerCount:    s.LastServerCount,
		LastError:          s.LastError,
		RunCount:           s.RunCount,
		LastStats:          s.LastStats,
		TFA:                s.TFA,
		ConfigurationError: s.ConfigurationError,
		CacheDir:           s.CacheDir,
		IPv6Routable:       s.IPv6Routable,
	}
}
