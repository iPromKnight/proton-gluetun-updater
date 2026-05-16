package auth

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// sessionFileName is the on-disk name of the cached session blob.
// Stored as plain JSON with 0600 perms inside <STORAGE>/proton/ —
// the simpler-approach branch documented in the requirements.
const sessionFileName = ".session.json"

// SessionCache wraps a directory and provides Load/Save/Clear for the opaque
// session map produced by auth_helper.py.
type SessionCache struct {
	dir string
}

// NewSessionCache constructs a SessionCache rooted at <storage>/proton.
func NewSessionCache(cacheDir string) *SessionCache {
	return &SessionCache{dir: cacheDir}
}

// Path returns the absolute file path used by Load and Save.
func (s *SessionCache) Path() string {
	return filepath.Join(s.dir, sessionFileName)
}

// Load returns the cached session map, or nil if the cache is empty,
// unreadable, or contains an empty object. Errors other than "not exists"
// are propagated so callers can log.
//
// An empty {} on disk is treated the same as "no file" — it can only have
// come from a previous helper run that failed to dump the session, and
// handing {} back to the helper would just produce an exit 3.
func (s *SessionCache) Load() (map[string]any, error) {
	data, err := os.ReadFile(s.Path())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var sess map[string]any
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, err
	}
	if len(sess) == 0 {
		return nil, nil
	}
	return sess, nil
}

// Save persists the session map to disk with 0600 permissions. The directory
// is created if needed. An empty or nil map is treated as a no-op so we don't
// poison the cache with {} when the helper hands back an empty dump.
func (s *SessionCache) Save(sess map[string]any) error {
	if len(sess) == 0 {
		return nil
	}
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	return os.WriteFile(s.Path(), data, 0o600)
}

// Clear removes the cached session. Used when the helper reports the
// session is expired (exit code 3).
func (s *SessionCache) Clear() error {
	err := os.Remove(s.Path())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
