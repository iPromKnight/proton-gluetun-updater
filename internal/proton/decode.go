package proton

import (
	"encoding/json"
	"fmt"
)

// DecodeAPI parses a Proton API response from raw JSON bytes into both a
// strongly-typed struct (for the transform layer) and a generic map (for
// faithful round-tripping back to disk in the cache).
func DecodeAPI(data []byte) (*APIResponse, error) {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("decode API response: %w", err)
	}
	var typed APIResponse
	if err := json.Unmarshal(data, &typed); err != nil {
		return nil, fmt.Errorf("decode API response into typed struct: %w", err)
	}
	typed.Raw = raw
	return &typed, nil
}
