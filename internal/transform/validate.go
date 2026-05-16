package transform

import "fmt"

// ValidateServersJSON enforces the structural invariants of a Gluetun
// servers.json payload before it is written to disk. Mirrors the Python
// _validate_servers_json error messages so logs read the same.
func ValidateServersJSON(data map[string]any, label string) error {
	if data == nil {
		return fmt.Errorf("%s: root must be a JSON object, got nil", label)
	}
	v, ok := data["version"]
	if !ok {
		return fmt.Errorf("%s: missing required top-level 'version' field", label)
	}
	// JSON decoding produces float64 for numbers; accept int as well to be tolerant.
	switch v.(type) {
	case float64, int, int64:
	default:
		return fmt.Errorf("%s: top-level 'version' must be an int, got %T", label, v)
	}
	for key, val := range data {
		if key == "version" {
			continue
		}
		obj, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: provider '%s' must be an object, got %T", label, key, val)
		}
		for _, req := range []string{"version", "timestamp"} {
			fv, ok := obj[req]
			if !ok {
				return fmt.Errorf("%s: provider '%s' missing required field '%s'", label, key, req)
			}
			switch fv.(type) {
			case float64, int, int64:
			default:
				return fmt.Errorf("%s: provider '%s'.%s must be int, got %T", label, key, req, fv)
			}
		}
		fv, ok := obj["servers"]
		if !ok {
			return fmt.Errorf("%s: provider '%s' missing required field 'servers'", label, key)
		}
		if _, ok := fv.([]any); !ok {
			return fmt.Errorf("%s: provider '%s'.servers must be list, got %T", label, key, fv)
		}
	}
	return nil
}
