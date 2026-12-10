package vectors

import (
	"bytes"
	"encoding/json"
)

// Marshal renders the file as indented JSON with a trailing newline and no
// HTML escaping, so that the published file is stable and readable.
func Marshal(f File) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(f); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
