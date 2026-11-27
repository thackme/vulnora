// Package jsoninput accepts ordinary UTF-8 JSON and the UTF-8 BOM produced by
// some Windows editors. No other encoding or non-JSON prefix is accepted.
package jsoninput

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

var bom = []byte{0xef, 0xbb, 0xbf}

func Unmarshal(data []byte, dst any) error {
	return json.Unmarshal(bytes.TrimPrefix(data, bom), dst)
}

func Read(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := Unmarshal(data, dst); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
