package provider

import (
	"encoding/json"
	"errors"
)

// JSON null in a []string silently becomes "". Keep nullable containers
// distinct from empty ones, but require every element to be a string.
type wireStrings []string

func (values *wireStrings) UnmarshalJSON(raw []byte) error {
	var items []*string
	if err := json.Unmarshal(raw, &items); err != nil {
		return err
	}
	if items == nil {
		*values = nil
		return nil
	}
	result := make(wireStrings, len(items))
	for i, item := range items {
		if item == nil {
			return errors.New("expected a string, got null")
		}
		result[i] = *item
	}
	*values = result
	return nil
}
