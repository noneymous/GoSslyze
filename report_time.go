package gosslyze

import (
	"encoding/json"
	"time"
)

// UtcTime reads SSLyze timestamps, including UTC timestamps without an explicit zone.
type UtcTime struct {
	time.Time
}

// UnmarshalJSON reads a timestamp string or null.
func (stamp *UtcTime) UnmarshalJSON(data []byte) error {

	// Use the JSON decoder to validate that the value is a string or null
	var value *string
	if errValue := json.Unmarshal(data, &value); errValue != nil {
		return errValue
	}
	if value == nil {
		*stamp = UtcTime{}
		return nil
	}

	// SSLyze timestamps normally carry a zone. Older cryptography builds omit it for UTC values.
	parsed, errParsed := time.Parse(time.RFC3339Nano, *value)
	if errParsed != nil {
		parsed, errParsed = time.Parse("2006-01-02T15:04:05", *value)
		if errParsed != nil {
			return errParsed
		}
	}
	stamp.Time = parsed
	return nil
}

// MarshalJSON preserves absent timestamps as null and uses the standard time encoding for observed values.
func (stamp UtcTime) MarshalJSON() ([]byte, error) {
	if stamp.IsZero() {
		return []byte("null"), nil
	}
	return stamp.Time.MarshalJSON()
}
