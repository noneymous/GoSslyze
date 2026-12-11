package gosslyze

import (
	"encoding/json"
	"testing"
	"time"
)

// TestUtcTime_Json verifies SSLyze's timestamp formats and resets a reused value on null.
func TestUtcTime_Json(t *testing.T) {

	// Reuse the value to verify that null clears any previous observation
	var stamp UtcTime
	want := time.Date(2026, 1, 20, 10, 36, 0, 800000000, time.UTC)
	for _, input := range []string{
		`"2026-01-20T10:36:00.8"`,
		`"2026-01-20T10:36:00.8Z"`,
		`"2026-01-20T08:36:00.8-02:00"`,
	} {
		if errDecode := json.Unmarshal([]byte(input), &stamp); errDecode != nil || !stamp.Equal(want) {
			t.Errorf("Unmarshal(%s) = '%v', error = '%v', want '%v'", input, stamp.Time, errDecode, want)
		}
	}

	// Preserve an unavailable timestamp as JSON null
	if errDecode := json.Unmarshal([]byte("null"), &stamp); errDecode != nil {
		t.Fatalf("Unmarshal(null) error = '%v', want '<nil>'", errDecode)
	}
	encoded, errEncoded := json.Marshal(stamp)
	if errEncoded != nil || string(encoded) != "null" {
		t.Errorf("Marshal() = '%s', error = '%v', want 'null'", encoded, errEncoded)
	}
}

// TestUtcTime_InvalidJson verifies that damaged timestamps cannot become valid dates.
func TestUtcTime_InvalidJson(t *testing.T) {

	// Reject unreadable strings and fields of the wrong type
	for _, input := range []string{`"unreadable"`, `12`, `{}`, `""`} {
		var stamp UtcTime
		if errDecode := json.Unmarshal([]byte(input), &stamp); errDecode == nil {
			t.Errorf("Unmarshal(%s) succeeded, want an error", input)
		}
	}
}
