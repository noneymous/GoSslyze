package gosslyze

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
)

// reportDecoder preserves field paths while recovering independently readable parts of SSLyze's JSON
type reportDecoder struct {
	diagnostics          []Diagnostic
	unscopedDecodeErrors int // Decode errors that have yet to mark a result section incomplete
}

// unmarshalReport decodes a report object and makes diagnostics available on the full host result
func unmarshalReport(data []byte, destination interface{}) error {

	// Decode into a fresh value so a new report cannot inherit observations from a previous one
	value := reflect.ValueOf(destination).Elem()
	decoded := reflect.New(value.Type()).Elem()
	decoder := reportDecoder{}
	if errDecode := decoder.readValue(data, decoded, ""); errDecode != nil {
		return errDecode
	}

	// Keep all diagnostics in one place when the caller reads a full report
	if report, ok := decoded.Addr().Interface().(*HostResult); ok {
		report.Diagnostics = decoder.diagnostics
	}

	// Replace the previous value only after reading the report object
	value.Set(decoded)
	return nil
}

// readValue decodes one SSLyze field while allowing independent object fields and array entries to survive errors
func (decoder *reportDecoder) readValue(raw json.RawMessage, value reflect.Value, path string) error {

	// SSLyze uses null for results that were unavailable. Leave an optional value unset.
	if bytes.Equal(raw, []byte("null")) {
		if path == "" {
			return errors.New("SSLyze report must be a JSON object")
		}
		return nil
	}

	// Initialize optional fields only when their JSON type matches the reported field
	if value.Kind() == reflect.Ptr {
		decoded := reflect.New(value.Type().Elem())
		if errDecode := decoder.readValue(raw, decoded.Elem(), path); errDecode != nil {
			return errDecode
		}
		value.Set(decoded)
		return nil
	}

	// Delegate special wire formats to their decoders before examining ordinary struct fields
	switch decoded := value.Addr().Interface().(type) {
	case *UtcTime, *big.Int:
		return json.Unmarshal(raw, decoded)
	}

	// Recover fields of a JSON object independently
	if value.Kind() == reflect.Struct {
		var fields map[string]json.RawMessage
		if errFields := json.Unmarshal(raw, &fields); errFields != nil {
			return errFields
		}
		decoder.readObject(fields, value, path)
		return nil
	}

	// Preserve original array indexes in diagnostics. Bytes use the standard base64 decoder.
	if value.Kind() == reflect.Slice && value.Type().Elem().Kind() != reflect.Uint8 {
		return decoder.readArray(raw, value, path)
	}

	// Scalars use standard JSON decoding, including validation of json.Number
	return json.Unmarshal(raw, value.Addr().Interface())
}

// readObject decodes known fields and marks result sections where some of that data was unreadable
func (decoder *reportDecoder) readObject(fields map[string]json.RawMessage, value reflect.Value, path string) {

	// Count only errors from this object and any child that does not have its own completeness flag
	start := decoder.unscopedDecodeErrors
	decoder.readFields(fields, value, path)

	// Mark the nearest result section incomplete while retaining all diagnostic paths at the report level
	var incomplete *bool
	switch section := value.Addr().Interface().(type) {
	case *AcceptedCipher:
		// Keep the temporary key even when the report could not identify its cipher suite
		if raw := fields["cipher_suite"]; raw == nil || bytes.Equal(raw, []byte("null")) {
			decoder.addDecodeError(path+".cipher_suite", "missing cipher suite")
		} else if section.Cipher != nil && section.Cipher.Name == "" && section.Cipher.OpensslName == "" {
			decoder.addDecodeError(path+".cipher_suite", "cipher suite has no name")
		}
	case *CipherResult:
		incomplete = &section.DecodeIncomplete
	case *CertInfoResult:
		incomplete = &section.DecodeIncomplete
	case *Deployment:
		incomplete = &section.DecodeIncomplete
	case *HttpHeaders:
		incomplete = &section.DecodeIncomplete
	}
	if incomplete != nil {
		*incomplete = decoder.unscopedDecodeErrors > start
		decoder.unscopedDecodeErrors = start
	}

	// Capture SSLyze's own errors alongside decoder errors
	decoder.recordReportedError(value, path)
}

// readFields walks the SSLyze JSON fields described by the wrapper's result structs
func (decoder *reportDecoder) readFields(fields map[string]json.RawMessage, value reflect.Value, path string) {

	// Walk in declaration order so diagnostics are deterministic
	for i := 0; i < value.NumField(); i++ {
		field := value.Type().Field(i)
		fieldValue := value.Field(i)
		if !fieldValue.CanSet() {
			continue
		}

		// Embedded check statuses come from the surrounding JSON object
		if field.Anonymous {
			decoder.readFields(fields, fieldValue, path)
			continue
		}

		// Skip fields that are only filled from stdout, stderr, or the process result
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		raw, found := fields[name]
		if name == "" || name == "-" || !found {
			continue
		}

		// Commit each field independently so an error cannot leave a misleading partially decoded value
		fieldPath := name
		if path != "" {
			fieldPath = path + "." + name
		}
		decoded := reflect.New(field.Type).Elem()
		if errDecode := decoder.readValue(raw, decoded, fieldPath); errDecode != nil {
			decoder.addDecodeError(fieldPath, errDecode.Error())
			continue
		}
		fieldValue.Set(decoded)
	}
}

// readArray recovers readable entries and keeps the received positions of certificates
func (decoder *reportDecoder) readArray(raw json.RawMessage, value reflect.Value, path string) error {

	// Read entries separately so one unreadable entry cannot invalidate the whole array
	var entries []json.RawMessage
	if errEntries := json.Unmarshal(raw, &entries); errEntries != nil {
		return errEntries
	}

	// Keep nil certificate slots because each position has meaning in a received or verified chain
	preservePositions := value.Type().Elem() == reflect.TypeOf((*Certificate)(nil))
	decoded := reflect.MakeSlice(value.Type(), 0, len(entries))
	for i, entry := range entries {
		entryPath := fmt.Sprintf("%s[%d]", path, i)
		element := reflect.New(value.Type().Elem()).Elem()

		// A null array entry supplies no observation to decode
		var errElement error
		if bytes.Equal(entry, []byte("null")) {
			errElement = errors.New("unexpected null array entry")
		} else {
			errElement = decoder.readValue(entry, element, entryPath)
		}

		// Preserve the position only for certificates because their position describes their role in the chain
		if errElement != nil {
			decoder.addDecodeError(entryPath, errElement.Error())
			if !preservePositions {
				continue
			}
		}
		decoded = reflect.Append(decoded, element)
	}

	// Assign the available entries, including an explicitly empty array
	value.Set(decoded)
	return nil
}

// addDecodeError records the JSON field or array entry that SSLyze's wrapper could not read
func (decoder *reportDecoder) addDecodeError(path, message string) {
	decoder.diagnostics = append(decoder.diagnostics, Diagnostic{Kind: DiagnosticDecode, Path: path, Message: message})
	decoder.unscopedDecodeErrors++
}

// recordReportedError collects errors SSLyze included in its report and leaves their meaning to the caller
func (decoder *reportDecoder) recordReportedError(value reflect.Value, path string) {

	// Invalid targets and failed connectivity checks have their own report fields
	switch entry := value.Addr().Interface().(type) {
	case *ConnectivityError:
		if entry.Error != "" || entry.Server != "" {
			decoder.diagnostics = append(decoder.diagnostics, Diagnostic{Kind: DiagnosticInvalidTarget, Path: path, Message: entry.Error})
		}
	case *Target:
		if entry.ConnectivityStatus == StatusError || entry.ScanStatus == StatusNoConnectivity || entry.ConnectivityErrorTrace != "" {
			decoder.diagnostics = append(decoder.diagnostics, Diagnostic{
				Kind: DiagnosticConnectivity, Path: path, Status: entry.ConnectivityStatus, Message: entry.ConnectivityErrorTrace,
			})
		}
	case *HttpHeaders:
		if entry.ErrorTrace != "" {
			decoder.diagnostics = append(decoder.diagnostics, Diagnostic{
				Kind: DiagnosticCheck, Path: path + ".http_error_trace", Message: entry.ErrorTrace,
			})
		}
	case interface{ checkStatus() StandardErrorStatus }:
		// All checks embed the same status and can report an error without a traceback
		check := entry.checkStatus()
		if check.Status == StatusError || check.ErrorReason != "" || check.ErrorTrace != "" {
			decoder.diagnostics = append(decoder.diagnostics, Diagnostic{
				Kind: DiagnosticCheck, Path: path, Status: check.Status, Reason: check.ErrorReason, Message: check.ErrorTrace,
			})
		}
	}
}
