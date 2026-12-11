package gosslyze

import (
	"encoding/json"
	"errors"
	"net"
	"testing"
)

// TestParse_DamagedCertificate_PreservesPositionAndFields verifies independent recovery within certificate chains
func TestParse_DamagedCertificate_PreservesPositionAndFields(t *testing.T) {

	// Supply an unreadable leaf, an intermediate with a malformed key field, and a usable trust-store result
	raw := `{"sslyze_version":"7.0.1","server_scan_results":[{"scan_result":{"certificate_info":{"result":{
		"certificate_deployments":[{"received_certificate_chain":[null,{"serial_number":42,
		"public_key":{"algorithm":"RSAPublicKey","key_size":2048,"rsa_n":{}}}],
		"path_validation_results":[{"was_validation_successful":true,"trust_store":{"name":"Example"},
		"verified_certificate_chain":[{"serial_number":42,"not_valid_after":"unreadable"}]}]}]}}}}]}`
	result, errResult := Parse([]byte(raw), "")
	if errResult != nil || len(result.Targets) != 1 {
		t.Fatalf("Parse() result = '%+v', error = '%v', want one target", result, errResult)
	}

	// Verify the original certificate position and the readable parts of both results
	deployment := result.Targets[0].ScanResult.CertInfo.Result.Deployments[0]
	if len(deployment.ReceivedChain) != 2 {
		t.Fatalf("Parse() chain length = '%d', want '2'", len(deployment.ReceivedChain))
	}
	if deployment.ReceivedChain[0] != nil || deployment.ReceivedChain[1] == nil {
		t.Fatalf("Parse() chain = '%+v', want a nil slot followed by a readable certificate", deployment.ReceivedChain)
	}
	intermediate := deployment.ReceivedChain[1]
	if intermediate.Serial.Int64() != 42 || intermediate.PublicKey.Size != 2048 {
		t.Errorf("Parse() intermediate = '%+v', want serial '42' and '2048' key bits", intermediate)
	}
	if len(deployment.PathValidation) != 1 || deployment.PathValidation[0].ValidationSuccessful == nil ||
		!*deployment.PathValidation[0].ValidationSuccessful {
		t.Errorf("Parse() validation = '%+v', want a successful result", deployment.PathValidation)
	}

	// A damaged certificate marks its deployment incomplete while leaving the collection of deployments intact
	if !deployment.DecodeIncomplete || result.Targets[0].ScanResult.CertInfo.Result.DecodeIncomplete {
		t.Errorf("Parse() completeness = '%t', '%t', want incomplete deployment and complete deployment collection",
			deployment.DecodeIncomplete, result.Targets[0].ScanResult.CertInfo.Result.DecodeIncomplete)
	}

	// Verify that diagnostics use the indexes in the original report
	prefix := "server_scan_results[0].scan_result.certificate_info.result.certificate_deployments[0]."
	wantPaths := []string{
		prefix + "path_validation_results[0].verified_certificate_chain[0].not_valid_after",
		prefix + "received_certificate_chain[0]",
		prefix + "received_certificate_chain[1].public_key.rsa_n",
	}
	if len(result.Diagnostics) != len(wantPaths) {
		t.Fatalf("Parse() diagnostics = '%+v', want '%v'", result.Diagnostics, wantPaths)
	}
	for i, diagnostic := range result.Diagnostics {
		if diagnostic.Kind != DiagnosticDecode || diagnostic.Path != wantPaths[i] {
			t.Errorf("Parse() diagnostic = '%+v', want a decode error at '%s'", diagnostic, wantPaths[i])
		}
	}
}

// TestDeployment_NullableResults_SurviveJsonRoundTrip verifies that null and false stay distinct
func TestDeployment_NullableResults_SurviveJsonRoundTrip(t *testing.T) {

	// Prepare a report with explicit false, explicit null, and a real zero count
	raw := `{"received_chain_has_valid_order":null,"received_chain_contains_anchor_certificate":false,
		"verified_chain_has_sha1_signature":true,"leaf_certificate_signed_certificate_timestamps_count":0,
		"received_certificate_chain":[null,{"serial_number":42}],"verified_certificate_chain":[null]}`
	var deployment Deployment
	if errDecode := json.Unmarshal([]byte(raw), &deployment); errDecode != nil {
		t.Fatalf("Unmarshal() error = '%v', want '<nil>'", errDecode)
	}

	// Read the report again after its caller serializes the deployment
	encoded, errEncoded := json.Marshal(deployment)
	if errEncoded != nil {
		t.Fatalf("Marshal() error = '%v', want '<nil>'", errEncoded)
	}
	var decoded Deployment
	if errRoundTrip := json.Unmarshal(encoded, &decoded); errRoundTrip != nil {
		t.Fatalf("Unmarshal() round-trip error = '%v', want '<nil>'", errRoundTrip)
	}

	// Verify the nullable observations and the values exposed by existing fields
	if decoded.HasValidOrder != nil || decoded.HasAnchor == nil || *decoded.HasAnchor ||
		decoded.HasSha1 == nil || !*decoded.HasSha1 || decoded.SctsCount == nil || *decoded.SctsCount != 0 {
		t.Errorf("Unmarshal() deployment = '%+v', want null order, false anchor, true SHA-1 and zero timestamps", decoded)
	}

	// JSON round trips retain nil certificate slots in received and verified chains
	if len(decoded.ReceivedChain) != 2 || decoded.ReceivedChain[0] != nil || decoded.ReceivedChain[1] == nil ||
		len(decoded.VerifiedChain) != 1 || decoded.VerifiedChain[0] != nil {
		t.Errorf("Unmarshal() chains = '%+v', '%+v', want both original nil positions", decoded.ReceivedChain, decoded.VerifiedChain)
	}
}

// TestParse_PartialTemporaryKey_KeepsReadableFields verifies that one bad coordinate does not discard the other
func TestParse_PartialTemporaryKey_KeepsReadableFields(t *testing.T) {

	// Supply one unusable suite before a readable suite with a partially readable temporary key
	raw := `{"sslyze_version":"7.0.1","server_scan_results":[{"scan_result":{"tls_1_3_cipher_suites":{"result":{
		"accepted_cipher_suites":[null,{"cipher_suite":{"name":"TLS_AES_128_GCM_SHA256"},
		"ephemeral_key":{"size":256,"curve_name":"secp256r1","x":"?","y":"AQ=="}}]}}}}]}`
	result, errResult := Parse([]byte(raw), "")
	if errResult != nil || len(result.Targets) != 1 {
		t.Fatalf("Parse() result = '%+v', error = '%v', want one target", result, errResult)
	}

	// Verify that the accepted suite and valid key observation survived
	suites := result.Targets[0].ScanResult.TlsV1_3.Result.AcceptedCiphers
	if len(suites) != 1 {
		t.Fatalf("Parse() suites = '%+v', want one suite", suites)
	}
	key := suites[0].EphemeralKey
	if key == nil || key.Size != 256 || len(key.X) != 0 || len(key.Y) != 1 || key.Y[0] != 1 {
		t.Errorf("Parse() key = '%+v', want '256' bits and the readable Y coordinate", key)
	}

	// Verify the warning still identifies the suite's index before compaction
	diagnosticPath := "server_scan_results[0].scan_result.tls_1_3_cipher_suites.result.accepted_cipher_suites[1].ephemeral_key.x"
	if len(result.Diagnostics) != 2 || result.Diagnostics[1].Path != diagnosticPath {
		t.Errorf("Parse() diagnostics = '%+v', want an error at '%s'", result.Diagnostics, diagnosticPath)
	}
}

// TestParse_ReportedDiagnostics_PreservesOriginalReasons verifies that SSLyze errors remain attributable
func TestParse_ReportedDiagnostics_PreservesOriginalReasons(t *testing.T) {

	// Prepare reported failures in the target list, the connectivity check, and an individual check
	raw := `{"sslyze_version":"7.0.1","invalid_server_strings":[{"server_string":"host.domain.tld",
		"error_message":"Could not resolve hostname host.domain.tld"}],"server_scan_results":[
		{"connectivity_status":"ERROR","scan_status":"ERROR_NO_CONNECTIVITY","connectivity_error_trace":"Traceback"},
		{"scan_result":{"http_headers":{"status":"ERROR","error_reason":"FUTURE_REASON","error_trace":"Original message"}}}]}`
	result, errResult := Parse([]byte(raw), "")
	if errResult != nil || len(result.Diagnostics) != 3 {
		t.Fatalf("Parse() result = '%+v', error = '%v', want three diagnostics", result, errResult)
	}

	// Verify the raw reasons are visible together with their source
	invalid, connectivity, check := result.Diagnostics[0], result.Diagnostics[1], result.Diagnostics[2]
	if invalid.Kind != DiagnosticInvalidTarget || invalid.Path != "invalid_server_strings[0]" ||
		connectivity.Kind != DiagnosticConnectivity || connectivity.Status != StatusError || connectivity.Message != "Traceback" ||
		check.Kind != DiagnosticCheck || check.Reason != "FUTURE_REASON" || check.Message != "Original message" {
		t.Errorf("Parse() diagnostics = '%+v', want the original invalid target, connectivity and check reasons", result.Diagnostics)
	}
}

// TestParse_TlsConfigDuplicateLabels_LeavesStatusAmbiguous verifies that one policy result cannot identify two IPs
func TestParse_TlsConfigDuplicateLabels_LeavesStatusAmbiguous(t *testing.T) {

	// Use separate pinned addresses whose TLS configuration output has the same hostname and port
	raw := `{"sslyze_version":"7.0.1","server_scan_results":[
		{"server_location":{"hostname":"host.domain.tld","port":443,"ip_address":"192.0.2.1"}},
		{"server_location":{"hostname":"host.domain.tld","port":443,"ip_address":"192.0.2.2"}}]}`
	console := "COMPLIANCE AGAINST TLS CONFIGURATION\n    host.domain.tld:443: OK - Compliant.\n" +
		"    host.domain.tld:443: FAILED - Not compliant.\n"
	result, errResult := Parse([]byte(raw), console)
	if errResult != nil || len(result.Targets) != 2 {
		t.Fatalf("Parse() result = '%+v', error = '%v', want two targets", result, errResult)
	}

	// Verify that both targets have an ambiguous policy result
	for _, target := range result.Targets {
		if target.ScanResult.TlsConfigStatus.Passed() != nil || target.ScanResult.TlsConfigStatus != TlsConfigAmbiguous {
			t.Errorf("Parse() TLS config status for '%s' = '%v', want 'ambiguous'", target.ServerLocation.Ip, target.ScanResult.TlsConfigStatus)
		}
	}
}

// TestFindTarget_PinnedAndIpv6Identity verifies that DNS aliases and address forms match the reported target
func TestFindTarget_PinnedAndIpv6Identity(t *testing.T) {

	// Prepare unit test data
	result := &HostResult{Targets: []Target{
		{ServerLocation: ServerLocation{Hostname: "host.domain.tld", Port: 443, Ip: net.ParseIP("192.0.2.1")}},
		{ServerLocation: ServerLocation{Hostname: "host.domain.tld", Port: 443, Ip: net.ParseIP("192.0.2.2")}},
		{ServerLocation: ServerLocation{Hostname: "2001:db8::1", Port: 443, Ip: net.ParseIP("2001:db8::1")}},
	}}

	// Prepare and run test cases
	tests := []struct {
		name     string
		hostname string
		ip       net.IP
		want     *Target
		wantErr  error
	}{
		{name: "duplicate-host", hostname: "host.domain.tld", wantErr: ErrTargetAmbiguous},
		{name: "pin-selects-target", hostname: "Host.domain.tld", ip: net.ParseIP("192.0.2.2"), want: &result.Targets[1]},
		{name: "pin-must-match", hostname: "host.domain.tld", ip: net.ParseIP("192.0.2.3"), wantErr: ErrTargetNotFound},
		{name: "ipv6-brackets-and-spelling", hostname: "[2001:0db8::1]", want: &result.Targets[2]},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			// Verify that lookup only succeeds for a unique reported identity
			target, errTarget := result.FindTarget(test.hostname, 443, test.ip)
			if target != test.want || !errors.Is(errTarget, test.wantErr) {
				t.Errorf("FindTarget() target and error = '%+v', '%v', want '%+v', '%v'", target, errTarget, test.want, test.wantErr)
			}
		})
	}
}

// TestParseCompliance verifies that the policy result is read for the correct host and port
func TestParseCompliance(t *testing.T) {

	// Prepare unit test data
	compliant := true
	notCompliant := false

	// Compliance sections as printed by SSLyze for the different states of the TLS config check
	header := "COMPLIANCE AGAINST TLS CONFIGURATION\n ------------------------------------\n\n"
	sectionDisabled := header + "    Disabled; use --tls_config={intermediate, modern} or --custom_tls_config=path/to/profile.json.\n"
	sectionCompliant := header + "    Checking results against the TLSRef \"intermediate\" configuration.\n\n    a.domain.tld:443: OK - Compliant.\n"
	sectionFailed := header + "    Checking results against the TLSRef \"intermediate\" configuration.\n\n    a.domain.tld:443: FAILED - Not compliant.\n        * tls_curves: TLS curves {'secp521r1'} are supported, but should be rejected.\n"
	sectionError := header + "    a.domain.tld:443: ERROR - Could not be checked.\n"

	// Include Windows line endings and output where another hostname ends with the requested name
	sectionCrlf := "COMPLIANCE AGAINST TLS CONFIGURATION\r\n\r\n    a.domain.tld:443: OK - Compliant.\r\n"
	sectionMulti := header + "    sub.a.domain.tld:443: FAILED - Not compliant.\n    a.domain.tld:443: OK - Compliant.\n"

	// Pair each report with the expected result for the requested host and port
	tests := []struct {
		name        string
		checkResult string
		hostname    string
		port        int
		expected    *bool
	}{
		{
			name:        "compliant",
			checkResult: sectionCompliant,
			hostname:    "a.domain.tld",
			port:        443,
			expected:    &compliant,
		},
		{
			name:        "not-compliant",
			checkResult: sectionFailed,
			hostname:    "a.domain.tld",
			port:        443,
			expected:    &notCompliant,
		},
		{
			name:        "incomplete-check",
			checkResult: sectionError,
			hostname:    "a.domain.tld",
			port:        443,
			expected:    nil,
		},
		{
			name:        "check-disabled",
			checkResult: sectionDisabled,
			hostname:    "a.domain.tld",
			port:        443,
			expected:    nil,
		},
		{
			name:        "target-without-result",
			checkResult: sectionCompliant,
			hostname:    "b.domain.tld",
			port:        443,
			expected:    nil,
		},
		{
			name:        "other-port-without-result",
			checkResult: sectionCompliant,
			hostname:    "a.domain.tld",
			port:        8443,
			expected:    nil,
		},
		{
			name:        "windows-line-breaks",
			checkResult: sectionCrlf,
			hostname:    "a.domain.tld",
			port:        443,
			expected:    &compliant,
		},
		{
			name:        "hostname-suffix",
			checkResult: sectionMulti,
			hostname:    "a.domain.tld",
			port:        443,
			expected:    &compliant,
		},
	}
	// Prepare and run test cases
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {

			// Verify that the check leaves an unknown result unset
			label := tlsConfigLabel(test.hostname, test.port)
			statuses, _, _ := readTlsConfigStatuses(test.checkResult, map[string]int{label: 1})
			passed := statuses[label].Passed()
			if test.expected == nil {
				if passed != nil {
					t.Errorf("Passed() = '%v', want = '<nil>'", *passed)
				}
				return
			}

			// Verify the recorded pass or fail result
			if passed == nil {
				t.Fatalf("Passed() = '<nil>', want = '%v'", *test.expected)
			}
			if *passed != *test.expected {
				t.Errorf("Passed() = '%v', want = '%v'", *passed, *test.expected)
			}
		})
	}
}

// TestParse_PreservesOtherCommandResults verifies that the parser keeps an independent finding when a check is unreadable
func TestParse_PreservesOtherCommandResults(t *testing.T) {

	// Prepare unit test data
	doc := `{"sslyze_version":"7.0.1","server_scan_results":[{"scan_result":{
		"http_headers":{"status":"COMPLETED","result":{"strict_transport_security_header":{"max_age":[]}}},
		"heartbleed":{"status":"COMPLETED","result":{"is_vulnerable_to_heartbleed":false}}
	}}]}`

	// Prepare and run test cases
	result, errResult := Parse([]byte(doc), "")
	if errResult != nil || len(result.Targets) != 1 {
		t.Fatalf("Parse() result and error = '%v', '%v', want = 'one target', '<nil>'", result, errResult)
	}

	// Verify that the readable Heartbleed check still reports false
	commands := result.Targets[0].ScanResult
	if commands.Heartbleed.Findings() == nil || commands.Heartbleed.Result.IsVulnerable == nil || *commands.Heartbleed.Result.IsVulnerable {
		t.Errorf("Parse() heartbleed = '%+v', want = 'completed check with vulnerability set to false'", commands.Heartbleed)
	}
}
