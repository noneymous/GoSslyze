package gosslyze

import (
	"runtime"
	"testing"
)

func TestSample(t *testing.T) {

	// Initialize command depending on whether to use the Windows executable or SSLyze as a Python module
	var command string
	var args []string
	if runtime.GOOS == "windows" {
		command = "./bin/sslyze.exe" // Use Windows binary
		args = []string{}
	} else {
		command = "python3.5" // Use SSLyze as a Python module
		args = []string{"-m", "sslyze"}
	}

	// Create new scanner
	s := NewScanner(command, args...)

	// Set the target
	target := "localhost"
	s.WithTarget(target, 443)

	// Set scanner flags
	s.WithSslV3()
	s.WithSslV2()
	s.WithTlsV1()
	s.WithTlsV1_1()
	s.WithTlsV1_2()
	s.WithTlsV1_3()
	s.WithEms() // Check for TLS Extended Master Secret extension support.
	s.WithCcs()
	s.WithHeartbleed()
	s.WithRenegotiation()
	s.WithResume()
	s.WithResumeAttempts(10)
	s.WithHttpHeaders()
	s.WithCompression()
	s.WithFallback()
	s.WithRobot()
	s.WithCertInfo()  // Validate certificate
	s.WithSni(target) // Specify the hostname to connect to using sni.
	s.WithEarlyData()
	s.WithSupportedGroups()
	s.WithEch()
	s.WithTlsConfig("intermediate")
	s.WithQuiet() // Does not output anything to stdout; useful when using --json_out.

	// Launch
	_, _ = s.Run()
}

// TestParseCompliance verifies that the verdict of a target is extracted from the TLS config check output.
func TestParseCompliance(t *testing.T) {

	// Expected verdicts
	compliant := true
	notCompliant := false

	// Compliance sections as printed by SSLyze for the different states of the TLS config check
	header := "COMPLIANCE AGAINST TLS CONFIGURATION\n ------------------------------------\n\n"
	sectionDisabled := header + "    Disabled; use --tls_config={intermediate, modern} or --custom_tls_config=path/to/profile.json.\n"
	sectionCompliant := header + "    Checking results against the TLSRef \"intermediate\" configuration.\n\n    a.domain.tld:443: OK - Compliant.\n"
	sectionFailed := header + "    Checking results against the TLSRef \"intermediate\" configuration.\n\n    a.domain.tld:443: FAILED - Not compliant.\n        * tls_curves: TLS curves {'secp521r1'} are supported, but should be rejected.\n"
	sectionError := header + "    a.domain.tld:443: ERROR - Could not be checked.\n"
	sectionCrlf := "COMPLIANCE AGAINST TLS CONFIGURATION\r\n\r\n    a.domain.tld:443: OK - Compliant.\r\n"
	sectionMulti := header + "    sub.a.domain.tld:443: FAILED - Not compliant.\n    a.domain.tld:443: OK - Compliant.\n"

	tests := []struct {
		name        string
		checkResult string
		hostname    string
		port        int
		expected    *bool
	}{
		{name: "Compliant", checkResult: sectionCompliant, hostname: "a.domain.tld", port: 443, expected: &compliant},
		{name: "Not compliant", checkResult: sectionFailed, hostname: "a.domain.tld", port: 443, expected: &notCompliant},
		{name: "Error counts as not compliant", checkResult: sectionError, hostname: "a.domain.tld", port: 443, expected: &notCompliant},
		{name: "Check disabled", checkResult: sectionDisabled, hostname: "a.domain.tld", port: 443, expected: nil},
		{name: "Target without verdict", checkResult: sectionCompliant, hostname: "b.domain.tld", port: 443, expected: nil},
		{name: "Other port without verdict", checkResult: sectionCompliant, hostname: "a.domain.tld", port: 8443, expected: nil},
		{name: "Windows line breaks", checkResult: sectionCrlf, hostname: "a.domain.tld", port: 443, expected: &compliant},
		{name: "Host name is suffix of another host", checkResult: sectionMulti, hostname: "a.domain.tld", port: 443, expected: &compliant},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			// Extract verdict and compare tri-state result
			isCompliant := parseCompliance(tt.checkResult, tt.hostname, tt.port)
			if (isCompliant == nil) != (tt.expected == nil) || (isCompliant != nil && *isCompliant != *tt.expected) {
				t.Errorf("isCompliant = %v, expected %v", isCompliant, tt.expected)
			}
		})
	}
}
