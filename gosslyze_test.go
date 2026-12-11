package gosslyze

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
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

// TestParseCompliance verifies that the policy verdict is read for the correct host and port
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

	// Pair each report with the expected verdict for the requested host and port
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
			name:        "target-without-verdict",
			checkResult: sectionCompliant,
			hostname:    "b.domain.tld",
			port:        443,
			expected:    nil,
		},
		{
			name:        "other-port-without-verdict",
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

			// Verify that a verdict is present only when the check reaches a conclusion for this target
			verdict := parseCompliance(test.checkResult, test.hostname, test.port)
			if test.expected == nil {
				if verdict != nil {
					t.Errorf("parseCompliance() verdict = '%v', want = '<nil>'", *verdict)
				}
				return
			}

			// Verify the recorded pass or fail verdict
			if verdict == nil {
				t.Fatalf("parseCompliance() verdict = '<nil>', want = '%v'", *test.expected)
			}
			if *verdict != *test.expected {
				t.Errorf("parseCompliance() verdict = '%v', want = '%v'", *verdict, *test.expected)
			}
		})
	}
}

// TestWithTarget_BracketsIpv6 verifies that an IPv6 address and port form a single argument
func TestWithTarget_BracketsIpv6(t *testing.T) {

	// Prepare and run test cases
	scanner := NewScanner("sslyze")
	scanner.WithTarget("::1", 443)

	// Verify that the brackets separate the address from the port
	if len(scanner.args) != 1 || scanner.args[0] != "[::1]:443" {
		t.Errorf("WithTarget() arguments = '%v', want = '[::1]:443'", scanner.args)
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

	// Verify that the check with a readable result still has a confirmed negative verdict
	commands := result.Targets[0].ScanResult
	if commands.Heartbleed == nil || commands.Heartbleed.Result == nil || commands.Heartbleed.Result.IsVulnerable {
		t.Errorf("Parse() heartbleed = '%+v', want = 'completed check with a negative verdict'", commands.Heartbleed)
	}
}

// TestRun_PreservesJsonWithDiagnostics verifies that a warning and a nonzero exit leave the JSON findings available
func TestRun_PreservesJsonWithDiagnostics(t *testing.T) {

	// Prepare and run test cases
	scanner := NewScanner(os.Args[0], "-test.run=^TestHelperSslScan$", "--")
	result, errResult := scanner.Run()

	// Verify that the result contains both the findings and the warning
	if errResult != nil || len(result.Targets) != 1 {
		t.Fatalf("Run() result and error = '%v', '%v', want = 'one target', '<nil>'", result, errResult)
	}
	if !strings.Contains(result.Stderr, "Unexpected max-age") {
		t.Errorf("Run() stderr = '%s', want = 'warning about Unexpected max-age'", result.Stderr)
	}
}

// TestHelperSslScan acts as the SSLyze process when Run starts this test binary with a JSON output path
func TestHelperSslScan(t *testing.T) {

	// Look for GoSslyze's output argument to distinguish the subprocess from an ordinary test run
	for _, arg := range os.Args {
		if !strings.HasPrefix(arg, "--json_out=") {
			continue
		}

		// Write a minimal report to the requested path before reporting a warning
		payload := `{"sslyze_version":"7.0.1","server_scan_results":[{"server_location":{"hostname":"a.domain.tld","port":443}}]}`
		if errWrite := os.WriteFile(strings.TrimPrefix(arg, "--json_out="), []byte(payload), 0600); errWrite != nil {
			t.Fatal(errWrite)
		}

		// Simulate a warning on the error stream followed by a nonzero process exit
		_, _ = fmt.Fprintln(os.Stderr, "Unexpected max-age value in HSTS header: 'bad'")
		os.Exit(1)
	}
}

// TestWithTargetIp_PinsAddress verifies that both the server name and the connection address reach SSLyze
func TestWithTargetIp_PinsAddress(t *testing.T) {

	// Prepare unit test data
	tests := []struct {
		ip   string
		want string
	}{
		{ip: "192.0.2.1", want: "a.domain.tld:443{192.0.2.1}"},
		{ip: "2001:db8::1", want: "a.domain.tld:443{2001:db8::1}"},
	}

	// Prepare and run test cases
	for _, test := range tests {
		scanner := NewScanner("sslyze")
		scanner.WithTargetIp("a.domain.tld", 443, net.ParseIP(test.ip))

		// Verify that the IP is appended separately from the hostname for both address families
		if len(scanner.args) != 1 || scanner.args[0] != test.want {
			t.Errorf("WithTargetIp('%s') arguments = '%v', want = '%s'", test.ip, scanner.args, test.want)
		}
	}
}
