package gosslyze

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
)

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

// TestRun_PreservesJsonWithDiagnostics verifies that a warning and a nonzero exit leave the JSON findings available
func TestRun_PreservesJsonWithDiagnostics(t *testing.T) {

	// Prepare and run test cases
	scanner := NewScanner(os.Args[0], "-test.run=^TestHelperSslScan$", "--", "policy-exit")
	result, errResult := scanner.Run()

	// Verify that a reported policy failure still yields findings
	if errResult != nil || result == nil || len(result.Targets) != 1 {
		t.Fatalf("Run() result and error = '%v', '%v', want = 'one target', '<nil>'", result, errResult)
	}
	if result.ExitCode == nil || *result.ExitCode != 1 {
		t.Errorf("Run() exit code = '%v', want '1'", result.ExitCode)
	}

	// Verify that the original warning is available through diagnostics
	if len(result.Diagnostics) != 1 || result.Diagnostics[0].Kind != DiagnosticStderr ||
		!strings.Contains(result.Diagnostics[0].Message, "Unexpected max-age") {
		t.Errorf("Run() diagnostics = '%+v', want one stderr diagnostic", result.Diagnostics)
	}
}

// TestRun_UnexpectedExit_KeepsReport verifies that usable JSON and an unexplained process failure both reach callers
func TestRun_UnexpectedExit_KeepsReport(t *testing.T) {

	// Prepare unit test data
	tests := []struct {
		name        string
		mode        string
		wantKind    DiagnosticKind
		wantMessage string
	}{
		{
			name:        "no-policy-line",
			wantKind:    DiagnosticStderr,
			wantMessage: "Unexpected max-age",
		},
		{
			name:        "unrelated-policy-line",
			mode:        "unrelated-policy-line",
			wantKind:    DiagnosticStderr,
			wantMessage: "Unexpected max-age",
		},
		{
			name:        "stdout-only",
			mode:        "stdout-only",
			wantKind:    DiagnosticStdout,
			wantMessage: "SSLyze startup detail",
		},
	}

	// Prepare and run test cases
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			scanner := NewScanner(os.Args[0], "-test.run=^TestHelperSslScan$", "--", test.mode)
			result, errResult := scanner.Run()

			// Verify that the caller receives both the findings and the unexpected process error
			var exitError *exec.ExitError
			if result == nil || len(result.Targets) != 1 || !errors.As(errResult, &exitError) || exitError.ExitCode() != 1 {
				t.Fatalf("Run() report = '%v', error = '%v', want usable report and exit error '1'", result, errResult)
			}

			// Verify that console messages remain readable separately from the process error
			if len(result.Diagnostics) != 1 || result.Diagnostics[0].Kind != test.wantKind ||
				!strings.Contains(result.Diagnostics[0].Message, test.wantMessage) {
				t.Errorf("Run() diagnostics = '%+v', want one '%s' diagnostic about '%s'",
					result.Diagnostics, test.wantKind, test.wantMessage)
			}
			if strings.Contains(errResult.Error(), test.wantMessage) {
				t.Errorf("Run() error = '%v', want exit error without the console message", errResult)
			}
		})
	}
}

// TestNewScanner_OwnsBaseArguments keeps one scanner's options independent of the caller's argument slice
func TestNewScanner_OwnsBaseArguments(t *testing.T) {

	// Leave room in the caller's slice so append would reuse its backing storage
	args := make([]string, 1, 3)
	args[0] = "-m"
	first := NewScanner("python", args...)
	second := NewScanner("python", args...)
	first.WithQuiet()
	second.WithSlowConnection()
	args[0] = "changed"

	// Verify one scanner's arguments survive later configuration changes
	if len(first.args) != 2 || first.args[0] != "-m" || first.args[1] != "--quiet" {
		t.Errorf("NewScanner() arguments = '%v', want '-m --quiet'", first.args)
	}
}

// TestRun_RejectsTargetOptions verifies that an invalid target cannot reach the CLI as a flag.
func TestRun_RejectsTargetOptions(t *testing.T) {

	// The invalid target must be rejected before SSLyze is launched
	scanner := NewScanner("unused-executable")
	scanner.WithTarget("--update_trust_stores", 443)
	report, errReport := scanner.Run()
	if report != nil || errReport == nil || !strings.Contains(errReport.Error(), "invalid SSLyze target") {
		t.Errorf("Run() report = '%v', error = '%v', want an invalid target error", report, errReport)
	}
}

// TestHelperSslScan acts as the SSLyze process when Run starts this test binary with a JSON output path
func TestHelperSslScan(t *testing.T) {

	// Simulate SSLyze's explicit policy failure when requested by the calling test
	stdoutOnly := false
	for _, arg := range os.Args {
		switch arg {
		case "policy-exit":
			_, _ = fmt.Fprint(os.Stdout, "COMPLIANCE AGAINST TLS CONFIGURATION\n    a.domain.tld:443: FAILED - Not compliant.\n")
		case "unrelated-policy-line":
			_, _ = fmt.Fprint(os.Stdout, "COMPLIANCE AGAINST TLS CONFIGURATION\n    other.domain.tld:443: FAILED - Not compliant.\n")
		case "stdout-only":
			_, _ = fmt.Fprint(os.Stdout, "SSLyze startup detail\nCOMPLIANCE AGAINST TLS CONFIGURATION\n    Disabled; use --tls_config.\n")
			stdoutOnly = true
		}
	}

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
		if !stdoutOnly {
			_, _ = fmt.Fprintln(os.Stderr, "Unexpected max-age value in HSTS header: 'bad'")
		}

		// Use SSLyze's exit code for a failed policy check or an unexpected process error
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
