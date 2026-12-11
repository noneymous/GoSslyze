package gosslyze

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// ErrContextExpired indicates that the caller canceled the scan or its deadline passed.
var ErrContextExpired = errors.New("SSLyze scan context expired")

// Scanner configures one SSLyze invocation. Set options before calling Run.
type Scanner struct {
	executable  string
	args        []string
	ctx         context.Context
	targetError error
}

// NewScanner accepts an SSLyze executable or a Python interpreter with the arguments "-m", "sslyze".
func NewScanner(executable string, args ...string) *Scanner {
	return &Scanner{executable: executable, args: append([]string(nil), args...)}
}

// WithContext lets the caller cancel the scan. A nil context uses context.Background.
func (scanner *Scanner) WithContext(ctx context.Context) {
	scanner.ctx = ctx
}

// Run returns the findings SSLyze wrote, together with an error if the scan failed or was canceled.
// A reported TLS configuration failure is a finding. Its exit code is available on the report.
func (scanner *Scanner) Run() (*HostResult, error) {

	// Reject invalid input before launching SSLyze
	if scanner.targetError != nil {
		return nil, scanner.targetError
	}
	if scanner.executable == "" {
		return nil, errors.New("SSLyze executable is missing")
	}

	// Use the caller's deadline when available
	ctx := scanner.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil, ErrContextExpired
	}

	// Reserve a private JSON file and close the handle before SSLyze opens it on Windows
	file, errFile := os.CreateTemp("", "sslyze-*.json")
	if errFile != nil {
		return nil, fmt.Errorf("could not create temporary SSLyze output: %w", errFile)
	}
	defer func() { _ = os.Remove(file.Name()) }()
	if errClose := file.Close(); errClose != nil {
		return nil, fmt.Errorf("could not close temporary SSLyze output: %w", errClose)
	}

	// Keep the output path private to this run
	args := append(append([]string(nil), scanner.args...), "--json_out="+file.Name())
	output := runCommand(ctx, scanner.executable, args)

	// Read the report even after an error because SSLyze may already have written findings
	data, errData := os.ReadFile(file.Name())
	if errData != nil {
		return nil, output.reportError(ctx, errData)
	}
	report, policyExit, errReport := parseReport(data, output.stdout)
	if errReport != nil {
		return nil, output.reportError(ctx, errReport)
	}

	// Retain the process outcome and the diagnostics from standard error
	exitCode := output.exitCode
	report.ExitCode = &exitCode
	report.addConsoleDiagnostics(DiagnosticStderr, output.stderr)

	// Preserve findings already written when a deadline or cancellation interrupted the scan
	if ctx.Err() != nil {
		return report, ErrContextExpired
	}

	// Only a reported policy failure or incomplete comparison explains SSLyze's exit 1
	if output.errRun != nil && !(exitCode == 1 && policyExit) {

		// Keep stdout as troubleshooting evidence when the process did not explain itself on stderr
		if strings.TrimSpace(output.stderr) == "" {
			report.addConsoleDiagnostics(DiagnosticStdout, strings.TrimSuffix(output.stdout, report.ComplianceTestDetails))
		}

		// Return the process error separately so callers can handle console messages at their own level
		return report, fmt.Errorf("SSLyze subprocess failed: %w", output.errRun)
	}

	// Return usable findings, including any reported policy violation
	return report, nil
}

// UpdateTrustStores runs SSLyze's maintenance command with the supplied executable and base arguments.
func UpdateTrustStores(ctx context.Context, executable string, args ...string) error {

	// Allow callers to omit a deadline explicitly
	if ctx == nil {
		ctx = context.Background()
	}

	// The maintenance command updates files and produces no scan report
	commandArgs := append(append([]string(nil), args...), "--update_trust_stores")
	output := runCommand(ctx, executable, commandArgs)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if output.errRun != nil {
		return output.failure("could not update SSLyze trust stores", output.errRun)
	}
	return nil
}

// commandOutput contains the process outcome and captured console streams
type commandOutput struct {
	exitCode int
	errRun   error
	stdout   string
	stderr   string
}

// runCommand captures both streams and bounds the wait when a child keeps one of the pipes open.
func runCommand(ctx context.Context, executable string, args []string) commandOutput {

	// Use separate streams because SSLyze puts TLS configuration and diagnostics on different streams
	var stdout, stderr bytes.Buffer
	command := exec.CommandContext(ctx, executable, args...)
	command.Stdout, command.Stderr = &stdout, &stderr
	command.WaitDelay = time.Second

	// Record how the process finished, even if it never started
	errRun := command.Run()
	return commandOutput{
		exitCode: command.ProcessState.ExitCode(),
		errRun:   errRun,
		stdout:   stdout.String(),
		stderr:   stderr.String(),
	}
}

// reportError explains why no readable scan report could be returned.
func (output commandOutput) reportError(ctx context.Context, errReport error) error {

	// A canceled process can leave an empty or partially written file
	if ctx.Err() != nil {
		return ErrContextExpired
	}

	// Retain the report error alongside the process error when both occurred
	if output.errRun != nil {
		return output.failure("could not run SSLyze", errors.Join(output.errRun, errReport))
	}
	return output.failure("could not read SSLyze report", errReport)
}

// failure adds the process's own explanation, without printing the command arguments.
func (output commandOutput) failure(action string, cause error) error {

	// Some SSLyze startup errors are printed on stdout
	details := strings.TrimSpace(output.stderr)
	if details == "" {
		details = strings.TrimSpace(output.stdout)
	}

	// Omit empty diagnostic text
	if details == "" {
		return fmt.Errorf("%s: %w", action, cause)
	}
	return fmt.Errorf("%s: %w: %s", action, cause, details)
}
