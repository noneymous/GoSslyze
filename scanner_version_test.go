package gosslyze

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

// TestHelperHelpMessage is not a real test. It is executed as a fake SSLyze command by TestVersion and prints the help
// message given via environment variable.
func TestHelperHelpMessage(t *testing.T) {

	// Only act as the fake command if requested by the calling test
	msgHelp, isHelper := os.LookupEnv("GOSSLYZE_TEST_HELP_MESSAGE")
	if !isHelper {
		return
	}

	// Hang instead of answering if the calling test checks the timeout
	if os.Getenv("GOSSLYZE_TEST_HELP_HANG") != "" {
		time.Sleep(time.Minute)
	}

	// Print the help message and exit before the test framework reports anything
	fmt.Print(msgHelp)
	os.Exit(0)
}

// TestVersion verifies that the version is extracted from SSLyze's help message.
func TestVersion(t *testing.T) {

	tests := []struct {
		name            string
		msgHelp         string
		expectedVersion string
		wantErr         bool
	}{
		{
			name:            "Help message",
			msgHelp:         "usage: sslyze [-h]\n\nSSLyze version 7.0.1\n\npositional arguments:\n  target\n",
			expectedVersion: "7.0.1",
		},
		{
			name:            "Version at the end without line break",
			msgHelp:         "SSLyze version 7.0.1",
			expectedVersion: "7.0.1",
		},
		{
			name:    "No version",
			msgHelp: "usage: sslyze [-h]\n",
			wantErr: true,
		},
		{
			name:    "Prefix without version",
			msgHelp: "SSLyze version ",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			// Let the test binary act as SSLyze command printing the help message
			t.Setenv("GOSSLYZE_TEST_HELP_MESSAGE", tt.msgHelp)
			version, errVersion := Version(os.Args[0], "-test.run=^TestHelperHelpMessage$", "--") // Separator keeps the appended --help from being parsed as test flag
			if (errVersion != nil) != tt.wantErr {
				t.Fatalf("Version() error = %v, wantErr %v", errVersion, tt.wantErr)
			}
			if version != tt.expectedVersion {
				t.Errorf("version = %q, want %q", version, tt.expectedVersion)
			}
		})
	}
}

// TestVersion_NotExecutable verifies that an error is returned if the version cannot be retrieved.
func TestVersion_NotExecutable(t *testing.T) {

	// Retrieve the version of a command that does not exist
	version, errVersion := Version("./does-not-exist/sslyze")
	if errVersion == nil {
		t.Errorf("expected an error for a missing executable")
	}
	if version != "" {
		t.Errorf("version = %q, want empty string", version)
	}
}

// TestCheckVersion_NotExecutable verifies that an error is returned if SSLyze cannot be executed.
func TestCheckVersion_NotExecutable(t *testing.T) {

	// Check a command that does not exist
	errVersion := CheckVersion("./does-not-exist/sslyze")
	if errVersion == nil {
		t.Errorf("expected an error for a missing executable")
	}
}

// TestVerifyVersion verifies that only patch releases of the supported version are accepted.
func TestVerifyVersion(t *testing.T) {

	tests := []struct {
		name    string
		version string
		wantErr bool
	}{
		{name: "Supported patch release", version: SupportedSslyzeVersion + ".1"},
		{name: "Previous minor release", version: "6.3.1", wantErr: true},
		{name: "Prefix of another release", version: SupportedSslyzeVersion + "0.1", wantErr: true},
		{name: "Empty version", version: "", wantErr: true},
		{name: "empty-patch-number", version: "7.0.", wantErr: true},
		{name: "unrecognized-patch", version: "7.0.invalid", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {

			// Verify version
			errVerify := verifyVersion(tt.version)
			if (errVerify != nil) != tt.wantErr {
				t.Errorf("verifyVersion(%q) error = %v, wantErr %v", tt.version, errVerify, tt.wantErr)
			}
		})
	}
}

// TestVersion_Timeout verifies that a command that does not answer in time is aborted with a timeout error.
func TestVersion_Timeout(t *testing.T) {

	// Let the test binary act as hanging SSLyze command
	t.Setenv("GOSSLYZE_TEST_HELP_MESSAGE", "SSLyze version 7.0.1")
	t.Setenv("GOSSLYZE_TEST_HELP_HANG", "1")

	// Use a short deadline without changing the production default
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	// Verify the hanging command returns the original deadline error
	start := time.Now()
	version, errVersion := readVersion(ctx, os.Args[0], []string{"-test.run=^TestHelperHelpMessage$", "--"})
	if !errors.Is(errVersion, context.DeadlineExceeded) {
		t.Errorf("readVersion() error = '%v', want a deadline error", errVersion)
	}
	if version != "" {
		t.Errorf("version = %q, want empty string", version)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Errorf("Version() returned after %s, want = shortly after the timeout", elapsed)
	}
}
