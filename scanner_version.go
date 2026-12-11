package gosslyze

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const SupportedSslyzeVersion = "7.0"    // Major and minor version of the supported SSLyze report schema
const versionTimeout = 30 * time.Second // Maximum time to wait for the SSLyze help output

// Version returns the version printed by SSLyze's help command.
func Version(executable string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout)
	defer cancel()
	return readVersion(ctx, executable, args)
}

// CheckVersion verifies that the installed SSLyze version uses a supported report schema.
func CheckVersion(executable string, args ...string) error {

	// Read the installed version before checking compatibility
	version, errVersion := Version(executable, args...)
	if errVersion != nil {
		return errVersion
	}
	return verifyVersion(version)
}

// readVersion extracts the SSLyze version from one line of help output.
func readVersion(ctx context.Context, executable string, args []string) (string, error) {

	// Run the help command using the same subprocess handling as a scan
	commandArgs := append(append([]string(nil), args...), "--help")
	output := runCommand(ctx, executable, commandArgs)
	if ctx.Err() != nil {
		return "", fmt.Errorf("could not retrieve the SSLyze version: %w", ctx.Err())
	}
	if output.errRun != nil {
		return "", output.failure("could not retrieve the SSLyze version", output.errRun)
	}

	// SSLyze prints a separate line such as "SSLyze version 7.0.1"
	for _, line := range strings.Split(output.stdout, "\n") {
		version, found := strings.CutPrefix(strings.TrimSpace(line), "SSLyze version ")
		if found && strings.TrimSpace(version) != "" {
			return strings.Fields(version)[0], nil
		}
	}
	return "", errors.New("could not find the SSLyze version in its help output")
}

// verifyVersion checks the numeric patch release against the supported major and minor version.
func verifyVersion(version string) error {

	// The report schema is supported for SSLyze 7.0 patch releases
	patch, found := strings.CutPrefix(version, SupportedSslyzeVersion+".")
	if found {
		if _, errPatch := strconv.ParseUint(patch, 10, 64); errPatch == nil {
			return nil
		}
	}
	return fmt.Errorf("SSLyze version '%s' is unsupported, expected '%s.x'", version, SupportedSslyzeVersion)
}
