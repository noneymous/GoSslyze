package gosslyze

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// Version executes SSLyze with '--help' and returns its version, without checking whether it is supported by this
// wrapper. The command is given the same way as to NewScanner, e.g. the path of the SSLyze executable or the Python
// interpreter with the arguments '-m' and 'sslyze'.
func Version(sslyzePath string, sslyzeArgs ...string) (string, error) {

	// Execute SSLyze to retrieve the help message, which contains the version
	var stdout, stderr bytes.Buffer
	args := append(append([]string{}, sslyzeArgs...), "--help")
	cmd := exec.Command(sslyzePath, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	errCmd := cmd.Run()
	if errCmd != nil {
		return "", fmt.Errorf("could not execute '%s %v': %w: %s", sslyzePath, args, errCmd, stderr.String())
	}

	// Locate the version in the help message, which contains a line like 'SSLyze version 7.0.1'
	const prefix = "SSLyze version "
	msgHelp := stdout.String()
	var fields []string
	index := strings.Index(msgHelp, prefix)
	if index != -1 {
		fields = strings.Fields(msgHelp[index+len(prefix):])
	}
	if len(fields) == 0 {
		return "", fmt.Errorf("could not extract SSLyze version from help message")
	}

	// Return the first word following the prefix
	return fields[0], nil
}

// CheckVersion verifies that the version of the given SSLyze is supported by this wrapper. The command is given the
// same way as to NewScanner, see Version. Call it before scanning to ensure output can be parsed correctly.
func CheckVersion(sslyzePath string, sslyzeArgs ...string) error {

	// Retrieve the installed SSLyze version
	version, errVersion := Version(sslyzePath, sslyzeArgs...)
	if errVersion != nil {
		return fmt.Errorf("%w, please install version '%s.x'", errVersion, SupportedSslyzeVersion)
	}

	// Return the verification result of the retrieved version
	return verifyVersion(version)
}

// verifyVersion returns an error if the given SSLyze version is not supported by this wrapper.
func verifyVersion(version string) error {

	// Only accept patch releases of the supported major and minor version
	if !strings.HasPrefix(version, SupportedSslyzeVersion+".") {
		return fmt.Errorf("SSLyze version '%s' is not compatible, please install version '%s.x'", version, SupportedSslyzeVersion)
	}

	// Return nil as everything went fine
	return nil
}
