package gosslyze

import (
	"fmt"
	"strings"
)

// TlsConfigStatus is the TLS configuration check result shown by SSLyze on the console
type TlsConfigStatus string

const TlsConfigUnknown TlsConfigStatus = ""            // SSLyze supplied no recognized status for this target
const TlsConfigCompliant TlsConfigStatus = "COMPLIANT" // The target met the TLS configuration
const TlsConfigNoncompliant TlsConfigStatus = "FAILED" // The target did not meet the TLS configuration
const TlsConfigIncomplete TlsConfigStatus = "ERROR"    // SSLyze could not complete the comparison
const TlsConfigDisabled TlsConfigStatus = "DISABLED"   // SSLyze disabled the TLS configuration check
const TlsConfigAmbiguous TlsConfigStatus = "AMBIGUOUS" // The console label could not identify a single target

// tlsConfigLabel uses the same hostname and port label SSLyze prints in its console report
func tlsConfigLabel(hostname string, port int) string {
	return fmt.Sprintf("%s:%d", hostname, port)
}

// readTlsConfigStatuses reads only the explicit values printed by SSLyze's TLS configuration check
func readTlsConfigStatuses(report string, targetLabels map[string]int) (map[string]TlsConfigStatus, bool, bool) {

	// Index exact labels so different ports and similarly named hosts keep their separate results
	statuses := make(map[string]TlsConfigStatus)
	var disabled, policyExit bool
	for _, line := range strings.Split(report, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Disabled;") {
			disabled = true
			continue
		}

		// SSLyze formats the label as host:port, followed by a colon and space
		label, description, found := strings.Cut(line, ": ")
		if !found || targetLabels[label] == 0 {
			continue
		}

		// Only report statuses that SSLyze prints explicitly
		var status TlsConfigStatus
		switch {
		case strings.HasPrefix(description, "OK -"):
			status = TlsConfigCompliant
		case strings.HasPrefix(description, "FAILED -"):
			status = TlsConfigNoncompliant
		case strings.HasPrefix(description, "ERROR -"):
			status = TlsConfigIncomplete
		default:
			continue
		}

		// SSLyze exits 1 after an explicit policy failure or incomplete check
		policyExit = policyExit || status == TlsConfigNoncompliant || status == TlsConfigIncomplete

		// Duplicate console labels are ambiguous even when the results agree
		if _, repeated := statuses[label]; repeated {
			status = TlsConfigAmbiguous
		}
		statuses[label] = status
	}

	// Return the per-target statuses and any explicit report-wide disabled message
	return statuses, disabled, policyExit
}

// Passed returns a pointer to true for a pass, a pointer to false for a fail, or nil for any other status
func (status TlsConfigStatus) Passed() *bool {
	switch status {
	case TlsConfigCompliant, TlsConfigNoncompliant:
		compliant := status == TlsConfigCompliant
		return &compliant
	default:
		return nil
	}
}

// applyTlsConfigReport attaches TLS policy results and reports whether the policy explains exit code 1
func (result *HostResult) applyTlsConfigReport(console string) bool {

	// Save the original text and count collisions in the labels printed by SSLyze
	result.ComplianceTestDetails = console
	labelCounts := make(map[string]int, len(result.Targets))
	for _, target := range result.Targets {
		labelCounts[tlsConfigLabel(target.ServerLocation.Hostname, target.ServerLocation.Port)]++
	}

	// Count only statuses for targets in the JSON report when explaining a process exit
	statuses, disabled, policyExit := readTlsConfigStatuses(console, labelCounts)

	// Attribute the status only when the console identifies the target uniquely
	for i := range result.Targets {
		target := &result.Targets[i]
		label := tlsConfigLabel(target.ServerLocation.Hostname, target.ServerLocation.Port)
		status := statuses[label]
		switch {
		case status != TlsConfigUnknown && labelCounts[label] > 1:
			status = TlsConfigAmbiguous
		case status == TlsConfigUnknown && disabled:
			status = TlsConfigDisabled
		}
		target.ScanResult.TlsConfigStatus = status
	}

	// Tell the runner whether SSLyze explicitly reported a failed or incomplete comparison
	return policyExit
}
