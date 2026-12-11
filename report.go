package gosslyze

import (
	"encoding/json"
	"errors"
	"net"
	"strings"
)

var ErrTargetNotFound = errors.New("SSLyze report has no matching target")         // No reported target has the requested identity
var ErrTargetAmbiguous = errors.New("SSLyze report has multiple matching targets") // Multiple targets have the requested identity

// HostResult contains the SSLyze report and any diagnostics collected while reading it
type HostResult struct {
	InvalidTargets     []ConnectivityError `json:"invalid_server_strings"`
	Targets            []Target            `json:"server_scan_results"`
	Url                string              `json:"sslyze_url"`
	Version            string              `json:"sslyze_version"`
	DateScansCompleted UtcTime             `json:"date_scans_completed"`
	DateScansStarted   UtcTime             `json:"date_scans_started"`

	ComplianceTestDetails string       `json:"-"` // Original TLS configuration report from the console
	Diagnostics           []Diagnostic `json:"-"` // Messages collected when reading the report and running SSLyze
	ExitCode              *int         `json:"-"` // Set by Run. A value of -1 means there was no normal exit.
}

// UnmarshalJSON retains partial observations and records where any fields could not be read
func (result *HostResult) UnmarshalJSON(data []byte) error {
	return unmarshalReport(data, result)
}

// addConsoleDiagnostics records the nonempty lines from one process stream
func (result *HostResult) addConsoleDiagnostics(kind DiagnosticKind, output string) {

	// Keep each message as a separate entry so callers can handle them individually
	for _, line := range strings.Split(output, "\n") {
		if strings.TrimSpace(line) != "" {
			line = strings.TrimSuffix(line, "\r")
			result.Diagnostics = append(result.Diagnostics, Diagnostic{Kind: kind, Message: line})
		}
	}
}

// ConnectivityError describes a target SSLyze rejected before scanning it
type ConnectivityError struct {
	Server string `json:"server_string"`
	Error  string `json:"error_message"`
}

// Target holds SSLyze's findings for one server, including whether the connection could be established
type Target struct {
	ConnectivityErrorTrace string         `json:"connectivity_error_trace"`
	ConnectivityResult     *Probing       `json:"connectivity_result"`
	ConnectivityStatus     ReportStatus   `json:"connectivity_status"`
	NetworkConfig          NetworkConfig  `json:"network_configuration"`
	ScanResult             CommandResults `json:"scan_result"`
	ScanStatus             ReportStatus   `json:"scan_status"`
	ServerLocation         ServerLocation `json:"server_location"`
	UUID                   string         `json:"uuid"`
}

// NetworkConfig records the connection options SSLyze applied to the target
type NetworkConfig struct {
	NetworkMaxRetries       int                    `json:"network_max_retries"`
	NetworkTimeout          int                    `json:"network_timeout"`
	ClientAuthCredentials   *ClientAuthCredentials `json:"tls_client_auth_credentials"`
	OpportunisticEncryption string                 `json:"tls_opportunistic_encryption"`
	Sni                     string                 `json:"tls_server_name_indication"`
	XmppToHostname          string                 `json:"xmpp_to_hostname"`
}

// ClientAuthCredentials describes the files SSLyze used for client certificate authentication
type ClientAuthCredentials struct {
	CertificateChainPath string `json:"certificate_chain_path"`
	KeyPath              string `json:"key_path"`
	KeyType              string `json:"key_type"`
}

// ServerLocation identifies the requested hostname and the connection endpoint
type ServerLocation struct {
	ConnectionType string             `json:"connection_type"`
	Hostname       string             `json:"hostname"`
	Ip             net.IP             `json:"ip_address"`
	Port           int                `json:"port"`
	HttpProxy      *HttpProxySettings `json:"http_proxy_settings"`
}

// HttpProxySettings records the proxy used to reach the target
type HttpProxySettings struct {
	Hostname          string `json:"hostname"`
	Port              int    `json:"port"`
	BasicAuthUser     string `json:"basic_auth_user"`
	BasicAuthPassword string `json:"basic_auth_password"`
}

// Probing records the initial TLS handshake SSLyze uses to choose how to run its checks
type Probing struct {
	SupportedCipher            string     `json:"cipher_suite_supported"`
	ClientAuthRequirement      string     `json:"client_auth_requirement"`
	HighestTlsVersionSupported TlsVersion `json:"highest_tls_version_supported"`
	SupportedEcdhKeyExchange   bool       `json:"supports_ecdh_key_exchange"`
}

// DiagnosticKind identifies the source of an observation about the scan
type DiagnosticKind string

const DiagnosticDecode DiagnosticKind = "decode"                // A report field could not be read
const DiagnosticInvalidTarget DiagnosticKind = "invalid-target" // SSLyze rejected the target
const DiagnosticConnectivity DiagnosticKind = "connectivity"    // SSLyze reported a connectivity error
const DiagnosticCheck DiagnosticKind = "check"                  // SSLyze reported a scan command error
const DiagnosticStderr DiagnosticKind = "stderr"                // SSLyze wrote a line to standard error
const DiagnosticStdout DiagnosticKind = "stdout"                // SSLyze wrote to standard output before an unexpected exit without stderr

// Diagnostic keeps the original message or traceback and its location, without assigning a log severity
type Diagnostic struct {
	Kind    DiagnosticKind
	Path    string // JSON field and original array indexes, if applicable
	Status  ReportStatus
	Reason  CheckErrorReason
	Message string
}

// FindTarget finds the unique reported target with this hostname and port. A supplied IP must also match.
// Use the reported hostname for internationalized DNS names. IPv6 addresses may be passed with brackets.
func (result *HostResult) FindTarget(hostname string, port int, ip net.IP) (*Target, error) {

	// Compare IP literals by address and DNS hostnames without regard to case
	hostname = unbracketHostname(hostname)
	hostnameIp := net.ParseIP(hostname)
	var match *Target
	for i := range result.Targets {
		target := &result.Targets[i]
		location := target.ServerLocation
		if location.Port != port || (ip != nil && !ip.Equal(location.Ip)) {
			continue
		}

		// Require the reported hostname even if the connection address also matches
		matchesHostname := strings.EqualFold(hostname, location.Hostname)
		if hostnameIp != nil {
			matchesHostname = hostnameIp.Equal(net.ParseIP(unbracketHostname(location.Hostname)))
		}
		if hostname == "" || !matchesHostname {
			continue
		}

		// Leave the match unresolved if more than one result has this identity
		if match != nil {
			return nil, ErrTargetAmbiguous
		}
		match = target
	}

	// Let callers distinguish a missing target from one that could not be attributed
	if match == nil {
		return nil, ErrTargetNotFound
	}
	return match, nil
}

// unbracketHostname removes IPv6 brackets before formatting or comparing a host
func unbracketHostname(hostname string) string {
	if strings.HasPrefix(hostname, "[") && strings.HasSuffix(hostname, "]") {
		return hostname[1 : len(hostname)-1]
	}
	return hostname
}

// Parse combines SSLyze's JSON findings with the TLS policy result from its console output
func Parse(jsonOut []byte, stdOut string) (*HostResult, error) {

	// Only Run needs to interpret the process exit code
	report, _, errReport := parseReport(jsonOut, stdOut)
	return report, errReport
}

// parseReport reads the findings and whether the TLS configuration check explains exit code 1
func parseReport(jsonOut []byte, stdOut string) (*HostResult, bool, error) {

	// Decode the scan results and collect any warnings about fields that could not be read
	result := &HostResult{}
	if errDecode := json.Unmarshal(jsonOut, result); errDecode != nil {
		return nil, false, errDecode
	}

	// Reject unsupported schemas before interpreting any console output
	if errVersion := verifyVersion(result.Version); errVersion != nil {
		return nil, false, errVersion
	}

	// SSLyze prints its TLS configuration check result only on the console
	policyExit := false
	startIdx := strings.Index(stdOut, "COMPLIANCE AGAINST TLS CONFIGURATION")
	if startIdx != -1 {
		policyExit = result.applyTlsConfigReport(stdOut[startIdx:])
	}

	// Return the findings together with any available policy results
	return result, policyExit, nil
}
