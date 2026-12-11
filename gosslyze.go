package gosslyze

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ErrContextExpired indicates that the caller canceled the scan or its deadline passed
var ErrContextExpired = errors.New("SSLyze scan context expired")

// Scanner holds the SSLyze command, its arguments, and the context for the scan
type Scanner struct {
	ctx  context.Context // Context
	path string          // Binary path
	args []string        // Args for SSLyze
}

// NewScanner is the constructor for SSLyze wrapper
func NewScanner(sslyzePath string, args ...string) Scanner {

	// Initialize values
	scanner := Scanner{
		path: sslyzePath,
		args: args,
	}

	// Adds a default context to the scanner
	if scanner.ctx == nil {
		scanner.ctx = context.Background()
	}

	return scanner
}

// Run executes SSLyze and returns the findings it can read. If the scan is interrupted after SSLyze writes its
// findings, Run returns them together with ErrContextExpired.
func (scanner *Scanner) Run() (*HostResult, error) {

	// Reserve a separate JSON file for this run so scan findings stay separate from console output
	tempFile, errTempFile := os.CreateTemp("", "sslyze-*.json")
	if errTempFile != nil {
		return nil, fmt.Errorf("could not create temporary SSLyze output: %w", errTempFile)
	}

	// Remove the file on every exit, including cancellation and startup errors
	jsonPath := tempFile.Name()
	defer func() {
		_ = os.Remove(jsonPath)
	}()

	// Close Go's file handle so the SSLyze process can open the file for writing
	if errClose := tempFile.Close(); errClose != nil {
		return nil, fmt.Errorf("could not close temporary SSLyze output: %w", errClose)
	}

	// Keep the output path local to this call so repeated runs can use the same scanner settings
	args := append([]string(nil), scanner.args...)
	args = append(args, "--json_out="+jsonPath)

	// Stop the process when the scan is canceled. Limit how long Go waits if a child process keeps a console pipe open.
	cmd := exec.CommandContext(scanner.ctx, scanner.path, args...)
	cmd.WaitDelay = time.Second

	// Capture standard output for the TLS configuration check and standard error for warnings and errors
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	// Wait for SSLyze to finish writing before reading its output file
	errRun := cmd.Run()

	// Read the findings even after a nonzero exit. SSLyze may exit that way when a server fails its TLS policy check.
	jsonOut, errJsonOut := os.ReadFile(jsonPath)
	if errJsonOut != nil {

		// Report cancellation if the scan was interrupted before its output could be read
		if scanner.ctx.Err() != nil {
			return nil, ErrContextExpired
		}

		// Report the file error when the scan was still active
		return nil, fmt.Errorf("could not read SSLyze output: %w", errJsonOut)
	}

	// Read the JSON findings and the TLS policy verdict printed on the console
	result, errResult := Parse(jsonOut, stdout.String())
	if errResult != nil {

		// A canceled process may have left a partially written JSON file
		if scanner.ctx.Err() != nil {
			return nil, ErrContextExpired
		}

		// Prefer the error stream for context. Some startup failures print their explanation to standard output.
		details := strings.TrimSpace(stderr.String())
		if details == "" {
			details = strings.TrimSpace(stdout.String())
		}

		// Report an execution failure if it explains why the scan produced no readable result
		if errRun != nil {
			return nil, fmt.Errorf("could not run SSLyze: %w: %s", errRun, details)
		}

		// Report the parsing failure if SSLyze exited successfully
		return nil, fmt.Errorf("could not parse SSLyze output: %w: %s", errResult, details)
	}

	// Attach warnings separately so callers can see why an individual check may be incomplete
	result.Stderr = strings.TrimSpace(stderr.String())

	// Return the findings already written even if the scan was interrupted afterward
	if scanner.ctx.Err() != nil {
		return result, ErrContextExpired
	}

	// Return the readable findings with any diagnostics attached
	return result, nil
}

// WithTarget adds a hostname or IP address and port. IPv6 addresses may be passed with or without brackets.
func (scanner *Scanner) WithTarget(target string, port int) {
	scanner.withTarget(target, port, nil)
}

// WithTargetIp adds a target whose connection goes to a specific IP address. SSLyze still uses the hostname
// for DNS checks and to tell the server which site to present. A nil IP lets SSLyze resolve the hostname.
func (scanner *Scanner) WithTargetIp(hostname string, port int, ip net.IP) {
	scanner.withTarget(hostname, port, ip)
}

// WithContext adds a context to the scanner, to make it cancellable and able to time out.
func (s *Scanner) WithContext(ctx context.Context) {
	s.ctx = ctx
}

// WithTlsConfig adds a check for the server's TLS configurations against one of the TLS configurations recommended by
// TLSRef (https://docs.tlsref.org/server-side-tls.html). Available options are: "modern", "intermediate" and
// "disable". Set to "intermediate" per default. Pass "disable" to disable this check.
func (s *Scanner) WithTlsConfig(config string) {
	s.args = append(s.args, fmt.Sprintf("--tls_config=%s", config))
}

// WithCustomTlsConfig adds a check for the server's TLS configuration against a custom configuration, instead of one of
// TLSRef's. The path must point to a JSON file following the TLSRef format. Cannot be combined with WithTlsConfig.
func (s *Scanner) WithCustomTlsConfig(path string) {
	s.args = append(s.args, fmt.Sprintf("--custom_tls_config=%s", path))
}

// UpdateTrustStores updates the default trust stores used by SSLyze. The latest stores will be downloaded from
// https://github.com/nabla-c0d3/trust_stores_observatory. This option is meant to be used
// separately, and will silence any other command line option supplied to SSLyze.
func (s *Scanner) UpdateTrustStores() {
	s.args = []string{"--update_trust_stores"}
}

// WithTargetsFile will read the list of targets to scan from the file defined by the 'path' parameter. The file should
// have a host and port per line with the format 'host:port'
func (s *Scanner) WithTargetsFile(path string) {
	s.args = append(s.args, fmt.Sprintf("--targets_in=%s", path))
}

// WithQuiet does not output anything to stdout; useful when using --json_out.
func (s *Scanner) WithQuiet() {
	s.args = append(s.args, "--quiet")
}

// WithSlowConnection reduces the number of concurrent connections. The scan will therefore be slower but more reliable
// if the connection between the host and server is slow or the server can not handle many connections.
func (s *Scanner) WithSlowConnection() {
	s.args = append(s.args, "--slow_connection")
}

// WithHttpsTunnel tunnels all traffic to the target server(s) through an HTTP CONNECT proxy. HTTP_TUNNEL should be the
// proxy's URL: 'http://USER:PW@HOST:PORT/' (or 'http://HOST:PORT', if no authentication is required).
// For proxies requiring authentication, only basic authentication is supported.
func (s *Scanner) WithHttpsTunnel(proxy string) {
	s.args = append(s.args, fmt.Sprintf("--https_tunnel=%s", proxy))
}

// WithStartTls will perform a StartTLS handshake when connecting to the target server(s). 'prot' should be one of the following:
// smtp, xmpp, xmpp_server, pop3, ftp, imap, ldap, rdp, postgres, auto
// Where auto will deduce the protocol from the supplied port number.
func (s *Scanner) WithStartTls(prot string) {
	s.args = append(s.args, fmt.Sprintf("--starttls=%s", prot))
}

// WithXmppTo should be set with 'starttls xmpp'. The parameter should be the hostname that is supposed to be set in the
// 'to' field of the XMPP stream. Default is the server's hostname.
func (s *Scanner) WithXmppTo(xmppTo string) {
	s.args = append(s.args, fmt.Sprintf("--xmpp_to=%s", xmppTo))
}

// WithSni adds server name indication usage. Only affects tls1.0+ connections.
// NOTE: SNI seems a bit buggy, it is neither possible to specify multiple SNI-hostnames for a single target scan nor is
// it possible to set a SNI-hostname for one target in a multi target scan.
func (s *Scanner) WithSni(sni string) {
	s.args = append(s.args, fmt.Sprintf("--sni=%s", sni))
}

// WithRenegotiation test the server(s) for client-initiated renegotiation and secure renegotiation support.
func (s *Scanner) WithRenegotiation() {
	s.args = append(s.args, "--reneg")
}

// WithHeartbleed tests the server(s) for the OpenSSL Heartbleed vulnerability.
func (s *Scanner) WithHeartbleed() {
	s.args = append(s.args, "--heartbleed")
}

// WithRobot test the server(s) for the "Return Of Bleichenbacher's Oracle Threat" vulnerability.
func (s *Scanner) WithRobot() {
	s.args = append(s.args, "--robot")
}

// WithCompression tests the server(s) for Zlib compression support.
func (s *Scanner) WithCompression() {
	s.args = append(s.args, "--compression")
}

// WithHttpHeaders will test the server(s) for security related HTTP headers like "HTTP Strict Transport Security" (HSTS)
// and "HTTP Public Key Pinning" (HPKP) within the response. Does also compute the HPKP pins for the server(s) current certificate chain.
func (s *Scanner) WithHttpHeaders() {
	s.args = append(s.args, "--http_headers")
}

// WithCcs test the server(s) for the OpenSSL CCS injection vulnerability (CVE-2014-0224).
func (s *Scanner) WithCcs() {
	s.args = append(s.args, "--openssl_ccs")
}

// WithEarlyData test the server(s) for TLS1.3 early data support. Does only work with HTTPS server(s).
func (s *Scanner) WithEarlyData() {
	s.args = append(s.args, "--early_data")
}

// WithFallback test the server(s) for support of the TLS_FALLBACK_SCSV ciphers suite which prevents downgrade attacks.
func (s *Scanner) WithFallback() {
	s.args = append(s.args, "--fallback")
}

// WithSupportedGroups tests the server(s) for supported key exchange groups, including post-quantum/hybrid groups,
// elliptic curve groups and finite field Diffie-Hellman groups.
func (s *Scanner) WithSupportedGroups() {
	s.args = append(s.args, "--supported_groups")
}

// WithEch tests the server(s) for Encrypted Client Hello (ECH) support, based on the ECHConfigList published in DNS
// HTTPS/SVCB records.
func (s *Scanner) WithEch() {
	s.args = append(s.args, "--ech")
}

// WithResume tests the server(s) for session resumption support using session IDs and TLS session tickets (RFC 5077).
func (s *Scanner) WithResume() {
	s.args = append(s.args, "--resum")
}

// WithResumeAttempts is to be used with WithResume. Sets the number of session resumptions (both with Session IDs and TLS Tickets)
// that SSLyze should attempt. The default value is 5, but a higher value such as 100 can be used to get a more accurate
// measure of how often session resumption succeeds or fails with the server.
func (s *Scanner) WithResumeAttempts(resumeAttempts int) {
	s.args = append(s.args, fmt.Sprintf("--resum_attempts=%d", resumeAttempts))
}

// WithCertInfo check validity of server(s) certificate(s) against trust stores (mozzila , apple etc), check for OCSP stapling support.
func (s *Scanner) WithCertInfo() {
	s.args = append(s.args, "--certinfo")
}

// WithCaFile sets the path to a local trust store file (with root certificates in PEM format) to verify the
// validity of the server(s) certificate's chain(s) against.
func (s *Scanner) WithCaFile(path string) {
	s.args = append(s.args, fmt.Sprintf("--certinfo_ca_file=%s", path))
}

// WithClientCert sets the client certificate chain for authentication. The certificates must be in PEM format and must
// be sorted starting with the subject's client certificate, followed by intermediate CA certificates if applicable.
// Additionally, the path of the client's private key file is set, as it is needed for client authentication as well.
func (s *Scanner) WithClientCert(chainPath string, keyPath string) {
	s.args = append(s.args, fmt.Sprintf("--cert=%s", chainPath))
	s.args = append(s.args, fmt.Sprintf("--key=%s", keyPath))
}

// WithClientKeyFormat sets the format of the client's private key file. either "DER" or "PEM" (default)
func (s *Scanner) WithClientKeyFormat(format string) {
	s.args = append(s.args, fmt.Sprintf("--keyform=%s", format))
}

// WithClientKeyPass sets the passphrase of the client's private key.
func (s *Scanner) WithClientKeyPass(pass string) {
	s.args = append(s.args, fmt.Sprintf("--pass=%s", pass))
}

// WithSslV2 list the SSL 2.0 OpenSSL ciphers suites.
func (s *Scanner) WithSslV2() {
	s.args = append(s.args, "--sslv2")
}

// WithSslV3 list the SSL 3.0 OpenSSL ciphers suites.
func (s *Scanner) WithSslV3() {
	s.args = append(s.args, "--sslv3")
}

// WithTlsV1 list the tls 1.0 OpenSSL ciphers suites.
func (s *Scanner) WithTlsV1() {
	s.args = append(s.args, "--tlsv1")
}

// WithTlsV1_1 list the tls 1.1 OpenSSL ciphers suites.
func (s *Scanner) WithTlsV1_1() {
	s.args = append(s.args, "--tlsv1_1")
}

// WithTlsV1_2 list the tls 1.2 OpenSSL ciphers suites.
func (s *Scanner) WithTlsV1_2() {
	s.args = append(s.args, "--tlsv1_2")
}

// WithTlsV1_3 list the tls 1.3 OpenSSL ciphers suites.
func (s *Scanner) WithTlsV1_3() {
	s.args = append(s.args, "--tlsv1_3")
}

// WithEms tests a server for TLS Extended Master Secret extension support.
func (s *Scanner) WithEms() {
	s.args = append(s.args, "--ems")
}

// withTarget formats the server name, port, and optional connection IP for the SSLyze command line
func (scanner *Scanner) withTarget(hostname string, port int, ip net.IP) {

	// Remove any existing IPv6 brackets because JoinHostPort adds them when needed
	if strings.HasPrefix(hostname, "[") && strings.HasSuffix(hostname, "]") {
		hostname = hostname[1 : len(hostname)-1]
	}

	// Build the target in SSLyze's host:port format
	endpoint := net.JoinHostPort(hostname, strconv.Itoa(port))

	// Add the connection address in braces so SSLyze can use the hostname for its checks
	if ip != nil {
		endpoint += "{" + ip.String() + "}"
	}

	// Pass the full target as a single command-line argument
	scanner.args = append(scanner.args, endpoint)
}

// Parse combines SSLyze's JSON findings with the TLS policy verdict from its console output
func Parse(jsonOut []byte, stdOut string) (*HostResult, error) {

	// Decode the scan results and collect any warnings about fields that could not be read
	result := &HostResult{}
	warnings, errDecode := decodeScanFields(jsonOut, result)
	if errDecode != nil {
		return nil, errDecode
	}
	result.DecodeWarnings = warnings

	// SSLyze prints the outcome of its check against the TLSRef recommendations only on the console
	startIdx := strings.Index(stdOut, "COMPLIANCE AGAINST TLS CONFIGURATION")
	if startIdx != -1 {

		// Save the policy check details so callers can see the reasons behind the verdict
		checkResult := stdOut[startIdx:]
		result.ComplianceTestDetails = checkResult

		// Match each verdict to the correct host and port
		for i, target := range result.Targets {
			result.Targets[i].ScanResult.IsCompliant = parseCompliance(
				checkResult,
				target.ServerLocation.Hostname,
				target.ServerLocation.Port,
			)
		}
	}

	// Verify that the report came from an SSLyze version whose fields this wrapper understands
	if errVersion := verifyVersion(result.Version); errVersion != nil {
		return nil, errVersion
	}

	// Return the findings together with any available policy verdicts
	return result, nil
}

// parseCompliance reports whether SSLyze found that a target met the TLS policy. A nil result means the check did
// not reach a verdict or was disabled.
func parseCompliance(checkResult string, hostname string, port int) *bool {

	// Match SSLyze's console label, for example 'domain.tld:443: OK - Compliant.'
	prefix := fmt.Sprintf("%s:%d: ", hostname, port)
	for _, line := range strings.Split(checkResult, "\n") {

		// Skip headings, explanations, and results for other targets
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, prefix) {
			continue
		}

		// Read only explicit pass and fail verdicts. SSLyze prints ERROR when a required check could not finish.
		verdict := strings.TrimPrefix(line, prefix)
		switch {
		case strings.HasPrefix(verdict, "OK -"):

			// Record that the server met the policy
			compliant := true
			return &compliant

		case strings.HasPrefix(verdict, "FAILED -"):

			// Record that the scan found a policy violation
			compliant := false
			return &compliant
		}
	}

	// Leave the verdict unknown when the report has no explicit pass or fail for this target
	return nil
}
