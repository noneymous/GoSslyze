package gosslyze

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// WithTarget adds a hostname or IP address and port. IPv6 addresses may be passed with or without brackets.
func (scanner *Scanner) WithTarget(target string, port int) {
	scanner.withTarget(target, port, nil)
}

// WithTargetIp adds a target whose connection goes to a specific IP address. SSLyze still uses the hostname
// for DNS checks and to tell the server which site to present. A nil IP lets SSLyze resolve the hostname.
func (scanner *Scanner) WithTargetIp(hostname string, port int, ip net.IP) {
	scanner.withTarget(hostname, port, ip)
}

// WithTlsConfig adds a check for the server's TLS configurations against one of the TLS configurations recommended by
// TLSRef (https://docs.tlsref.org/server-side-tls.html). Available options are: "modern", "intermediate" and
// "disable". Set to "intermediate" per default. Pass "disable" to disable this check.
func (scanner *Scanner) WithTlsConfig(config string) {
	scanner.args = append(scanner.args, "--tls_config="+config)
}

// WithCustomTlsConfig adds a check for the server's TLS configuration against a custom configuration, instead of one of
// TLSRef's. The path must point to a JSON file following the TLSRef format. Cannot be combined with WithTlsConfig.
func (scanner *Scanner) WithCustomTlsConfig(path string) {
	scanner.args = append(scanner.args, "--custom_tls_config="+path)
}

// WithTargetsFile will read the list of targets to scan from the file defined by the 'path' parameter. The file should
// have a host and port per line with the format 'host:port'
func (scanner *Scanner) WithTargetsFile(path string) {
	scanner.args = append(scanner.args, "--targets_in="+path)
}

// WithQuiet suppresses scan details on stdout. SSLyze still prints the TLS configuration check result.
func (scanner *Scanner) WithQuiet() {
	scanner.args = append(scanner.args, "--quiet")
}

// WithSlowConnection reduces the number of concurrent connections. The scan will therefore be slower but more reliable
// if the connection between the host and server is slow or the server can not handle many connections.
func (scanner *Scanner) WithSlowConnection() {
	scanner.args = append(scanner.args, "--slow_connection")
}

// WithHttpsTunnel tunnels all traffic to the target server(s) through an HTTP CONNECT proxy. HTTP_TUNNEL should be the
// proxy's URL: 'http://USER:PW@HOST:PORT/' (or 'http://HOST:PORT', if no authentication is required).
// For proxies requiring authentication, only basic authentication is supported.
func (scanner *Scanner) WithHttpsTunnel(proxy string) {
	scanner.args = append(scanner.args, "--https_tunnel="+proxy)
}

// WithStartTls will perform a StartTLS handshake when connecting to the target server(s). 'prot' should be one of the following:
// smtp, xmpp, xmpp_server, pop3, ftp, imap, ldap, rdp, postgres, auto
// Where auto will deduce the protocol from the supplied port number.
func (scanner *Scanner) WithStartTls(prot string) {
	scanner.args = append(scanner.args, "--starttls="+prot)
}

// WithXmppTo should be set with 'starttls xmpp'. The parameter should be the hostname that is supposed to be set in the
// 'to' field of the XMPP stream. Default is the server's hostname.
func (scanner *Scanner) WithXmppTo(xmppTo string) {
	scanner.args = append(scanner.args, "--xmpp_to="+xmppTo)
}

// WithSni overrides the default server name for the entire scan. Use WithTargetIp for per-target names.
func (scanner *Scanner) WithSni(sni string) {
	scanner.args = append(scanner.args, "--sni="+sni)
}

// WithRenegotiation test the server(s) for client-initiated renegotiation and secure renegotiation support.
func (scanner *Scanner) WithRenegotiation() {
	scanner.args = append(scanner.args, "--reneg")
}

// WithHeartbleed tests the server(s) for the OpenSSL Heartbleed vulnerability.
func (scanner *Scanner) WithHeartbleed() {
	scanner.args = append(scanner.args, "--heartbleed")
}

// WithRobot test the server(s) for the "Return Of Bleichenbacher's Oracle Threat" vulnerability.
func (scanner *Scanner) WithRobot() {
	scanner.args = append(scanner.args, "--robot")
}

// WithCompression tests the server(s) for Zlib compression support.
func (scanner *Scanner) WithCompression() {
	scanner.args = append(scanner.args, "--compression")
}

// WithHttpHeaders retrieves HTTP response headers and checks for Strict-Transport-Security.
func (scanner *Scanner) WithHttpHeaders() {
	scanner.args = append(scanner.args, "--http_headers")
}

// WithCcs test the server(s) for the OpenSSL CCS injection vulnerability (CVE-2014-0224).
func (scanner *Scanner) WithCcs() {
	scanner.args = append(scanner.args, "--openssl_ccs")
}

// WithEarlyData test the server(s) for TLS1.3 early data support. Does only work with HTTPS server(s).
func (scanner *Scanner) WithEarlyData() {
	scanner.args = append(scanner.args, "--early_data")
}

// WithFallback test the server(s) for support of the TLS_FALLBACK_SCSV ciphers suite which prevents downgrade attacks.
func (scanner *Scanner) WithFallback() {
	scanner.args = append(scanner.args, "--fallback")
}

// WithSupportedGroups tests the server(s) for supported key exchange groups, including post-quantum/hybrid groups,
// elliptic curve groups and finite field Diffie-Hellman groups.
func (scanner *Scanner) WithSupportedGroups() {
	scanner.args = append(scanner.args, "--supported_groups")
}

// WithEch tests the server(s) for Encrypted Client Hello (ECH) support, based on the ECHConfigList published in DNS
// HTTPS/SVCB records.
func (scanner *Scanner) WithEch() {
	scanner.args = append(scanner.args, "--ech")
}

// WithResume tests the server(s) for session resumption support using session IDs and TLS session tickets (RFC 5077).
func (scanner *Scanner) WithResume() {
	scanner.args = append(scanner.args, "--resum")
}

// WithResumeAttempts is to be used with WithResume. Sets the number of session resumptions (both with Session IDs and TLS Tickets)
// that SSLyze should attempt. The default value is 5, but a higher value such as 100 can be used to get a more accurate
// measure of how often session resumption succeeds or fails with the server.
func (scanner *Scanner) WithResumeAttempts(resumeAttempts int) {
	scanner.args = append(scanner.args, "--resum_attempts="+strconv.Itoa(resumeAttempts))
}

// WithCertInfo retrieves the server's certificate chains, trust-store results, and OCSP stapling information
func (scanner *Scanner) WithCertInfo() {
	scanner.args = append(scanner.args, "--certinfo")
}

// WithCaFile sets the path to a local trust store file (with root certificates in PEM format) to verify the
// validity of the server(s) certificate's chain(s) against.
func (scanner *Scanner) WithCaFile(path string) {
	scanner.args = append(scanner.args, "--certinfo_ca_file="+path)
}

// WithClientCert sets the client certificate chain for authentication. The certificates must be in PEM format and must
// be sorted starting with the subject's client certificate, followed by intermediate CA certificates if applicable.
// Additionally, the path of the client's private key file is set, as it is needed for client authentication as well.
func (scanner *Scanner) WithClientCert(chainPath string, keyPath string) {
	scanner.args = append(scanner.args, "--cert="+chainPath, "--key="+keyPath)
}

// WithClientKeyFormat sets the client's private key format to DER or PEM. SSLyze defaults to PEM.
func (scanner *Scanner) WithClientKeyFormat(format string) {
	scanner.args = append(scanner.args, "--keyform="+format)
}

// WithClientKeyPass sets the passphrase of the client's private key.
func (scanner *Scanner) WithClientKeyPass(pass string) {
	scanner.args = append(scanner.args, "--pass="+pass)
}

// WithCipherSuites schedules all six protocol checks supported by SSLyze 7.
func (scanner *Scanner) WithCipherSuites() {
	scanner.WithSslV2()
	scanner.WithSslV3()
	scanner.WithTlsV1()
	scanner.WithTlsV1_1()
	scanner.WithTlsV1_2()
	scanner.WithTlsV1_3()
}

// WithSslV2 lists the SSL 2.0 OpenSSL ciphers suites.
func (scanner *Scanner) WithSslV2() {
	scanner.args = append(scanner.args, "--sslv2")
}

// WithSslV3 list the SSL 3.0 OpenSSL ciphers suites.
func (scanner *Scanner) WithSslV3() {
	scanner.args = append(scanner.args, "--sslv3")
}

// WithTlsV1 list the tls 1.0 OpenSSL ciphers suites.
func (scanner *Scanner) WithTlsV1() {
	scanner.args = append(scanner.args, "--tlsv1")
}

// WithTlsV1_1 list the tls 1.1 OpenSSL ciphers suites.
func (scanner *Scanner) WithTlsV1_1() {
	scanner.args = append(scanner.args, "--tlsv1_1")
}

// WithTlsV1_2 list the tls 1.2 OpenSSL ciphers suites.
func (scanner *Scanner) WithTlsV1_2() {
	scanner.args = append(scanner.args, "--tlsv1_2")
}

// WithTlsV1_3 list the tls 1.3 OpenSSL ciphers suites.
func (scanner *Scanner) WithTlsV1_3() {
	scanner.args = append(scanner.args, "--tlsv1_3")
}

// WithEms tests a server for TLS Extended Master Secret extension support.
func (scanner *Scanner) WithEms() {
	scanner.args = append(scanner.args, "--ems")
}

// withTarget formats the server name, port, and optional connection IP for the SSLyze command line
func (scanner *Scanner) withTarget(hostname string, port int, ip net.IP) {

	// Remove any existing IPv6 brackets because JoinHostPort adds them when needed
	hostname = unbracketHostname(hostname)

	// Reject inputs that could be read as options or as a second connection address
	if hostname == "" || strings.HasPrefix(hostname, "-") || strings.ContainsAny(hostname, "{}[] \t\r\n") ||
		port < 0 || port > 65535 || (ip != nil && ip.To16() == nil) {
		if scanner.targetError == nil {
			scanner.targetError = fmt.Errorf("invalid SSLyze target '%s' on port %d", hostname, port)
		}
		return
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
