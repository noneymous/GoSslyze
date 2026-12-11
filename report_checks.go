package gosslyze

import "encoding/json"

// ReportStatus is a status SSLyze reports for a target or check.
type ReportStatus string

const StatusCompleted ReportStatus = "COMPLETED"                  // SSLyze completed the check
const StatusError ReportStatus = "ERROR"                          // SSLyze reported an error
const StatusNotScheduled ReportStatus = "NOT_SCHEDULED"           // SSLyze did not schedule the check
const StatusNoConnectivity ReportStatus = "ERROR_NO_CONNECTIVITY" // SSLyze stopped after checking connectivity

// CheckErrorReason is the reason SSLyze gave for a failed check.
type CheckErrorReason string

const CommandErrorReasonBugInSslyze CheckErrorReason = "BUG_IN_SSLYZE"                         // SSLyze reported an internal error
const CommandErrorReasonClientCertificateNeeded CheckErrorReason = "CLIENT_CERTIFICATE_NEEDED" // The target required a client certificate
const CommandErrorReasonConnectivityIssue CheckErrorReason = "CONNECTIVITY_ISSUE"              // The check could not communicate with the target
const CommandErrorReasonWrongUsage CheckErrorReason = "WRONG_USAGE"                            // The check rejected its arguments

// ResumptionOutcome is SSLyze's result for a session ID or TLS ticket check
type ResumptionOutcome string

const ResumptionFullySupported ResumptionOutcome = "FULLY_SUPPORTED"           // All attempts resumed
const ResumptionPartiallySupported ResumptionOutcome = "PARTIALLY_SUPPORTED"   // Some attempts resumed
const ResumptionNotSupported ResumptionOutcome = "NOT_SUPPORTED"               // No attempts resumed
const ResumptionServerIsTls13Only ResumptionOutcome = "SERVER_IS_TLS_1_3_ONLY" // The server only accepts TLS 1.3

// RobotOutcome is SSLyze's result for the ROBOT check
type RobotOutcome string

const RobotVulnerableWeakOracle RobotOutcome = "VULNERABLE_WEAK_ORACLE"                   // SSLyze found a weak oracle
const RobotVulnerableStrongOracle RobotOutcome = "VULNERABLE_STRONG_ORACLE"               // SSLyze found a strong oracle
const RobotNotVulnerableNoOracle RobotOutcome = "NOT_VULNERABLE_NO_ORACLE"                // SSLyze found no oracle
const RobotNotVulnerableRsaNotSupported RobotOutcome = "NOT_VULNERABLE_RSA_NOT_SUPPORTED" // The target did not support the required RSA exchange
const RobotUnknownInconsistentResults RobotOutcome = "UNKNOWN_INCONSISTENT_RESULTS"       // SSLyze got conflicting results

// StandardErrorStatus holds the reported status and error details for a scan command.
type StandardErrorStatus struct {
	Status      ReportStatus     `json:"status"`
	ErrorReason CheckErrorReason `json:"error_reason"`
	ErrorTrace  string           `json:"error_trace"`
}

// checkStatus makes the same status available to the decoder for every check type.
func (check StandardErrorStatus) checkStatus() StandardErrorStatus {
	return check
}

// Check holds the reported status and any readable observations from one SSLyze command.
type Check[T any] struct {
	StandardErrorStatus
	Result *T `json:"result"`
}

// Findings returns the available result, including partial observations. A missing check has no findings.
func (check *Check[T]) Findings() *T {
	if check == nil {
		return nil
	}
	return check.Result
}

// CommandResults contains the requested checks and the TLS configuration status for one target.
type CommandResults struct {
	TlsConfigStatus      TlsConfigStatus                    `json:"-"`
	CertInfo             *Check[CertInfoResult]             `json:"certificate_info"`
	SupportedGroups      *Check[SupportedGroupsResult]      `json:"supported_groups"`
	EncryptedClientHello *Check[EncryptedClientHelloResult] `json:"encrypted_client_hello"`
	Heartbleed           *Check[HeartbleedResult]           `json:"heartbleed"`
	OpensslCcs           *Check[OpensslCcsResult]           `json:"openssl_ccs_injection"`
	Robot                *Check[RobotResult]                `json:"robot"`
	Renegotiation        *Check[Renegotiation]              `json:"session_renegotiation"`
	Resumption           *Check[Resumption]                 `json:"session_resumption"`
	HttpHeaders          *Check[HttpHeaders]                `json:"http_headers"`
	TlsEms               *Check[TlsEms]                     `json:"tls_extended_master_secret"`
	SslV2                *Check[CipherResult]               `json:"ssl_2_0_cipher_suites"`
	SslV3                *Check[CipherResult]               `json:"ssl_3_0_cipher_suites"`
	TlsV1_0              *Check[CipherResult]               `json:"tls_1_0_cipher_suites"`
	TlsV1_1              *Check[CipherResult]               `json:"tls_1_1_cipher_suites"`
	TlsV1_2              *Check[CipherResult]               `json:"tls_1_2_cipher_suites"`
	TlsV1_3              *Check[CipherResult]               `json:"tls_1_3_cipher_suites"`
	EarlyData            *Check[EarlyDataResult]            `json:"tls_1_3_early_data"`
	Compression          *Check[CompressionResult]          `json:"tls_compression"`
	Fallback             *Check[FallbackResult]             `json:"tls_fallback_scsv"`
}

// UnmarshalJSON reads independent checks even when one result has an unreadable field.
func (commands *CommandResults) UnmarshalJSON(data []byte) error {
	return unmarshalReport(data, commands)
}

// HeartbleedResult reports whether SSLyze detected Heartbleed.
type HeartbleedResult struct {
	IsVulnerable *bool `json:"is_vulnerable_to_heartbleed"`
}

// OpensslCcsResult reports whether SSLyze detected OpenSSL CCS injection.
type OpensslCcsResult struct {
	IsVulnerable *bool `json:"is_vulnerable_to_ccs_injection"`
}

// RobotResult keeps SSLyze's original ROBOT result
type RobotResult struct {
	Outcome RobotOutcome `json:"robot_result"`
}

// Renegotiation reports observations from SSLyze's TLS renegotiation check.
type Renegotiation struct {
	VulnerableToClientRenegotiation  *bool `json:"is_vulnerable_to_client_renegotiation_dos"`
	SupportsSecureRenegotiation      *bool `json:"supports_secure_renegotiation"`
	ClientRenegotiationsSuccessCount int   `json:"client_renegotiations_success_count"`
}

// Resumption reports TLS session ID and ticket resumption outcomes and counts.
type Resumption struct {
	SessionId                        ResumptionOutcome `json:"session_id_resumption_result"`
	AttemptedIdResumptions           int               `json:"session_id_attempted_resumptions_count"`
	SuccessfulIdResumptions          int               `json:"session_id_successful_resumptions_count"`
	TicketResumption                 ResumptionOutcome `json:"tls_ticket_resumption_result"`
	TicketAttemptedResumptionsCount  int               `json:"tls_ticket_attempted_resumptions_count"`
	TicketSuccessfulResumptionsCount int               `json:"tls_ticket_successful_resumptions_count"`
}

// HttpHeaders is the response evidence returned by SSLyze's HTTP check.
type HttpHeaders struct {
	DecodeIncomplete bool        `json:"-"` // A field in this result could not be decoded
	ErrorTrace       string      `json:"http_error_trace"`
	PathRedirected   string      `json:"http_path_redirected_to"`
	RequestSent      string      `json:"http_request_sent"`
	Hsts             *HstsHeader `json:"strict_transport_security_header"`
}

// HstsHeader preserves the observed HSTS directives, including their absence or an explicit zero.
type HstsHeader struct {
	Preload           *bool        `json:"preload"`
	IncludeSubdomains *bool        `json:"include_subdomains"`
	MaxAge            *json.Number `json:"max_age"`
}

// TlsEms reports support for the Extended Master Secret extension.
type TlsEms struct {
	SupportsEmsExtension *bool `json:"supports_ems_extension"`
}

// EarlyDataResult reports support for TLS 1.3 early data.
type EarlyDataResult struct {
	IsSupported *bool `json:"supports_early_data"`
}

// CompressionResult reports support for TLS compression.
type CompressionResult struct {
	IsSupported *bool `json:"supports_compression"`
}

// FallbackResult reports support for TLS fallback signaling.
type FallbackResult struct {
	IsSupported *bool `json:"supports_fallback_scsv"`
}

// SupportedGroupsResult lists accepted and rejected key exchange groups. An untested group category has nil slices.
type SupportedGroupsResult struct {
	SupportedEllipticCurveGroups     []string `json:"supported_elliptic_curve_groups"`
	RejectedEllipticCurveGroups      []string `json:"rejected_elliptic_curve_groups"`
	SupportsEllipticCurveKeyExchange *bool    `json:"supports_elliptic_curve_key_exchange"`
	SupportedFiniteFieldDhGroups     []string `json:"supported_finite_field_dh_groups"`
	RejectedFiniteFieldDhGroups      []string `json:"rejected_finite_field_dh_groups"`
	SupportedPostQuantumGroups       []string `json:"supported_post_quantum_groups"`
	RejectedPostQuantumGroups        []string `json:"rejected_post_quantum_groups"`
	SupportsPostQuantumKeyExchange   *bool    `json:"supports_post_quantum_key_exchange"`
}

// EncryptedClientHelloResult describes ECH support and the configuration found in DNS.
type EncryptedClientHelloResult struct {
	IsEchSupported       *bool  `json:"is_ech_supported"`
	EchInnerSni          string `json:"ech_inner_sni"`
	EchOuterSni          string `json:"ech_outer_sni"`
	EchConfigListFromDns string `json:"ech_config_list_from_dns"` // Base64-encoded configuration from the DNS record
	IsEchConfigMalformed *bool  `json:"is_ech_config_malformed"`
	IsEchConfigOutdated  *bool  `json:"is_ech_config_outdated"`
	IsGreaseSupported    *bool  `json:"is_grease_supported"`
}
