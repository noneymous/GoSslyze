package gosslyze

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"time"
)

// HostResult defines the outermost structures
type HostResult struct {
	InvalidTargets        []ConnectivityError `json:"invalid_server_strings"`
	Targets               []Target            `json:"server_scan_results"`
	Url                   string              `json:"sslyze_url"`
	Version               string              `json:"sslyze_version"`
	DateScansCompleted    UtcTime             `json:"date_scans_completed"`
	DateScansStarted      UtcTime             `json:"date_scans_started"`
	ComplianceTestDetails string              // Details of TLSRef's recommended config check
	Stderr                string              `json:"-"` // Diagnostics written by the SSLyze process
	DecodeWarnings        []string            `json:"-"` // Fields that could not be decoded
}

// ConnectivityError contains server errors
type ConnectivityError struct {
	Server string `json:"server_string"`
	Error  string `json:"error_message"`
}

// Scan results

// Target holds SSLyze's findings for one server, including whether the connection could be established
type Target struct {
	DecodeWarnings         []string       `json:"-"` // Fields that could not be decoded
	ConnectivityErrorTrace string         `json:"connectivity_error_trace"`
	ConnectivityResult     Probing        `json:"connectivity_result"`
	ConnectivityStatus     string         `json:"connectivity_status"`
	NetworkConfig          NetworkConfig  `json:"network_configuration"`
	ScanResult             CommandResults `json:"scan_result"`
	ScanStatus             string         `json:"scan_status"`
	ServerLocation         ServerLocation `json:"server_location"`
	UUID                   string         `json:"uuid"`
}

// UnmarshalJSON keeps readable sections of a server report if another section contains an unexpected value
func (target *Target) UnmarshalJSON(data []byte) error {

	// Define the same JSON fields without this method so the decoder cannot call it again
	type jsonFields Target

	// Read the available sections and record any fields that could not be decoded
	warnings, errDecode := decodeScanFields(data, (*jsonFields)(target))
	target.DecodeWarnings = warnings

	// Let the caller handle data that could not be read as a JSON object
	return errDecode
}

type NetworkConfig struct {
	NetworkMaxRetries       int                   `json:"network_max_retries"`
	NetworkTimeout          int                   `json:"network_timeout"`
	ClientAuthCredentials   ClientAuthCredentials `json:"tls_client_auth_credentials"`
	OpportunisticEncryption string                `json:"tls_opportunistic_encryption"`
	Sni                     string                `json:"tls_server_name_indication"`
	XmppToHostname          string                `json:"xmpp_to_hostname"`
}

type ClientAuthCredentials struct {
	CertificateChainPath string `json:"certificate_chain_path"`
	KeyPath              string `json:"key_path"`
	KeyType              string `json:"key_type"`
}

type ServerLocation struct {
	ConnectionType string            `json:"connection_type"`
	Hostname       string            `json:"hostname"`
	Ip             string            `json:"ip_address"`
	Port           int               `json:"port"`
	HttpProx       HttpProxySettings `json:"http_proxy_settings"`
}

type HttpProxySettings struct {
	Hostname          string `json:"hostname"`
	Port              int    `json:"port"`
	BasicAuthUser     string `json:"basic_auth_user"`
	BasicAuthPassword string `json:"basic_auth_password"`
}

type Probing struct {
	SupportedCipher            string `json:"cipher_suite_supported"`
	ClientAuthRequirement      string `json:"client_auth_requirement"`
	HighestTlsVersionSupported string `json:"highest_tls_version_supported"`
	SupportedEcdhKeyExchange   bool   `json:"supports_ecdh_key_exchange"`
}

// Command results

type StandardErrorStatus struct {
	ErrorReason string `json:"error_reason"`
	ErrorTrace  string `json:"error_trace"`
	Status      string `json:"status"`
}

// CommandResults holds the findings and status of the checks SSLyze ran against a target
type CommandResults struct {
	DecodeWarnings       []string              `json:"-"` // Commands whose results could not be decoded
	IsCompliant          *bool                 // Whether the target met the TLSRef policy. Nil if SSLyze has no verdict.
	CertInfo             *CertInfo             `json:"certificate_info"`
	SupportedGroups      *SupportedGroups      `json:"supported_groups"`
	EncryptedClientHello *EncryptedClientHello `json:"encrypted_client_hello"`

	Heartbleed *struct {
		StandardErrorStatus
		Result *struct {
			IsVulnerable bool `json:"is_vulnerable_to_heartbleed"`
		} `json:"result"`
	} `json:"heartbleed"`

	OpensslCcs *struct {
		StandardErrorStatus
		Result *struct {
			IsVulnerable bool `json:"is_vulnerable_to_ccs_injection"`
		} `json:"result"`
	} `json:"openssl_ccs_injection"`

	Robot *struct {
		StandardErrorStatus
		Result *struct {
			IsVulnerable string `json:"robot_result"`
		} `json:"result"`
	} `json:"robot"`

	Renegotiation *struct {
		StandardErrorStatus
		Result *Renegotiation `json:"result"`
	} `json:"session_renegotiation"`

	Resumption *struct {
		StandardErrorStatus
		Result *Resumption `json:"result"`
	} `json:"session_resumption"`

	HttpHeaders *struct {
		StandardErrorStatus
		Result *HttpHeaders `json:"result"`
	} `json:"http_headers"`
	TlsEms *struct {
		StandardErrorStatus
		Result *TlsEms `json:"result"`
	} `json:"tls_extended_master_secret"`

	SslV2   *Protocol `json:"ssl_2_0_cipher_suites"`
	SslV3   *Protocol `json:"ssl_3_0_cipher_suites"`
	TlsV1_0 *Protocol `json:"tls_1_0_cipher_suites"`
	TlsV1_1 *Protocol `json:"tls_1_1_cipher_suites"`
	TlsV1_2 *Protocol `json:"tls_1_2_cipher_suites"`
	TlsV1_3 *Protocol `json:"tls_1_3_cipher_suites"`

	EarlyData *struct {
		StandardErrorStatus
		Result *struct {
			IsSupported bool `json:"supports_early_data"`
		} `json:"result"`
	} `json:"tls_1_3_early_data"`

	Compression *struct {
		StandardErrorStatus
		Result *struct {
			IsSupported bool `json:"supports_compression"`
		} `json:"result"`
	} `json:"tls_compression"`

	Fallback *struct {
		StandardErrorStatus
		Result *struct {
			IsSupported bool `json:"supports_fallback_scsv"`
		} `json:"result"`
	} `json:"tls_fallback_scsv"`
}

// UnmarshalJSON keeps the results of independent checks when one check reports an unreadable value
func (commands *CommandResults) UnmarshalJSON(data []byte) error {

	// Define the same JSON fields without this method so the decoder cannot call it again
	type jsonFields CommandResults

	// Read the result of each available check and record any fields that could not be decoded
	warnings, errDecode := decodeScanFields(data, (*jsonFields)(commands))
	commands.DecodeWarnings = warnings

	// Let the caller handle data that could not be read as a JSON object
	return errDecode
}

// Certificate Information

type CertInfo struct {
	ErrorReason string         `json:"error_reason"`
	ErrorTrace  string         `json:"error_trace"`
	Result      CertInfoResult `json:"result"`
	Status      string         `json:"status"`
}

// CertInfoResult lists the certificate chains a server presented during the scan
type CertInfoResult struct {
	DecodeWarnings []string     `json:"-"`
	Deployments    []Deployment `json:"certificate_deployments"`
	HostnameUsed   string       `json:"hostname_used_for_server_name_indication"`

	// Certificate chain received when the connection did not name a site (Server Name Indication)
	DeploymentSniDisabled *Deployment `json:"certificate_deployment_with_sni_disabled"`
}

// UnmarshalJSON keeps readable certificate deployments if another part of this check is unreadable
func (result *CertInfoResult) UnmarshalJSON(data []byte) error {

	// Define the same JSON fields without this method so the decoder cannot call it again
	type jsonFields CertInfoResult

	// Read the available certificate findings and record any fields that could not be decoded
	warnings, errDecode := decodeScanFields(data, (*jsonFields)(result))
	result.DecodeWarnings = warnings

	// Let the caller handle data that could not be read as a JSON object
	return errDecode
}

// Deployment holds a certificate chain presented by the server and the results of validating it
type Deployment struct {
	DecodeWarnings    []string         `json:"-"`
	StapleExtension   bool             `json:"leaf_certificate_has_must_staple_extension"`
	IsLeafEv          bool             `json:"leaf_certificate_is_ev"`
	SctsCount         int              `json:"leaf_certificate_signed_certificate_timestamps_count"`
	OcspResponse      *OscpResponse    `json:"ocsp_response"`
	OcspIsTrusted     bool             `json:"ocsp_response_is_trusted"`
	PathValidation    []PathValidation `json:"path_validation_results"`
	CertificateChain  []Certificate    `json:"received_certificate_chain"`
	HasAnchor         bool             `json:"received_chain_contains_anchor_certificate"`
	HasValidOrder     bool             `json:"received_chain_has_valid_order"`
	VerifiedCertChain *[]Certificate   `json:"verified_certificate_chain"`
	SymantecDistrust  bool             `json:"verified_chain_has_legacy_symantec_anchor"`
	HasSha1           bool             `json:"verified_chain_has_sha1_signature"`
}

// UnmarshalJSON keeps the usable details of a certificate chain when one field is unreadable
func (deployment *Deployment) UnmarshalJSON(data []byte) error {

	// Define the same JSON fields without this method so the decoder cannot call it again
	type jsonFields Deployment

	// Read the chain and validation findings and record any fields that could not be decoded
	warnings, errDecode := decodeScanFields(data, (*jsonFields)(deployment))
	deployment.DecodeWarnings = warnings

	// Let the caller handle data that could not be read as a JSON object
	return errDecode
}

type PathValidation struct {
	ValidationError      string         `json:"validation_error"`
	TrustStore           TrustStore     `json:"trust_store"`
	VerifiedChain        *[]Certificate `json:"verified_certificate_chain"`
	ValidationSuccessful bool           `json:"was_validation_successful"`
}

type Certificate struct {
	Pem               string      `json:"as_pem"`
	FingerprintSha1   string      `json:"fingerprint_sha1"`
	FingerprintSha256 string      `json:"fingerprint_sha256"`
	HpkpPin           string      `json:"hpkp_pin"`
	Issuer            Entity      `json:"issuer"`
	NotValidAfter     UtcTime     `json:"not_valid_after"`
	NotValidBefore    UtcTime     `json:"not_valid_before"`
	PublicKey         PublicKey   `json:"public_key"`
	Serial            big.Int     `json:"serial_number"`
	SignatureAlg      Oid         `json:"signature_algorithm_oid"`
	SignatureHashAlgo SigHashAlgo `json:"signature_hash_algorithm"`
	Subject           Entity      `json:"subject"`
	SubjectAltName    SubjAltName `json:"subject_alternative_name"`
}

type SigHashAlgo struct {
	DigestSize int    `json:"digest_size"`
	Name       string `json:"name"`
}

type Entity struct {
	Attributes *[]Attribute `json:"attributes"`     // Empty if Parsing error is set
	RfcString  string       `json:"rfc4514_string"` // Empty if Parsing error is set
}

type Attribute struct {

	// All OIDs: https://cryptography.io/en/latest/_modules/cryptography/x509/oid/
	Oid       Oid    `json:"oid"`
	RfcString string `json:"rfc4514_string"`
	Value     string `json:"value"`
}

type Oid struct {
	DotNotation string `json:"dotted_string"`
	Name        string `json:"name"`
}

type SubjAltName struct {
	DnsNames    []string `json:"dns_names"`
	IpAddresses []string `json:"ip_addresses"`
}

type PublicKey struct {
	Algorithm      string  `json:"algorithm"`
	Curve          string  `json:"ec_curve_name"`
	Exponent       int     `json:"rsa_e"`
	Size           int     `json:"key_size"`
	RsaN           big.Int `json:"rsa_n"`
	EllipticCurveX big.Int `json:"ec_x"`
	EllipticCurveY big.Int `json:"ec_y"`
}

type TrustStore struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Version string `json:"version"`
	EvOids  *[]Oid `json:"ev_oids"`
}

type OscpResponse struct {
	ResponseStatus    string  `json:"response_status"`
	CertificateStatus string  `json:"certificate_status"`
	RevocationTime    UtcTime `json:"revocation_time"` // Zero value if the certificate is not revoked
	ProducedAt        UtcTime `json:"produced_at"`
	ThisUpdate        UtcTime `json:"this_update"`
	NextUpdate        UtcTime `json:"next_update"`
	SerialNumber      big.Int `json:"serial_number"`
}

// Supported Groups

// SupportedGroups holds the result of the supported groups scan command.
type SupportedGroups struct {
	StandardErrorStatus
	Result *SupportedGroupsResult `json:"result"`
}

// SupportedGroupsResult lists the key exchange groups accepted and rejected by the server. The elliptic curve lists are
// nil if the server has no ECDH cipher suites. The post-quantum lists are nil if the server does not support TLS 1.3.
type SupportedGroupsResult struct {
	SupportedEllipticCurveGroups     []string `json:"supported_elliptic_curve_groups"`
	RejectedEllipticCurveGroups      []string `json:"rejected_elliptic_curve_groups"`
	SupportsEllipticCurveKeyExchange bool     `json:"supports_elliptic_curve_key_exchange"`
	SupportedFiniteFieldDhGroups     []string `json:"supported_finite_field_dh_groups"`
	RejectedFiniteFieldDhGroups      []string `json:"rejected_finite_field_dh_groups"`
	SupportedPostQuantumGroups       []string `json:"supported_post_quantum_groups"`
	RejectedPostQuantumGroups        []string `json:"rejected_post_quantum_groups"`
	SupportsPostQuantumKeyExchange   bool     `json:"supports_post_quantum_key_exchange"`
}

// Encrypted Client Hello

// EncryptedClientHello holds the result of the Encrypted Client Hello scan command.
type EncryptedClientHello struct {
	StandardErrorStatus
	Result *EncryptedClientHelloResult `json:"result"`
}

// EncryptedClientHelloResult describes the ECH support of the server. IsEchSupported is nil if ECH could not be tested,
// because DNS does not advertise it.
type EncryptedClientHelloResult struct {
	IsEchSupported       *bool  `json:"is_ech_supported"`
	EchInnerSni          string `json:"ech_inner_sni"`            // Empty if ECH is not supported
	EchOuterSni          string `json:"ech_outer_sni"`            // Empty if ECH is not supported
	EchConfigListFromDns string `json:"ech_config_list_from_dns"` // Base64 encoded, empty if DNS does not advertise ECH
	IsEchConfigMalformed bool   `json:"is_ech_config_malformed"`
	IsEchConfigOutdated  bool   `json:"is_ech_config_outdated"`
	IsGreaseSupported    bool   `json:"is_grease_supported"`
}

// Cipher Suites

type Protocol struct {
	StandardErrorStatus
	Result *CipherResult `json:"result"`
}

// CipherResult lists the encryption suites a server accepted or rejected for one TLS version
type CipherResult struct {
	DecodeWarnings    []string         `json:"-"`
	AcceptedCiphers   []AcceptedCipher `json:"accepted_cipher_suites"`
	RejectedCiphers   []RejectedCipher `json:"rejected_cipher_suites"`
	SupportTlsVersion bool             `json:"is_tls_version_supported"`
	TlsVersion        string           `json:"tls_version_used"`
}

// UnmarshalJSON keeps readable cipher suite entries when other scan fields are unreadable
func (result *CipherResult) UnmarshalJSON(data []byte) error {

	// Define the same JSON fields without this method so the decoder cannot call it again
	type jsonFields CipherResult

	// Read the available cipher suite results and record any fields that could not be decoded
	warnings, errDecode := decodeScanFields(data, (*jsonFields)(result))
	result.DecodeWarnings = warnings

	// Let the caller handle data that could not be read as a JSON object
	return errDecode
}

type RejectedCipher struct {
	Cipher Cipher `json:"cipher_suite"`
	Error  string `json:"error_message"`
}

// AcceptedCipher describes an encryption suite the server accepted and any temporary key used in the handshake
type AcceptedCipher struct {
	Cipher       Cipher           `json:"cipher_suite"`
	EphemeralKey EphemeralKeyInfo `json:"ephemeral_key"` // Nil if SSLyze supplied no readable key details
}

// UnmarshalJSON reads the accepted cipher suite first so missing or unreadable temporary key details cannot hide it
func (accepted *AcceptedCipher) UnmarshalJSON(data []byte) error {

	// Clear key details in case this value was used for a previous result
	accepted.EphemeralKey = nil

	// Read the suite and key as separate JSON fields because only the suite is required
	var rawFields map[string]*json.RawMessage
	if errFields := json.Unmarshal(data, &rawFields); errFields != nil {
		return errFields
	}

	// Require a suite so every result identifies the encryption settings the server accepted
	rawCipher, okCipher := rawFields["cipher_suite"]
	if !okCipher {
		return errors.New("cipher_suite field missing in AcceptedCipher")
	}
	if rawCipher == nil {
		return errors.New("cipher_suite field is nil in AcceptedCipher")
	}

	// Decode the suite independently so later problems with the key cannot discard it
	accepted.Cipher = Cipher{}
	if errCipher := json.Unmarshal(*rawCipher, &accepted.Cipher); errCipher != nil {
		return errCipher
	}

	// Keep the suite on its own when SSLyze did not supply a temporary key
	rawKey := rawFields["ephemeral_key"]
	if rawKey == nil {
		return nil
	}

	// Inspect the key fields because SSLyze reports different details for different key exchange methods
	var keyFields map[string]*json.RawMessage
	if errKeyFields := json.Unmarshal(*rawKey, &keyFields); errKeyFields != nil {
		return nil
	}

	// A prime and generator identify the finite-field form of Diffie-Hellman
	var candidates []EphemeralKeyInfo
	if hasKeyFields(keyFields, "prime", "generator") {
		candidates = append(candidates, &DhKeyInfo{})
	}

	// An elliptic curve and two coordinates let us retain the full public point
	if hasKeyFields(keyFields, "curve_name", "x", "y") {
		candidates = append(candidates, &NistEcdhKeyInfo{})
	}

	// Keep the curve name when the two coordinates are missing or unreadable
	if hasKeyFields(keyFields, "curve_name") {
		candidates = append(candidates, &EcdhKeyInfo{})
	}

	// Fall back to the key type, size, and public bytes for an unfamiliar format
	if hasKeyFields(keyFields, "type_name", "size", "public_bytes") {
		candidates = append(candidates, &BaseKeyInfo{})
	}

	// Use the first candidate that decodes so we retain the most detailed readable key data
	for _, key := range candidates {
		if errKey := json.Unmarshal(*rawKey, key); errKey == nil {
			accepted.EphemeralKey = key
			return nil
		}
	}

	// Return the accepted suite even when none of the key formats could be read
	return nil
}

type Cipher struct {
	IsAnonymous bool   `json:"is_anonymous"`
	KeySize     int    `json:"key_size"`
	Name        string `json:"name"`
	OpensslName string `json:"openssl_name"`
}

type EphemeralKeyInfo interface{}

type BaseKeyInfo struct {
	EphemeralKeyInfo
	TypeName    string `json:"type_name"`
	Size        int    `json:"size"`
	PublicBytes []byte `json:"public_bytes"`
}

type EcdhKeyInfo struct {
	BaseKeyInfo
	CurveName string `json:"curve_name"`
}

type NistEcdhKeyInfo struct {
	EcdhKeyInfo
	X []byte `json:"x"`
	Y []byte `json:"y"`
}

type DhKeyInfo struct {
	BaseKeyInfo
	Prime     []byte `json:"prime"`
	Generator []byte `json:"generator"`
}

// Session renegotiation & resumption

type Renegotiation struct {
	VulnerableToClientRenegotiation  bool `json:"is_vulnerable_to_client_renegotiation_dos"`
	SupportsSecureRenegotiation      bool `json:"supports_secure_renegotiation"`
	ClientRenegotiationsSuccessCount int  `json:"client_renegotiations_success_count"`
}

type Resumption struct {
	AttemptedIdResumptions           int    `json:"session_id_attempted_resumptions_count"`
	Result                           string `json:"session_id_resumption_result"`
	SuccessfulIdResumptions          int    `json:"session_id_successful_resumptions_count"`
	TicketAttemptedResumptionsCount  int    `json:"tls_ticket_attempted_resumptions_count"`
	TicketResumption                 string `json:"tls_ticket_resumption_result"`
	TicketSuccessfulResumptionsCount int    `json:"tls_ticket_successful_resumptions_count"`
}

type ResumptionRate struct {
	AttemptedIdResumptions  int `json:"attempted_session_id_resumptions_count"`
	SuccessfulIdResumptions int `json:"successful_session_id_resumptions_count"`
}

// Vulnerabilities & weaknesses

type HttpHeaders struct {
	ErrorTrace     string      `json:"http_error_trace"`
	PathRedirected string      `json:"http_path_redirected_to"`
	RequestSent    string      `json:"http_request_sent"`
	Hsts           *HstsHeader `json:"strict_transport_security_header"`
}

// HstsHeader describes the response header that tells browsers how long to require HTTPS for a site
type HstsHeader struct {
	Preload           bool         `json:"preload"`
	IncludeSubdomains bool         `json:"include_subdomains"`
	MaxAge            *json.Number `json:"max_age"` // Duration in seconds, including zero. Nil if SSLyze could not read it.
}

type TlsEms struct {
	SupportsEmsExtension bool `json:"supports_ems_extension"`
}

// Helper struct, because some SSLyze versions (or their used Cryptography to be more precise) converts the time
// into UTC and removes the time zone information. Therefore, golang can no longer parse the input automatically..
var timeFormats = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05",
	"2006-01-02T15:04:05Z",
}

type UtcTime struct {
	String string
	Time   time.Time
}

func (ut *UtcTime) UnmarshalJSON(data []byte) error {
	d := strings.Trim(string(data), `"`)

	// Return Utc Zero time
	if len(d) == 0 || d == "null" {
		return nil
	}

	// Try different formats to parse time
	var t = time.Time{}
	var errParse error
	for _, format := range timeFormats {
		t, errParse = time.Parse(format, d)
		if errParse == nil {
			break
		}
	}

	// Return error if necessary
	if errParse != nil {
		return errParse
	}

	// Set UtcTime values
	ut.String = d
	ut.Time = t

	// Return without error
	return nil
}

func (ut *UtcTime) MarshalJSON() ([]byte, error) {
	stamp := fmt.Sprintf("\"%s\"", ut.Time.Format(timeFormats[0]))
	return []byte(stamp), nil
}

// hasKeyFields checks whether the key report supplies values for all of the requested properties
func hasKeyFields(fields map[string]*json.RawMessage, names ...string) bool {

	// Treat missing and null values alike because neither provides enough information for the key format
	for _, name := range names {
		if fields[name] == nil {
			return false
		}
	}

	// Use this key format when all of its required properties have values
	return true
}

// decodeScanSlice keeps readable entries if one entry in a JSON array has an unexpected value
func decodeScanSlice(raw json.RawMessage, sliceType reflect.Type) (reflect.Value, bool) {

	// Read entries separately so one bad value cannot invalidate the entire list
	var entries []json.RawMessage
	if errEntries := json.Unmarshal(raw, &entries); errEntries != nil {
		return reflect.Value{}, false
	}

	// Keep successfully decoded entries in their original order
	decoded := reflect.MakeSlice(sliceType, 0, len(entries))
	for _, entry := range entries {
		element := reflect.New(sliceType.Elem())
		if errElement := json.Unmarshal(entry, element.Interface()); errElement == nil {
			decoded = reflect.Append(decoded, element.Elem())
		}
	}

	// Return what could be read from the array
	return decoded, true
}

// decodeScanFields decodes a report into a pointer to a struct. If the usual JSON decoder reports an error, this
// function retries the fields separately and returns warnings for values it could not read.
func decodeScanFields(data []byte, destination interface{}) ([]string, error) {

	// Use Go's normal JSON decoder for reports whose values all match the expected types
	if errDecode := json.Unmarshal(data, destination); errDecode == nil {
		return nil, nil
	}

	// Read the report as an object of raw fields so each value can be tried independently
	var rawFields map[string]json.RawMessage
	if errFields := json.Unmarshal(data, &rawFields); errFields != nil {
		return nil, errFields
	}

	// Clear partially decoded values so only findings recovered below reach the caller
	value := reflect.ValueOf(destination).Elem()
	value.Set(reflect.Zero(value.Type()))

	// Walk the result struct so its JSON tags determine the fields to recover
	var warnings []string
	for i := 0; i < value.NumField(); i++ {

		// Skip fields used only by Go and fields SSLyze did not include in the report
		field := value.Type().Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		raw, okField := rawFields[name]
		if name == "" || name == "-" || !okField {
			continue
		}

		// Read into a fresh value so an error cannot leave a misleading half-decoded finding
		decoded := reflect.New(field.Type)
		errField := json.Unmarshal(raw, decoded.Interface())
		if errField == nil {
			value.Field(i).Set(decoded.Elem())
			continue
		}

		// Keep the warning even if some entries in the list can be recovered
		warnings = append(warnings, fmt.Sprintf("%s: %s", name, errField))
		if field.Type.Kind() == reflect.Slice {
			if entries, okEntries := decodeScanSlice(raw, field.Type); okEntries {
				value.Field(i).Set(entries)
			}
		}
	}

	// Return the warnings so callers can distinguish missing findings from unreadable values
	return warnings, nil
}
