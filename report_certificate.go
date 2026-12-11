package gosslyze

import "math/big"

// CertInfoResult lists the certificate chains a server presented during the scan
type CertInfoResult struct {
	DecodeIncomplete bool         `json:"-"` // A deployment or another field in this result could not be decoded
	Deployments      []Deployment `json:"certificate_deployments"`
	HostnameUsed     string       `json:"hostname_used_for_server_name_indication"`

	// Certificate chain received when the connection did not name a site (Server Name Indication)
	DeploymentSniDisabled *Deployment `json:"certificate_deployment_with_sni_disabled"`
}

// UnmarshalJSON keeps readable certificate deployments if another part of this check is unreadable
func (result *CertInfoResult) UnmarshalJSON(data []byte) error {
	return unmarshalReport(data, result)
}

// Deployment holds the chain presented by the server and the results of validating it.
// Optional results are nil when SSLyze supplied no readable answer. The chain slices keep a nil at each unreadable position.
type Deployment struct {
	DecodeIncomplete bool             `json:"-"` // Some fields in this deployment could not be decoded
	StapleExtension  bool             `json:"leaf_certificate_has_must_staple_extension"`
	IsLeafEv         bool             `json:"leaf_certificate_is_ev"`
	SctsCount        *int             `json:"leaf_certificate_signed_certificate_timestamps_count"`
	OcspResponse     *OcspResponse    `json:"ocsp_response"`
	OcspIsTrusted    *bool            `json:"ocsp_response_is_trusted"`
	PathValidation   []PathValidation `json:"path_validation_results"`
	ReceivedChain    []*Certificate   `json:"received_certificate_chain"`
	HasAnchor        *bool            `json:"received_chain_contains_anchor_certificate"`
	HasValidOrder    *bool            `json:"received_chain_has_valid_order"`
	VerifiedChain    []*Certificate   `json:"verified_certificate_chain"` // Chain selected by SSLyze for this deployment
	SymantecDistrust *bool            `json:"verified_chain_has_legacy_symantec_anchor"`
	HasSha1          *bool            `json:"verified_chain_has_sha1_signature"`
}

// UnmarshalJSON keeps the usable details of a certificate chain when one field is unreadable
func (deployment *Deployment) UnmarshalJSON(data []byte) error {
	return unmarshalReport(data, deployment)
}

// PathValidation holds one trust store's result, including any verified certificates the wrapper could read
type PathValidation struct {
	ValidationError      string         `json:"validation_error"`
	TrustStore           TrustStore     `json:"trust_store"`
	VerifiedChain        []*Certificate `json:"verified_certificate_chain"` // Nil entries preserve unreadable positions
	ValidationSuccessful *bool          `json:"was_validation_successful"`  // Nil if the result could not be read
}

// Certificate contains the certificate properties reported by SSLyze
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

// SigHashAlgo describes the digest used by a certificate signature
type SigHashAlgo struct {
	DigestSize int    `json:"digest_size"`
	Name       string `json:"name"`
}

// Entity is a certificate subject or issuer name in component and display form
type Entity struct {
	Attributes []Attribute `json:"attributes"` // Nil when SSLyze supplied no attributes
	RfcString  string      `json:"rfc4514_string"`
}

// Attribute is one named component of a certificate subject or issuer
type Attribute struct {

	// All OIDs: https://cryptography.io/en/latest/_modules/cryptography/x509/oid/
	Oid       Oid    `json:"oid"`
	RfcString string `json:"rfc4514_string"`
	Value     string `json:"value"`
}

// Oid identifies an ASN.1 object by its dotted number and reported name
type Oid struct {
	DotNotation string `json:"dotted_string"`
	Name        string `json:"name"`
}

// SubjAltName lists the DNS names and IP addresses covered by a certificate
type SubjAltName struct {
	DnsNames    []string `json:"dns_names"`
	IpAddresses []string `json:"ip_addresses"`
}

// PublicKey holds the reported key information, including algorithm-specific parameters
type PublicKey struct {
	Algorithm      string  `json:"algorithm"`
	Curve          string  `json:"ec_curve_name"`
	Exponent       int     `json:"rsa_e"`
	Size           int     `json:"key_size"`
	RsaN           big.Int `json:"rsa_n"`
	EllipticCurveX big.Int `json:"ec_x"`
	EllipticCurveY big.Int `json:"ec_y"`
}

// TrustStore identifies the certificate store used for one validation attempt
type TrustStore struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Version string `json:"version"`
	EvOids  []Oid  `json:"ev_oids"`
}

// OcspResponse holds the revocation status and response times reported by the server
type OcspResponse struct {
	ResponseStatus    string  `json:"response_status"`
	CertificateStatus string  `json:"certificate_status"`
	RevocationTime    UtcTime `json:"revocation_time"` // Zero value if the certificate is not revoked
	ProducedAt        UtcTime `json:"produced_at"`
	ThisUpdate        UtcTime `json:"this_update"`
	NextUpdate        UtcTime `json:"next_update"`
	SerialNumber      big.Int `json:"serial_number"`
}
