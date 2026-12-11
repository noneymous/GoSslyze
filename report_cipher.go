package gosslyze

// TlsVersion identifies an SSL or TLS protocol version in SSLyze's report.
type TlsVersion string

const Ssl2 TlsVersion = "SSL_2_0"  // SSL 2.0
const Ssl3 TlsVersion = "SSL_3_0"  // SSL 3.0
const Tls10 TlsVersion = "TLS_1_0" // TLS 1.0
const Tls11 TlsVersion = "TLS_1_1" // TLS 1.1
const Tls12 TlsVersion = "TLS_1_2" // TLS 1.2
const Tls13 TlsVersion = "TLS_1_3" // TLS 1.3

// CipherCheck identifies a protocol and the check that belongs to it.
type CipherCheck struct {
	Version TlsVersion
	Check   *Check[CipherResult]
}

// CipherChecks returns checks from oldest to newest, with a nil check for each unreported version.
func (commands *CommandResults) CipherChecks() [6]CipherCheck {
	return [6]CipherCheck{
		{Version: Ssl2, Check: commands.SslV2},
		{Version: Ssl3, Check: commands.SslV3},
		{Version: Tls10, Check: commands.TlsV1_0},
		{Version: Tls11, Check: commands.TlsV1_1},
		{Version: Tls12, Check: commands.TlsV1_2},
		{Version: Tls13, Check: commands.TlsV1_3},
	}
}

// CipherResult lists the accepted and rejected suites and reports protocol support when known
type CipherResult struct {
	DecodeIncomplete  bool             `json:"-"`
	AcceptedCiphers   []AcceptedCipher `json:"accepted_cipher_suites"`
	RejectedCiphers   []RejectedCipher `json:"rejected_cipher_suites"`
	SupportTlsVersion *bool            `json:"is_tls_version_supported"`
	TlsVersion        TlsVersion       `json:"tls_version_used"` // Protocol version SSLyze reported using for this check
}

// RejectedCipher preserves the reported suite and the reason it was rejected.
type RejectedCipher struct {
	Cipher *Cipher `json:"cipher_suite"`
	Error  string  `json:"error_message"`
}

// AcceptedCipher preserves the reported suite and the temporary key fields the wrapper could read.
type AcceptedCipher struct {
	Cipher       *Cipher       `json:"cipher_suite"`
	EphemeralKey *EphemeralKey `json:"ephemeral_key"`
}

// Cipher contains the names and basic properties reported by SSLyze for a cipher suite.
type Cipher struct {
	IsAnonymous bool   `json:"is_anonymous"`
	KeySize     int    `json:"key_size"`
	Name        string `json:"name"`
	OpensslName string `json:"openssl_name"`
}

// EphemeralKey contains the available fields from the temporary key SSLyze observed.
// Different key exchanges supply different fields.
type EphemeralKey struct {
	TypeName    string `json:"type_name"`
	Size        int    `json:"size"`
	PublicBytes []byte `json:"public_bytes"`
	CurveName   string `json:"curve_name"`
	X           []byte `json:"x"`
	Y           []byte `json:"y"`
	Prime       []byte `json:"prime"`
	Generator   []byte `json:"generator"`
}
