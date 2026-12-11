# GoSslyze

GoSslyze runs SSLyze 7.0.x and exposes the findings as Go values. It requires Go 1.20 or newer.

Use the frozen SSLyze executable on Windows. For the Python package, use a Python 3.11 or newer interpreter with
`pip install sslyze==7.0.1`.

## Run a full HTTPS scan

This example enables every scan check for a local HTTPS service on port 443.

```go
package main

import (
	"context"
	"log"
	"runtime"
	"time"

	"github.com/noneymous/GoSslyze/v7"
)

func main() {

	// Select the SSLyze command for this platform
	var command string
	var args []string
	if runtime.GOOS == "windows" {
		command = "./bin/sslyze.exe" // Use Windows binary
		args = []string{}
	} else {
		command = "python3" // Use SSLyze as a Python module, Python 3.11 or newer
		args = []string{"-m", "sslyze"}
	}

	// Check that the installed SSLyze version is supported
	if errSetup := gosslyze.CheckVersion(command, args...); errSetup != nil {
		log.Fatal(errSetup)
	}

	// Limit the time spent scanning the local HTTPS service
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Set the target and keep console output brief
	scanner := gosslyze.NewScanner(command, args...)
	scanner.WithContext(ctx)
	scanner.WithTarget("localhost", 443)
	scanner.WithQuiet()

	// Check protocol versions, cipher suites, and key exchange groups
	scanner.WithCipherSuites()
	scanner.WithSupportedGroups()
	scanner.WithFallback()
	scanner.WithEms()

	// Check for known TLS weaknesses
	scanner.WithHeartbleed()
	scanner.WithCcs()
	scanner.WithRobot()
	scanner.WithCompression()
	scanner.WithRenegotiation()

	// Check how connections start and whether sessions can be reused
	scanner.WithEch()
	scanner.WithEarlyData()
	scanner.WithResume()
	scanner.WithResumeAttempts(10)

	// Inspect certificates and HTTPS headers, and compare with the TLSRef intermediate policy
	scanner.WithCertInfo()
	scanner.WithHttpHeaders()
	scanner.WithTlsConfig("intermediate")

	// Inspect the report even if the scan returned an error
	report, errScan := scanner.Run()
	if report != nil {
		log.Printf("SSLyze returned %d target results and %d diagnostics.", len(report.Targets), len(report.Diagnostics))
	}

	// Report a process error after handling any available findings
	if errScan != nil {
		log.Fatal(errScan)
	}
}
```

### Options for other scan setups

| Setup | Options |
| --- | --- |
| Connect to a specific address | Use `WithTargetIp` in place of `WithTarget` to pin the IP and keep the hostname for SNI and DNS checks. |
| Read targets from a file | Use `WithTargetsFile("targets.txt")` with one `host:port` per line. |
| Override the TLS server name | Use `WithSni("site.example")` to set one SNI name for the whole scan. |
| Use less concurrency | Add `WithSlowConnection()` for slow links or servers that struggle with concurrent connections. |
| Connect through a proxy | Add `WithHttpsTunnel("http://proxy.example:8080")` for an HTTP CONNECT proxy. |
| Scan a STARTTLS service | Select its port and call `WithStartTls("smtp")`, for example. Omit the HTTPS header and early data checks. For XMPP client connections, `WithXmppTo("chat.example")` sets the stream's destination name. |
| Use a client certificate | Add `WithClientCert("client.pem", "key.pem")`. Use `WithClientKeyFormat("DER")` for a DER key and `WithClientKeyPass(passphrase)` for an encrypted key. PEM is the default. |
| Add a trusted CA | Use `WithCaFile("roots.pem")` with the certificate check to validate against your own trust store. |
| Choose a TLS policy | Set `WithTlsConfig("modern")` or `WithTlsConfig("disable")`. For a custom policy file, use `WithCustomTlsConfig("policy.json")` in place of `WithTlsConfig`. |
| Choose specific protocol versions | Use any of `WithSslV2()`, `WithSslV3()`, `WithTlsV1()`, `WithTlsV1_1()`, `WithTlsV1_2()`, and `WithTlsV1_3()` in place of `WithCipherSuites()`. |

## Read findings

`FindTarget` locates a unique report by hostname, port, and optional pinned IP.

`Run` can return a report together with an error when the subprocess fails after writing findings or the scan is
canceled. An explicit TLS configuration failure can produce exit code 1. Check `report.ExitCode` for the exit
status and `target.ScanResult.TlsConfigStatus` for the target's policy check result. A report created by `Parse`
has no exit code.

Each scan command exposes its status and a result. `Findings()` returns the available data, including partial
findings. A nil Boolean means the answer is unknown. Certificate chains preserve nil entries at
their original positions.

`report.Diagnostics` collects stderr messages, report decoding problems, and SSLyze's reported errors. Diagnostics
include the original JSON field paths when available. After an unexpected exit, stdout can supply diagnostic
messages when stderr is empty.
`target.ScanResult.TlsConfigStatus.Passed()` returns a pointer to true for a pass, a pointer to false for a fail,
or nil if there's no conclusive result.
