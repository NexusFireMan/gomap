package output

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/NexusFireMan/gomap/v2/pkg/scanner"
)

type hostReport struct {
	Host               string                      `json:"host"`
	OpenPorts          int                         `json:"open_ports"`
	Results            []scanner.ScanResult        `json:"results"`
	ConnectDiagnostics *scanner.ConnectDiagnostics `json:"connect_diagnostics,omitempty"`
}

type scanReport struct {
	SchemaVersion  string       `json:"schema_version"`
	GeneratedAt    string       `json:"generated_at"`
	Target         string       `json:"target"`
	ServiceScan    bool         `json:"service_scan"`
	HostsScanned   int          `json:"hosts_scanned"`
	PortsRequested int          `json:"ports_requested"`
	TotalOpenPorts int          `json:"total_open_ports"`
	DurationMs     int64        `json:"duration_ms"`
	Hosts          []hostReport `json:"hosts"`
	Metrics        *ScanMetrics `json:"metrics,omitempty"`
}

type jsonlRecord struct {
	SchemaVersion string `json:"schema_version"`
	GeneratedAt   string `json:"generated_at"`
	Target        string `json:"target"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	State         string `json:"state"`
	Service       string `json:"service,omitempty"`
	Version       string `json:"version,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	TLS           bool   `json:"tls,omitempty"`
	TLSVersion    string `json:"tls_version,omitempty"`
	TLSCipher     string `json:"tls_cipher,omitempty"`
	TLSALPN       string `json:"tls_alpn,omitempty"`
	TLSServerName string `json:"tls_server_name,omitempty"`
	TLSIssuer     string `json:"tls_issuer,omitempty"`
	LatencyMs     int64  `json:"latency_ms,omitempty"`
	Confidence    string `json:"confidence,omitempty"`
	Evidence      string `json:"evidence,omitempty"`
	HTTPRedirect  string `json:"http_redirect,omitempty"`
	DetectionPath string `json:"detection_path,omitempty"`
}

const reportSchemaVersion = "1.0.0"

// PrintJSONReport prints the scan results in a machine-friendly JSON document.
func PrintJSONReport(w io.Writer, target string, ports []int, targets []string, allResults map[string][]scanner.ScanResult, serviceScan bool, duration time.Duration, diagnostics ...map[string]scanner.ConnectDiagnostics) error {
	var diag map[string]scanner.ConnectDiagnostics
	if len(diagnostics) > 0 {
		diag = diagnostics[0]
	}
	return printJSONReport(w, target, ports, targets, allResults, serviceScan, duration, diag, nil)
}

// PrintJSONReportWithMetrics adds run metadata without changing per-result formats.
func PrintJSONReportWithMetrics(w io.Writer, target string, ports []int, targets []string, allResults map[string][]scanner.ScanResult, serviceScan bool, duration time.Duration, diagnostics map[string]scanner.ConnectDiagnostics, metrics ScanMetrics) error {
	return printJSONReport(w, target, ports, targets, allResults, serviceScan, duration, diagnostics, &metrics)
}

func printJSONReport(w io.Writer, target string, ports []int, targets []string, allResults map[string][]scanner.ScanResult, serviceScan bool, duration time.Duration, diagnostics map[string]scanner.ConnectDiagnostics, metrics *ScanMetrics) error {
	report := scanReport{
		SchemaVersion:  reportSchemaVersion,
		GeneratedAt:    time.Now().UTC().Format(time.RFC3339),
		Target:         target,
		ServiceScan:    serviceScan,
		HostsScanned:   len(targets),
		PortsRequested: len(ports),
		DurationMs:     duration.Milliseconds(),
		Hosts:          make([]hostReport, 0, len(targets)),
		Metrics:        metrics,
	}

	for _, host := range targets {
		results := allResults[host]
		report.TotalOpenPorts += scanner.CountOpen(results)
		hostEntry := hostReport{
			Host:      host,
			OpenPorts: scanner.CountOpen(results),
			Results:   results,
		}
		if diagnostics != nil {
			if diag, ok := diagnostics[host]; ok {
				hostEntry.ConnectDiagnostics = &diag
			}
		}
		report.Hosts = append(report.Hosts, hostEntry)
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// PrintCSVReport prints one row per reported port.
func PrintCSVReport(writer io.Writer, allResults map[string][]scanner.ScanResult, targets []string) error {
	w := csv.NewWriter(writer)

	header := []string{"host", "port", "state", "service", "version", "hostname", "tls", "tls_version", "tls_cipher", "tls_alpn", "tls_server_name", "tls_issuer", "latency_ms", "confidence", "evidence", "detection_path"}
	if err := w.Write(header); err != nil {
		return err
	}

	for _, host := range targets {
		results := allResults[host]
		for _, r := range results {
			row := []string{
				host,
				strconv.Itoa(r.Port),
				r.EffectiveState(),
				r.ServiceName,
				r.Version,
				r.Hostname,
				strconv.FormatBool(r.TLS),
				r.TLSVersion,
				r.TLSCipher,
				r.TLSALPN,
				r.TLSServerName,
				r.TLSIssuer,
				strconv.FormatInt(r.LatencyMs, 10),
				r.Confidence,
				r.Evidence,
				r.DetectionPath,
			}
			if err := w.Write(row); err != nil {
				return err
			}
		}
	}

	w.Flush()
	return w.Error()
}

// PrintJSONLReport prints one JSON object per reported port.
func PrintJSONLReport(w io.Writer, target string, targets []string, allResults map[string][]scanner.ScanResult) error {
	enc := json.NewEncoder(w)
	for _, host := range targets {
		results := allResults[host]
		for _, r := range results {
			rec := jsonlRecord{
				SchemaVersion: reportSchemaVersion,
				GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
				Target:        target,
				Host:          host,
				Port:          r.Port,
				State:         r.EffectiveState(),
				Service:       r.ServiceName,
				Version:       r.Version,
				Hostname:      r.Hostname,
				TLS:           r.TLS,
				TLSVersion:    r.TLSVersion,
				TLSCipher:     r.TLSCipher,
				TLSALPN:       r.TLSALPN,
				TLSServerName: r.TLSServerName,
				TLSIssuer:     r.TLSIssuer,
				LatencyMs:     r.LatencyMs,
				Confidence:    r.Confidence,
				Evidence:      r.Evidence,
				HTTPRedirect:  r.HTTPRedirect,
				DetectionPath: r.DetectionPath,
			}
			if err := enc.Encode(rec); err != nil {
				return err
			}
		}
	}
	return nil
}

// DefaultWriter returns stdout for output rendering.
func DefaultWriter() io.Writer {
	return os.Stdout
}
