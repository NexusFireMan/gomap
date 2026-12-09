package output

import (
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/NexusFireMan/gomap/v2/pkg/scanner"
)

// OutputFormatter handles the formatting and display of scan results
type OutputFormatter struct {
	Compact         bool
	IncludeServices bool
	IncludeDetails  bool
	IncludeEvidence bool
	writer          io.Writer
	writeErr        error
	stateWidth      int
}

// WriteStreamResult emits one self-contained line without waiting to size a table.
func (of *OutputFormatter) WriteStreamResult(w io.Writer, host string, result scanner.ScanResult) error {
	if of.Compact {
		_, err := fmt.Fprint(w, of.compactResult(host, result))
		return err
	}
	var line strings.Builder
	fmt.Fprintf(&line, "%s %s", net.JoinHostPort(terminalText(host), strconv.Itoa(result.Port)), terminalText(result.EffectiveState()))
	if of.IncludeServices {
		fmt.Fprintf(&line, " service=%q version=%q", terminalText(result.ServiceName), terminalText(result.Version))
		if result.HTTPRedirect != "" {
			fmt.Fprintf(&line, " redirect=%q", terminalText(result.HTTPRedirect))
		}
		if result.Hostname != "" {
			fmt.Fprintf(&line, " hostname=%q", terminalText(result.Hostname))
		}
	}
	if of.IncludeDetails {
		fmt.Fprintf(&line, " latency_ms=%d confidence=%q", result.LatencyMs, terminalText(result.Confidence))
	}
	if of.IncludeDetails || of.IncludeEvidence {
		fmt.Fprintf(&line, " evidence=%q", terminalText(result.Evidence))
	}
	_, err := fmt.Fprintln(w, line.String())
	return err
}

// WriteResults renders a report to a writer and propagates write failures.
func (of *OutputFormatter) WriteResults(w io.Writer, results []scanner.ScanResult) error {
	copy := *of
	copy.writer, copy.writeErr = w, nil
	copy.PrintResults(results)
	return copy.writeErr
}

func (of *OutputFormatter) printf(format string, args ...any) {
	if of.writeErr != nil {
		return
	}
	w := of.writer
	if w == nil {
		w = DefaultWriter()
	}
	_, of.writeErr = fmt.Fprintf(w, format, args...)
}

var ansiPattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

const (
	portColWidth    = 7
	stateColWidth   = 6
	serviceColWidth = 15
)

// NewOutputFormatter creates a new OutputFormatter instance
func NewOutputFormatter(includeServices bool, includeDetails bool) *OutputFormatter {
	return &OutputFormatter{
		IncludeServices: includeServices,
		IncludeDetails:  includeDetails,
	}
}

// NewEvidenceOutputFormatter creates the compact deep-version output view.
func NewEvidenceOutputFormatter() *OutputFormatter {
	return &OutputFormatter{
		IncludeServices: true,
		IncludeEvidence: true,
	}
}

// visibleWidth calculates printable width without ANSI escape codes
func visibleWidth(text string) int {
	clean := ansiPattern.ReplaceAllString(text, "")
	return utf8.RuneCountInString(clean)
}

// padANSI right-pads colored text based on visible width
func padANSI(text string, width int) string {
	padding := width - visibleWidth(text)
	if padding <= 0 {
		return text
	}
	return text + strings.Repeat(" ", padding)
}

// PrintResults displays the scan results in a formatted table
func (of *OutputFormatter) PrintResults(results []scanner.ScanResult) {
	if of.Compact {
		for _, result := range results {
			of.printf("%s", of.compactResult("", result))
		}
		return
	}
	of.stateWidth = stateColWidth
	for _, result := range results {
		of.stateWidth = max(of.stateWidth, len(result.EffectiveState()))
	}
	clean := make([]scanner.ScanResult, len(results))
	for i, result := range results {
		result.ServiceName = terminalText(result.ServiceName)
		result.Version = terminalText(result.Version)
		result.Hostname = terminalText(result.Hostname)
		result.Confidence = terminalText(result.Confidence)
		result.Evidence = terminalText(result.Evidence)
		result.HTTPRedirect = terminalText(result.HTTPRedirect)
		clean[i] = result
	}
	if of.IncludeServices {
		of.printWithServices(clean)
	} else {
		of.printBasic(clean)
	}
}

// Remote strings must not execute terminal controls or create extra table rows.
func terminalText(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, text)
}

// printBasic prints results without service information
func (of *OutputFormatter) printBasic(results []scanner.ScanResult) {
	of.printf("%s%s%s\n", ColorBold, fmt.Sprintf("%-*s %-*s", portColWidth, "PORT", of.stateWidth, "STATE"), ColorReset)
	for _, result := range results {
		of.printf("%s %s\n", padANSI(Port(result.Port), portColWidth), padANSI(State(result.EffectiveState()), of.stateWidth))
	}
}

// printWithServices prints results with service and version information
func (of *OutputFormatter) printWithServices(results []scanner.ScanResult) {
	versionWidth := 36
	for _, result := range results {
		versionWidth = max(versionWidth, visibleWidth(result.Version))
	}
	if hostnames := detectedHostnames(results); len(hostnames) > 0 {
		of.printf("%s%s%s\n", ColorBold, "Detected Hostname: "+strings.Join(hostnames, ", "), ColorReset)
	}

	if of.IncludeEvidence {
		of.printf("%s%s%s\n", ColorBold, fmt.Sprintf("%-*s %-*s %-*s %-*s %s", portColWidth, "PORT", of.stateWidth, "STATE", serviceColWidth, "SERVICE", versionWidth, "VERSION", "EVIDENCE"), ColorReset)
		for _, result := range results {
			of.printf("%s %s %s %s %s\n",
				padANSI(Port(result.Port), portColWidth),
				padANSI(State(result.EffectiveState()), of.stateWidth),
				padANSI(Service(result.ServiceName), serviceColWidth),
				padANSI(Version(result.Version), versionWidth),
				result.Evidence,
			)
		}
		return
	}

	if of.IncludeDetails {
		of.printf("%s%s%s\n", ColorBold, fmt.Sprintf("%-*s %-*s %-*s %-*s %-7s %-8s %s", portColWidth, "PORT", of.stateWidth, "STATE", serviceColWidth, "SERVICE", versionWidth, "VERSION", "LAT(ms)", "CONF", "EVIDENCE"), ColorReset)
		for _, result := range results {
			of.printf("%s %s %s %s %-7d %-8s %s\n",
				padANSI(Port(result.Port), portColWidth),
				padANSI(State(result.EffectiveState()), of.stateWidth),
				padANSI(Service(result.ServiceName), serviceColWidth),
				padANSI(Version(result.Version), versionWidth),
				result.LatencyMs,
				result.Confidence,
				result.Evidence,
			)
		}
		return
	}

	of.printf("%s%s%s\n", ColorBold, fmt.Sprintf("%-*s %-*s %-*s %s", portColWidth, "PORT", of.stateWidth, "STATE", serviceColWidth, "SERVICE", "VERSION"), ColorReset)
	for _, result := range results {
		of.printf("%s %s %s %s\n",
			padANSI(Port(result.Port), portColWidth),
			padANSI(State(result.EffectiveState()), of.stateWidth),
			padANSI(Service(result.ServiceName), serviceColWidth),
			Version(result.Version),
		)
		if result.HTTPRedirect != "" {
			of.printf("        %s\n", result.HTTPRedirect)
		}
	}
}

func detectedHostnames(results []scanner.ScanResult) []string {
	seen := make(map[string]struct{})
	hostnames := make([]string, 0, 2)
	for _, result := range results {
		name := strings.TrimSpace(result.Hostname)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		hostnames = append(hostnames, name)
	}
	return hostnames
}

// PrintBanner displays the application banner
func PrintBanner() {
	banner := `
  ██████╗  ██████╗ ███╗   ███╗ █████╗ ██████╗ 
 ██╔════╝ ██╔═══██╗████╗ ████║██╔══██╗██╔══██╗
 ██║  ███╗██║   ██║██╔████╔██║███████║██████╔╝
 ██║   ██║██║   ██║██║╚██╔╝██║██╔══██║██╔═══╝ 
 ╚██████╔╝╚██████╔╝██║ ╚═╝ ██║██║  ██║██║     
  ╚═════╝  ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝
`
	fmt.Printf("%s%s%s\n", ColorBrightCyan, banner, ColorReset)
}

// PrintScanStart displays the initial scan information
func PrintScanStart(host string, numPorts int) {
	fmt.Printf("Scanning %s (%s ports)\n\n", Host(host), Count(numPorts))
}
