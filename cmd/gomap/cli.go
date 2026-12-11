package gomap

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	out "github.com/NexusFireMan/gomap/v2/pkg/output"
)

func automaticTCPVerification(opts CLIOptions) bool {
	return !opts.RetriesSet && opts.Retries == 0 && opts.AdaptiveTimeout && !opts.Mobile &&
		!opts.GhostFlag && !opts.UDPFlag && opts.ScanType == "connect" && !opts.RecoverTimeouts &&
		!opts.RandomIP && opts.SourceInterface == "" && opts.SourceIPs == ""
}

// CLIOptions holds all parsed/validated CLI arguments.
type CLIOptions struct {
	Mobile          bool
	GlobalRateSet   bool
	PortsFlag       string
	ScanType        string
	UDPFlag         bool
	ExcludePorts    string
	ServiceFlag     bool
	DeepVersionFlag bool
	ExhaustiveFlag  bool
	GhostFlag       bool
	UpdateFlag      bool
	RemoveFlag      bool
	DoctorFlag      bool
	VersionFlag     bool
	NoDiscovery     bool
	JSONFlag        bool
	CSVFlag         bool
	FormatFlag      string
	OutPath         string
	TopPorts        int
	TopPortsAlias   int
	Rate            int
	GlobalRate      int
	MaxHosts        int
	TimeoutMS       int
	Workers         int
	Retries         int
	RetriesSet      bool
	RecoverTimeouts bool
	BackoffMS       int
	MaxTimeoutMS    int
	AdaptiveTimeout bool
	DetailsFlag     bool
	Stream          bool
	Quiet           bool
	RandomAgent     bool
	RandomIP        bool
	SourceInterface string
	SourceIPs       string
	HostConfig      string
	CaptureUnknown  bool
	EvidenceBytes   int
	Host            string
	SNMPConfig      string
}

var errUsage = errors.New("usage")
var errHelp = errors.New("help")

// ParseCLIOptions parses and validates all command-line arguments.
func ParseCLIOptions(args []string) (CLIOptions, error) {
	var opts CLIOptions
	args = normalizeLegacyFlagAliases(args)

	fs := flag.NewFlagSet("gomap", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&opts.PortsFlag, "p", "", "ports to scan (e.g., 80,443 or 1-1024 or - for all ports)")
	fs.StringVar(&opts.ScanType, "scan-type", "connect", "scan technique: connect|syn")
	fs.BoolVar(&opts.UDPFlag, "u", false, "scan UDP instead of TCP")
	fs.StringVar(&opts.ExcludePorts, "exclude-ports", "", "exclude ports (e.g., 80,443 or 1-1024)")
	fs.BoolVar(&opts.ServiceFlag, "s", false, "detect services and versions")
	fs.BoolVar(&opts.DeepVersionFlag, "Dv", false, "enable deeper bounded service/version detection")
	fs.BoolVar(&opts.ExhaustiveFlag, "De", false, "enable exhaustive bounded service detection")
	fs.BoolVar(&opts.ExhaustiveFlag, "exhaustive-services", false, "enable exhaustive bounded service detection")
	fs.BoolVar(&opts.GhostFlag, "g", false, "ghost mode - controlled-rate low-noise scan profile")
	fs.BoolVar(&opts.NoDiscovery, "nd", false, "disable host discovery (scan all hosts in CIDR even if inactive)")
	fs.BoolVar(&opts.UpdateFlag, "up", false, "update gomap to the latest version")
	fs.BoolVar(&opts.RemoveFlag, "remove", false, "remove gomap from the system (/usr/local/bin)")
	fs.BoolVar(&opts.DoctorFlag, "doctor", false, "inspect active binary, PATH copies, and installation origin")
	fs.BoolVar(&opts.VersionFlag, "v", false, "show version information")
	fs.BoolVar(&opts.VersionFlag, "version", false, "show version information")
	fs.BoolVar(&opts.JSONFlag, "json", false, "output scan results in JSON format")
	fs.BoolVar(&opts.CSVFlag, "csv", false, "output scan results in CSV format")
	fs.StringVar(&opts.FormatFlag, "format", "text", "output format: text|json|jsonl|csv")
	fs.StringVar(&opts.OutPath, "out", "", "write output to file instead of stdout")
	fs.IntVar(&opts.TopPorts, "top", 0, "scan top N ports from curated protocol list")
	fs.IntVar(&opts.TopPortsAlias, "top-ports", 0, "scan top N ports from curated protocol list")
	fs.IntVar(&opts.Rate, "rate", 0, "max scan rate in ports/second per host (0 = unlimited)")
	fs.IntVar(&opts.GlobalRate, "global-rate", 0, "max connection/probe starts per second across all hosts and phases (0 = unlimited)")
	fs.BoolVar(&opts.Mobile, "mobile", false, "opt-in resource-conscious scan defaults and compact text for mobile terminals")
	fs.IntVar(&opts.MaxHosts, "max-hosts", 0, "maximum number of hosts to scan after discovery (0 = unlimited)")
	fs.IntVar(&opts.TimeoutMS, "timeout", 0, "connection timeout per attempt in milliseconds (default: auto by mode)")
	fs.IntVar(&opts.Workers, "workers", 0, "number of concurrent workers (default: auto by mode)")
	fs.IntVar(&opts.Retries, "retries", 0, "retry attempts per port (explicit 0 disables automatic TCP timeout verification)")
	fs.BoolVar(&opts.RecoverTimeouts, "recover-timeouts", false, "bounded selective CONNECT timeout verification (shared run budget)")
	fs.IntVar(&opts.BackoffMS, "backoff-ms", 25, "base backoff in milliseconds between retries")
	fs.IntVar(&opts.MaxTimeoutMS, "max-timeout", 0, "maximum adaptive timeout in milliseconds (0 = automatic)")
	fs.BoolVar(&opts.AdaptiveTimeout, "adaptive-timeout", true, "enable adaptive timeout tuning during scan")
	fs.BoolVar(&opts.DetailsFlag, "details", false, "include latency/confidence/evidence columns in table output")
	fs.BoolVar(&opts.Stream, "stream", false, "emit completed open-port results immediately (CONNECT, text or JSONL)")
	fs.BoolVar(&opts.Quiet, "quiet", false, "suppress text banner, progress and summaries; retain results and warnings")
	fs.BoolVar(&opts.Quiet, "q", false, "alias for --quiet")
	fs.StringVar(&opts.SNMPConfig, "snmp-config", "", "private per-IP SNMPv3 credential JSON file (UDP only)")
	fs.BoolVar(&opts.RandomAgent, "random-agent", false, "randomize HTTP User-Agent on each request (service detection)")
	fs.BoolVar(&opts.RandomIP, "random-ip", false, "enable randomized source-IP or HTTP identity controls")
	fs.StringVar(&opts.SourceInterface, "source-interface", "", "interface used for real source-IP socket binding")
	fs.StringVar(&opts.SourceIPs, "source-ips", "", "temporarily add and rotate comma-separated IP/CIDR addresses (Linux, root required)")
	fs.StringVar(&opts.HostConfig, "host-config", "", "JSON file with per-IP CONNECT/UDP timeout and retry overrides")
	fs.BoolVar(&opts.CaptureUnknown, "capture-unknown", false, "capture bounded hex samples of unrecognized service responses (sensitive, opt-in)")
	fs.IntVar(&opts.EvidenceBytes, "evidence-bytes", 256, "maximum unrecognized response sample size in bytes (1-1024)")

	fs.Usage = func() {
		printHelp(os.Stderr)
	}

	if err := fs.Parse(interspersedFlags(fs, args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return opts, errHelp
		}
		return opts, errUsage
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "retries" {
			opts.RetriesSet = true
		}
		if f.Name == "global-rate" {
			opts.GlobalRateSet = true
		}
	})

	// Special flags can run without host argument.
	if opts.VersionFlag || opts.RemoveFlag || opts.UpdateFlag || opts.DoctorFlag {
		return normalizeOptions(opts)
	}

	if fs.NArg() != 1 {
		fs.Usage()
		return opts, errUsage
	}
	opts.Host = fs.Arg(0)

	return normalizeOptions(opts)
}

func interspersedFlags(fs *flag.FlagSet, args []string) []string {
	var options, targets []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			targets = append(targets, args[i+1:]...)
			break
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			targets = append(targets, arg)
			continue
		}
		options = append(options, arg)
		name := strings.TrimLeft(arg, "-")
		if strings.Contains(name, "=") {
			continue
		}
		if option := fs.Lookup(name); option != nil {
			boolFlag, ok := option.Value.(interface{ IsBoolFlag() bool })
			if (!ok || !boolFlag.IsBoolFlag()) && i+1 < len(args) {
				i++
				options = append(options, args[i])
			}
		}
	}
	return append(append(options, "--"), targets...)
}

func normalizeOptions(opts CLIOptions) (CLIOptions, error) {
	if opts.EvidenceBytes < 1 || opts.EvidenceBytes > 1024 {
		return opts, errors.New("--evidence-bytes must be between 1 and 1024")
	}
	if opts.CaptureUnknown {
		opts.ServiceFlag = true
	}
	if opts.SNMPConfig != "" {
		if strings.TrimSpace(opts.SNMPConfig) == "" || !opts.UDPFlag || opts.GhostFlag || opts.RandomIP || opts.SourceInterface != "" {
			return opts, errors.New("--snmp-config requires UDP and cannot combine with controlled-profile or source-identity options")
		}
		opts.ServiceFlag = true
	}
	opts.FormatFlag = strings.ToLower(strings.TrimSpace(opts.FormatFlag))
	if opts.DeepVersionFlag {
		opts.ServiceFlag = true
	}
	if opts.ExhaustiveFlag {
		opts.ServiceFlag = true
		opts.DeepVersionFlag = true
	}

	if opts.JSONFlag {
		if opts.FormatFlag != "text" && opts.FormatFlag != "json" {
			return opts, errors.New("do not combine --json with --format other than 'json'")
		}
		opts.FormatFlag = "json"
	}
	if opts.CSVFlag {
		if opts.FormatFlag != "text" && opts.FormatFlag != "csv" {
			return opts, errors.New("do not combine --csv with --format other than 'csv'")
		}
		opts.FormatFlag = "csv"
	}

	validFormats := map[string]bool{
		"text":  true,
		"json":  true,
		"jsonl": true,
		"csv":   true,
	}
	if !validFormats[opts.FormatFlag] {
		return opts, errors.New("invalid --format. Allowed: text, json, jsonl, csv")
	}
	if opts.JSONFlag && opts.CSVFlag {
		return opts, errors.New("choose only one machine output format: --json or --csv")
	}
	if opts.TopPorts < 0 {
		return opts, errors.New("--top must be a positive number")
	}
	if opts.TopPortsAlias < 0 {
		return opts, errors.New("--top-ports must be a positive number")
	}
	if opts.TopPorts > 0 && opts.TopPortsAlias > 0 {
		return opts, errors.New("use either --top or --top-ports, not both")
	}
	if opts.TopPortsAlias > 0 {
		opts.TopPorts = opts.TopPortsAlias
	}
	if opts.PortsFlag != "" && opts.TopPorts > 0 {
		return opts, errors.New("use either -p or --top/--top-ports, not both")
	}
	opts.ScanType = strings.ToLower(strings.TrimSpace(opts.ScanType))
	if opts.HostConfig != "" && opts.ScanType == "syn" {
		return opts, errors.New("--host-config supports CONNECT/UDP, not native SYN")
	}
	if opts.ScanType != "connect" && opts.ScanType != "syn" {
		return opts, errors.New("invalid --scan-type. Allowed: connect, syn")
	}
	if opts.UDPFlag && opts.ScanType == "syn" {
		return opts, errors.New("-u cannot be combined with --scan-type syn")
	}
	if opts.RecoverTimeouts && (opts.UDPFlag || opts.ScanType != "connect" || opts.GhostFlag) {
		return opts, errors.New("--recover-timeouts requires CONNECT and cannot combine with UDP, SYN or -g")
	}
	if opts.Rate < 0 {
		return opts, errors.New("--rate cannot be negative")
	}
	if opts.GlobalRate < 0 {
		return opts, errors.New("--global-rate cannot be negative")
	}
	if opts.MaxHosts < 0 {
		return opts, errors.New("--max-hosts cannot be negative")
	}
	if opts.Retries < 0 {
		return opts, errors.New("--retries cannot be negative")
	}
	if opts.TimeoutMS < 0 {
		return opts, errors.New("--timeout cannot be negative")
	}
	if opts.Workers < 0 {
		return opts, errors.New("--workers cannot be negative")
	}
	if opts.BackoffMS < 0 {
		return opts, errors.New("--backoff-ms cannot be negative")
	}
	if opts.MaxTimeoutMS < 0 {
		return opts, errors.New("--max-timeout cannot be negative")
	}
	const maxMilliseconds = int64((1<<63 - 1) / time.Millisecond)
	for name, value := range map[string]int{"timeout": opts.TimeoutMS, "max-timeout": opts.MaxTimeoutMS, "backoff-ms": opts.BackoffMS} {
		if int64(value) > maxMilliseconds {
			return opts, fmt.Errorf("--%s exceeds the supported duration", name)
		}
	}
	if opts.OutPath != "" && strings.TrimSpace(opts.OutPath) == "" {
		return opts, errors.New("invalid --out file path")
	}
	if opts.DetailsFlag && opts.FormatFlag != "text" {
		return opts, errors.New("--details is only valid with text output")
	}
	if opts.Stream && (opts.UDPFlag || opts.ScanType != "connect" || (opts.FormatFlag != "text" && opts.FormatFlag != "jsonl")) {
		return opts, errors.New("--stream requires CONNECT scanning with text or JSONL output")
	}
	opts.SourceInterface = strings.TrimSpace(opts.SourceInterface)
	opts.SourceIPs = strings.TrimSpace(opts.SourceIPs)
	if opts.SourceIPs != "" && opts.SourceInterface == "" {
		return opts, errors.New("--source-ips requires --source-interface")
	}
	if opts.SourceInterface != "" && !opts.RandomIP {
		return opts, errors.New("--source-interface requires --random-ip")
	}
	if opts.RandomIP && opts.SourceInterface == "" && !opts.ServiceFlag {
		return opts, errors.New("--random-ip requires -s or -Dv (service detection)")
	}
	if opts.SourceInterface != "" && opts.ScanType == "syn" {
		return opts, errors.New("--source-interface is supported with connect and UDP scans, not raw SYN scans")
	}

	return opts, nil
}

func normalizeLegacyFlagAliases(args []string) []string {
	out := make([]string, 0, len(args))
	for _, arg := range args {
		switch {
		case arg == "--ramdom-agent":
			out = append(out, "--random-agent")
		case strings.HasPrefix(arg, "--ramdom-agent="):
			out = append(out, strings.Replace(arg, "--ramdom-agent=", "--random-agent=", 1))
		case arg == "--ip-ram":
			out = append(out, "--random-ip")
		case strings.HasPrefix(arg, "--ip-ram="):
			out = append(out, strings.Replace(arg, "--ip-ram=", "--random-ip=", 1))
		case arg == "--ip-random":
			out = append(out, "--random-ip")
		case strings.HasPrefix(arg, "--ip-random="):
			out = append(out, strings.Replace(arg, "--ip-random=", "--random-ip=", 1))
		default:
			out = append(out, arg)
		}
	}
	return out
}

func printHelp(w *os.File) {
	help := fmt.Sprintf(`%s  ██████╗  ██████╗ ███╗   ███╗ █████╗ ██████╗
 ██╔════╝ ██╔═══██╗████╗ ████║██╔══██╗██╔══██╗
 ██║  ███╗██║   ██║██╔████╔██║███████║██████╔╝
 ██║   ██║██║   ██║██║╚██╔╝██║██╔══██║██╔═══╝
 ╚██████╔╝╚██████╔╝██║ ╚═╝ ██║██║  ██║██║
  ╚═════╝  ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝%s

%sGomap%s - fast TCP/UDP scanner with service detection and low-noise profiles.

%sUsage:%s
  gomap [options] <host|CIDR>
  gomap -h

%sTarget & Scan:%s
  -p <ports>                 ports to scan (80,443 | 1-1024 | -)
  -u                         scan UDP instead of TCP
  --snmp-config <path>       private per-IP SNMPv3 credentials (UDP only)
  --scan-type <type>         connect|syn (syn requires root/CAP_NET_RAW)
  --top <N>                  scan top N ports from curated protocol list
  --top-ports <N>            alias of --top
  --exclude-ports <ports>    remove ports from final scan set
  -s                         enable service/version detection
  -Dv                        deeper bounded service/version detection
  -De, --exhaustive-services exhaustive bounded service detection
  -g                         ghost mode (controlled-rate low-noise profile)
  -nd                        disable CIDR host discovery

%sPerformance & Robustness:%s
  --mobile                   mobile defaults + compact text (opt-in; explicit limits override)
  --workers <N>              concurrent workers (auto by mode if 0)
  --rate <N>                 max ports/second per host (0 = unlimited)
  --global-rate <N>          max connection/probe starts/second for the entire scan
  --timeout <ms>             dial timeout per attempt
  --host-config <path>       per-IP CONNECT/UDP settings in JSON
  --retries <N>              retries per port; explicit 0 disables automatic TCP verification
  --recover-timeouts         opt-in bounded CONNECT verification; shared 8-attempt/3s run budget
  --backoff-ms <ms>          exponential backoff base between retries
  --adaptive-timeout         dynamic timeout tuning (default: true)
  --max-timeout <ms>         adaptive timeout upper bound
  --max-hosts <N>            cap discovered hosts to scan

%sOutput:%s
  --format <text|json|jsonl|csv>
  --json                     shortcut for --format json
  --csv                      shortcut for --format csv
  --out <path>               write output to file
  --details                  add latency/confidence/evidence columns (text only)
  --capture-unknown          opt-in bounded hex evidence; enables -s (sensitive)
  --evidence-bytes <N>       sample limit, 1-1024 bytes (default: 256)
  --stream                   emit completed open-port results immediately (CONNECT, text/JSONL)
  -q, --quiet                results only in text; warnings remain on stderr

%sSource & HTTP Identity Controls:%s
  --random-agent             random User-Agent per request
  --random-ip                enable randomized IP identity controls
  --source-interface <NIC>   bind sockets to assigned IPs selected from NIC
  --source-ips <IP/CIDR,...> temporarily add and rotate explicit addresses

%sMaintenance:%s
  -up                        self-update to latest version
  --remove                   remove non-package gomap copies found in PATH/common locations
  --doctor                   inspect active binary, PATH copies, and install origin
  -v, --version              show version/build information
  -h                         show this help

%sExamples:%s
  gomap 10.0.11.6
  gomap --scan-type syn 10.0.11.6
  gomap -u -p 53,123,161 10.0.11.6
  gomap -s -p 21,22,80,445 10.0.11.9
  gomap -Dv -p 21,22,53,2121 10.0.11.9
  gomap -s --top-ports 300 10.0.11.0/24
  gomap -g -s --random-agent --random-ip 10.0.11.0/24
  gomap --random-ip --source-interface eth0 -p 22,80,443 10.0.11.6
  sudo gomap --random-ip --source-interface eth0 --source-ips 10.0.11.20/24,10.0.11.21/24 -p 22,80,443 10.0.11.6
  gomap -g -nd -s -p 22,80,443 10.0.11.0/24
  gomap -s --format json --out scan.json 10.0.11.6

%sNotes:%s
  - CIDR discovery is enabled by default; ghost mode uses a low-noise profile.
  - --rate is per host; discovery and additional service probes have separate limits.
  - With --source-interface, --random-ip selects real, preconfigured source IPs.
  - Without --source-interface, --random-ip only changes HTTP headers for compatibility.
  - GoMap never adds arbitrary addresses to a NIC; configure only addresses you own.
  - --source-ips adds explicit addresses for this run and removes them on exit.
  - Legacy aliases kept for compatibility: --ramdom-agent, --ip-ram, --ip-random.
`, out.ColorBrightCyan, out.ColorReset,
		out.ColorBold, out.ColorReset,
		out.ColorBrightBlue, out.ColorReset,
		out.ColorBrightBlue, out.ColorReset,
		out.ColorBrightBlue, out.ColorReset,
		out.ColorBrightBlue, out.ColorReset,
		out.ColorBrightBlue, out.ColorReset,
		out.ColorBrightBlue, out.ColorReset,
		out.ColorBrightBlue, out.ColorReset,
		out.ColorBrightBlue, out.ColorReset,
	)
	_, _ = fmt.Fprint(w, help)
}
