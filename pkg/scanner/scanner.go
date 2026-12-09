package scanner

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Scanner handles the port scanning logic
type Scanner struct {
	Host               string
	NumWorkers         int
	Rate               int
	AttemptLimiter     *AttemptLimiter
	Timeout            time.Duration
	Retries            int
	AdaptiveTimeout    bool
	BackoffBase        time.Duration
	BackoffMax         time.Duration
	MinAdaptiveTimeout time.Duration
	MaxAdaptiveTimeout time.Duration
	PortManager        *PortManager
	GhostMode          bool
	RandomAgent        bool
	RandomIP           bool
	SourceIPs          []net.IP
	DeepVersion        bool
	Exhaustive         bool
	CaptureUnknown     bool
	EvidenceBytes      int
	SNMPCredentials    *SNMPCredentials
	// OnResult is called serially as CONNECT results finish, before the full scan returns.
	// Set it before starting a scan; callbacks should return promptly.
	OnResult       func(ScanResult)
	RecoveryBudget *TimeoutRecoveryBudget
	targetPrefix   netip.Prefix
	probeContext   context.Context
	probeDial      recoveryDialFunc

	adaptiveMu       sync.Mutex
	ewmaLatency      time.Duration
	latencyVariation time.Duration
	failureStreak    int
	successCount     int
	failureCount     int
	lastConnectStart time.Time
}

// ScanConfig contains runtime tuning controls for robust scans.
type ScanConfig struct {
	NumWorkers      int
	Rate            int
	AttemptLimiter  *AttemptLimiter
	Timeout         time.Duration
	Retries         int
	AdaptiveTimeout bool
	BackoffBase     time.Duration
	MaxTimeout      time.Duration
	RandomAgent     bool
	RandomIP        bool
	SourceIPs       []net.IP
	TargetCIDR      string
	DeepVersion     bool
	Exhaustive      bool
	CaptureUnknown  bool
	EvidenceBytes   int
}

// NewScanner creates a new Scanner instance
func NewScanner(host string, ghostMode bool) *Scanner {
	// Keep connect scans responsive without overwhelming small lab services;
	// the retry semaphore bounds recovery bursts separately.
	numWorkers := 200
	timeout := 500 * time.Millisecond

	if ghostMode {
		numWorkers = 10
		timeout = 2 * time.Second
	}

	return &Scanner{
		Host:               host,
		NumWorkers:         numWorkers,
		Rate:               0,
		Timeout:            timeout,
		Retries:            0,
		AdaptiveTimeout:    true,
		BackoffBase:        25 * time.Millisecond,
		BackoffMax:         600 * time.Millisecond,
		MinAdaptiveTimeout: timeout,
		MaxAdaptiveTimeout: 4 * time.Second,
		PortManager:        NewPortManager(),
		GhostMode:          ghostMode,
		RandomAgent:        false,
		RandomIP:           false,
		DeepVersion:        false,
	}
}

// Configure overrides scanner defaults with validated values.
func (s *Scanner) Configure(cfg ScanConfig) {
	s.AttemptLimiter = cfg.AttemptLimiter
	if cfg.NumWorkers > 0 {
		s.NumWorkers = cfg.NumWorkers
	}
	if cfg.Rate >= 0 {
		s.Rate = cfg.Rate
	}
	if cfg.Timeout > 0 {
		s.Timeout = cfg.Timeout
		s.MinAdaptiveTimeout = cfg.Timeout
	}
	if cfg.Retries >= 0 {
		s.Retries = cfg.Retries
	}
	s.AdaptiveTimeout = cfg.AdaptiveTimeout
	if cfg.BackoffBase > 0 {
		s.BackoffBase = cfg.BackoffBase
	}
	s.RandomAgent = cfg.RandomAgent
	s.RandomIP = cfg.RandomIP
	s.SourceIPs = append([]net.IP(nil), cfg.SourceIPs...)
	s.DeepVersion = cfg.DeepVersion
	s.Exhaustive = cfg.Exhaustive
	s.CaptureUnknown = cfg.CaptureUnknown
	s.EvidenceBytes = evidenceByteLimit(cfg.EvidenceBytes)
	if s.RandomIP {
		s.targetPrefix = parseTargetPrefix(cfg.TargetCIDR, s.Host)
	}
	if cfg.MaxTimeout > 0 {
		s.MaxAdaptiveTimeout = cfg.MaxTimeout
	} else if s.GhostMode {
		s.MaxAdaptiveTimeout = 8 * time.Second
	} else {
		s.MaxAdaptiveTimeout = 4 * time.Second
	}
	if s.BackoffMax < s.BackoffBase*4 {
		s.BackoffMax = s.BackoffBase * 4
	}
	if s.GhostMode {
		// Conservative defaults in ghost mode reduce traffic spikes.
		if s.Rate == 0 {
			s.Rate = 8
		}
		if s.NumWorkers > 4 {
			s.NumWorkers = 4
		}
	}
}

// Scan performs the port scanning operation
func (s *Scanner) Scan(ports []int, detectServices bool) []ScanResult {
	if s.RecoveryBudget != nil {
		results, _ := s.ScanWithDiagnostics(ports, detectServices)
		return results
	}
	return s.scanPortsWithDial(ports, detectServices, s.dialTCPUnpaced)
}

type tcpDialFunc func(string, time.Duration) (net.Conn, error)

func (s *Scanner) scanPortsWithDial(ports []int, detectServices bool, dial tcpDialFunc) []ScanResult {
	results, _ := s.scanPortsReportWithDial(ports, detectServices, dial)
	return results
}

// ScanWithDiagnostics retains inconclusive CONNECT outcomes without reporting them as closed.
func (s *Scanner) ScanWithDiagnostics(ports []int, detectServices bool) ([]ScanResult, ConnectDiagnostics) {
	results, diag := s.scanPortsReportWithDial(ports, detectServices, s.dialTCPUnpaced)
	if s.RecoveryBudget != nil {
		return s.recoverTimeouts(context.Background(), results, diag, detectServices, s.recoveryDial)
	}
	return results, diag
}

func (s *Scanner) scanPortsReportWithDial(ports []int, detectServices bool, dial tcpDialFunc) ([]ScanResult, ConnectDiagnostics) {
	ports = uniquePortsOrdered(ports)
	diagnostics := ConnectDiagnostics{AttemptedPorts: len(ports), TimeoutMS: s.Timeout.Milliseconds()}
	if len(ports) == 0 {
		return nil, diagnostics
	}
	if s.GhostMode {
		rand.Shuffle(len(ports), func(i, j int) {
			ports[i], ports[j] = ports[j], ports[i]
		})
	}

	workers := max(1, min(s.NumWorkers, len(ports)))
	portsChan := make(chan int, workers)
	type portOutcome struct {
		result    ScanResult
		lastError error
		attempts  int
		timeoutMS int64
	}
	resultsChan := make(chan portOutcome, workers)
	retrySlots := make(chan struct{}, min(8, workers))
	var rateLimiter <-chan time.Time
	if s.Rate > 0 {
		interval := time.Second / time.Duration(s.Rate)
		if interval < time.Millisecond {
			interval = time.Millisecond
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		rateLimiter = ticker.C
	}
	var wg sync.WaitGroup
	firstDialDone := make(chan struct{})
	var firstDial sync.Once
	primingDial := func(address string, timeout time.Duration) (net.Conn, error) {
		if s.RecoveryBudget != nil {
			s.adaptiveMu.Lock()
			s.lastConnectStart = time.Now()
			s.adaptiveMu.Unlock()
		}
		started := time.Now()
		conn, err := dial(address, timeout)
		s.recordDialOutcome(err, time.Since(started))
		firstDial.Do(func() { close(firstDialDone) })
		return conn, err
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			// Let one real dial resolve the initial network path before the parallel burst.
			// Release on any outcome, before banner reads, including a filtered/closed first port.
			if workerID != 0 {
				<-firstDialDone
			}
			for port := range portsChan {
				if s.GhostMode {
					s.addJitter()
				}
				if rateLimiter != nil {
					<-rateLimiter
				}
				var lastError error
				attempts := 0
				var timeoutMS int64
				result := s.scanPortWithMeasuredDial(port, detectServices, func(address string, timeout time.Duration) (net.Conn, error) {
					if attempts > 0 {
						retrySlots <- struct{}{}
						defer func() { <-retrySlots }()
						if rateLimiter != nil {
							<-rateLimiter
						}
						timeout = s.connectTimeout()
					}
					attempts++
					timeoutMS = timeout.Milliseconds()
					conn, err := primingDial(address, timeout)
					if err != nil {
						lastError = err
					}
					return conn, err
				})
				resultsChan <- portOutcome{result, lastError, attempts, timeoutMS}
			}
		}(i)
	}

	go func() {
		for _, port := range ports {
			portsChan <- port
		}
		close(portsChan)
		wg.Wait()
		close(resultsChan)
	}()

	var openPorts []ScanResult
	for outcome := range resultsChan {
		result := outcome.result
		if result.IsOpen {
			openPorts = append(openPorts, result)
			if s.OnResult != nil {
				s.OnResult(result)
			}
		}
		if outcome.lastError == nil {
			continue
		}
		kind := dialErrorKind(outcome.lastError)
		if !result.IsOpen && kind == "refused" {
			diagnostics.RefusedPorts++
			continue
		}
		if result.IsOpen {
			diagnostics.RecoveredPorts++
		} else {
			diagnostics.UnresolvedPorts++
			if kind == "timeout" {
				diagnostics.FilteredPorts++
			}
		}
		diagnostics.Issues = append(diagnostics.Issues, ConnectionIssue{
			Port: result.Port, Attempts: outcome.attempts, Kind: kind,
			Error: outcome.lastError.Error(), Recovered: result.IsOpen,
			State: connectionIssueState(kind, result.IsOpen), TimeoutMS: outcome.timeoutMS,
		})
	}

	sort.Slice(openPorts, func(i, j int) bool {
		return openPorts[i].Port < openPorts[j].Port
	})

	sort.Slice(diagnostics.Issues, func(i, j int) bool { return diagnostics.Issues[i].Port < diagnostics.Issues[j].Port })
	return dedupeOpenResults(openPorts), diagnostics
}

// scanPortWithDial scans one port and preserves the successful connection for detection.
func (s *Scanner) scanPortWithDial(port int, detectServices bool, dial tcpDialFunc) ScanResult {
	return s.scanPortWithMeasuredDial(port, detectServices, func(address string, timeout time.Duration) (net.Conn, error) {
		started := time.Now()
		conn, err := dial(address, timeout)
		s.recordDialOutcome(err, time.Since(started))
		return conn, err
	})
}

// The supplied dial records network timing after any pacing or retry-slot wait.
func (s *Scanner) scanPortWithMeasuredDial(port int, detectServices bool, dial tcpDialFunc) ScanResult {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	start := time.Now()

	var (
		conn net.Conn
		err  error
	)

	for attempt := 0; attempt <= s.Retries; attempt++ {
		s.AttemptLimiter.Wait()
		conn, err = dial(address, s.connectTimeout())
		if err == nil {
			break
		}
		if !isRetryableDialError(err) {
			break
		}
		if attempt < s.Retries && !s.GhostMode {
			time.Sleep(s.retryBackoff(attempt))
		}
	}

	if err != nil {
		latency := time.Since(start)
		return ScanResult{
			Port:      port,
			IsOpen:    false,
			Latency:   latency,
			LatencyMs: latency.Milliseconds(),
		}
	}
	defer func() { _ = conn.Close() }()

	latency := time.Since(start)
	latencyMs := latency.Milliseconds()
	if latencyMs == 0 {
		latencyMs = 1
	}
	result := ScanResult{
		Port:      port,
		IsOpen:    true,
		Latency:   latency,
		LatencyMs: latencyMs,
	}

	if !detectServices {
		result.ServiceName = s.PortManager.GetServiceName(port, "")
		if result.ServiceName != "" {
			result.Confidence = "low"
			result.Evidence = "port map"
		}
		return result
	}

	s.grabBanner(conn, port, &result)
	return result
}

// Only observed TCP responses can raise the adaptive ceiling substantially;
// silence alone gets at most 100 ms of headroom, not escalating timeouts.
func (s *Scanner) connectTimeout() time.Duration {
	if !s.AdaptiveTimeout {
		return s.Timeout
	}
	s.adaptiveMu.Lock()
	rtt, variation, streak := s.ewmaLatency, s.latencyVariation, s.failureStreak
	s.adaptiveMu.Unlock()
	timeout := max(s.Timeout, s.MinAdaptiveTimeout, rtt+4*variation+100*time.Millisecond)
	timeout += time.Duration(min(streak, 2)) * 50 * time.Millisecond
	return min(timeout, s.MaxAdaptiveTimeout)
}

func (s *Scanner) currentTimeout() time.Duration {
	base := s.Timeout
	if !s.AdaptiveTimeout {
		return base
	}

	s.adaptiveMu.Lock()
	ewma := s.ewmaLatency
	streak := s.failureStreak
	s.adaptiveMu.Unlock()

	timeout := base
	if ewma > 0 {
		timeout = ewma*3 + 100*time.Millisecond
	}
	if timeout < s.MinAdaptiveTimeout {
		timeout = s.MinAdaptiveTimeout
	}
	if streak > 0 {
		if streak > 6 {
			streak = 6
		}
		timeout += time.Duration(streak) * 50 * time.Millisecond
	}
	if timeout > s.MaxAdaptiveTimeout {
		timeout = s.MaxAdaptiveTimeout
	}
	return timeout
}

func (s *Scanner) ioTimeout(min time.Duration) time.Duration {
	timeout := s.currentTimeout()
	if timeout < min {
		return min
	}
	return timeout
}

func (s *Scanner) boundedServiceTimeout(min, max time.Duration) time.Duration {
	timeout := s.ioTimeout(min)
	if max > 0 && timeout > max {
		return max
	}
	return timeout
}

func (s *Scanner) recordDialOutcome(dialErr error, latency time.Duration) {
	s.adaptiveMu.Lock()
	defer s.adaptiveMu.Unlock()

	if dialErr == nil {
		s.successCount++
		s.failureStreak = 0
	} else {
		s.failureCount++
	}

	// Refusals are TCP responses with useful timing, not censored timeout samples.
	if dialErr == nil || dialErrorKind(dialErr) == "refused" {
		if s.ewmaLatency == 0 {
			s.ewmaLatency = latency
			s.latencyVariation = latency / 2
		} else {
			delta := s.ewmaLatency - latency
			if delta < 0 {
				delta = -delta
			}
			s.latencyVariation = (s.latencyVariation*3 + delta) / 4
			s.ewmaLatency = (s.ewmaLatency*3 + latency) / 4
		}
		if s.failureStreak > 0 {
			s.failureStreak--
		}
		return
	}
	if isDialTimeoutError(dialErr) {
		s.failureStreak++
		return
	}
	if s.failureStreak > 0 {
		s.failureStreak--
	}
}

func isDialTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	return errors.Is(err, syscall.ETIMEDOUT)
}

func isRetryableDialError(err error) bool {
	switch dialErrorKind(err) {
	case "timeout", "unreachable", "reset", "local_resource":
		return true
	default:
		return false
	}
}

func dedupeOpenResults(results []ScanResult) []ScanResult {
	if len(results) < 2 {
		return results
	}

	seen := make(map[int]ScanResult, len(results))
	for _, r := range results {
		prev, ok := seen[r.Port]
		if !ok {
			seen[r.Port] = r
			continue
		}
		seen[r.Port] = mergeOpenResult(prev, r)
	}

	out := make([]ScanResult, 0, len(seen))
	for _, r := range seen {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func mergeOpenResult(a, b ScanResult) ScanResult {
	out := a
	// An identification and its supporting evidence must come from one observation.
	if preferResultIdentification(a, b) {
		out.ServiceName = b.ServiceName
		out.Version = b.Version
		out.Confidence = b.Confidence
		out.Evidence = b.Evidence
		out.HTTPRedirect = b.HTTPRedirect
		out.DetectionPath = b.DetectionPath
		if b.Hostname != "" {
			out.Hostname = b.Hostname
		}
	}
	// Do not erase a complete handshake with a TLS-only flag or partial metadata.
	if b.TLS && (!a.TLS || (b.TLSVersion != "" && b.TLSCipher != "") || (a.TLSVersion == "" && b.TLSVersion != "")) {
		out.TLS = true
		out.TLSVersion = b.TLSVersion
		out.TLSCipher = b.TLSCipher
		out.TLSALPN = b.TLSALPN
		out.TLSServerName = b.TLSServerName
		out.TLSIssuer = b.TLSIssuer
	}
	if b.LatencyMs > 0 {
		out.Latency = b.Latency
		out.LatencyMs = b.LatencyMs
	}
	return out
}

func preferResultIdentification(a, b ScanResult) bool {
	if b.ServiceName == "" {
		return false
	}
	if a.ServiceName == "" {
		return true
	}
	quality := func(r ScanResult) [5]int {
		var confidence int
		switch r.Confidence {
		case "high":
			confidence = 3
		case "medium":
			confidence = 2
		case "low":
			confidence = 1
		}
		present := func(ok bool) int {
			if ok {
				return 1
			}
			return 0
		}
		return [5]int{confidence, present(r.ServiceName != "unknown"), present(r.Version != ""), present(r.Evidence != ""), present(r.DetectionPath != "")}
	}
	qa, qb := quality(a), quality(b)
	for i := range qa {
		if qa[i] != qb[i] {
			return qb[i] > qa[i]
		}
	}
	return false
}

func (s *Scanner) retryBackoff(attempt int) time.Duration {
	if attempt < 0 {
		return s.BackoffBase
	}

	delay := s.BackoffBase
	for i := 0; i < attempt; i++ {
		delay *= 2
		if delay >= s.BackoffMax {
			delay = s.BackoffMax
			break
		}
	}

	// Add 0-50% jitter to reduce synchronized retry storms.
	jitterMax := int(delay / 2)
	if jitterMax < 1 {
		jitterMax = 1
	}
	jitter := time.Duration(rand.IntN(jitterMax)) * time.Nanosecond
	return delay + jitter
}

// addJitter adds random delay to make scanning less detectable
func (s *Scanner) addJitter() {
	minDelay := 220 * time.Millisecond
	maxDelay := 900 * time.Millisecond
	delayMs := rand.Float64() * float64(maxDelay-minDelay) / float64(time.Millisecond)
	delay := time.Duration(delayMs) * time.Millisecond
	time.Sleep(minDelay + delay)
}

// grabBanner attempts to grab the service banner
func (s *Scanner) grabBanner(conn net.Conn, port int, result *ScanResult) {
	var banner string
	defer func() {
		result.HTTPRedirect = httpRedirectHint(banner)
		if result.HTTPRedirect != "" {
			result.Evidence = httpBannerEvidence(banner)
		}
		path := result.DetectionPath
		if banner != "" && (strings.HasPrefix(path, "banner-parser") || strings.HasPrefix(path, "deep-version") || path == "active-probe" || path == "portmap-fallback" || path == "open-port-fallback") {
			if _, incomplete := observedBannerText(banner); incomplete {
				result.Confidence = "low"
				result.Version = ""
				result.Evidence += "; incomplete or malformed response; product/version withheld"
			}
		}
	}()
	if s.CaptureUnknown {
		defer func() {
			if result.Confidence == "low" && (result.DetectionPath == "portmap-fallback" || result.DetectionPath == "open-port-fallback") {
				result.Evidence = s.captureUnknownResponse(result.Evidence, []byte(banner))
			}
		}()
	}
	deepProbeUsed := false
	deepProbeAttempted := false
	mappedService := s.PortManager.GetServiceName(port, "")
	mappedFTP := normalizeVersionProbeService(mappedService) == "ftp"
	// The bounded mobile path prioritizes server-first greetings on unknown
	// ports before spending its budget on speculative RPC connections.
	if s.probeContext != nil && mappedService == "" {
		banner = s.tryPassiveBanner(conn)
		if service, version := parseObservedBanner(banner); service != "" {
			result.ServiceName = service
			result.Version = version
			result.Confidence = bannerIdentificationConfidence(banner, version)
			result.Evidence = evidenceFromBanner(banner)
			result.Hostname = hostnameFromEvidence(result.Evidence)
			result.DetectionPath = "banner-parser"
			return
		}
	}

	if !s.GhostMode && port == 3306 {
		if version, evidence := detectMySQLGreetingFromConn(conn, s.boundedServiceTimeout(1200*time.Millisecond, 2500*time.Millisecond)); version != "" {
			result.ServiceName = "mysql"
			result.Version = version
			result.Confidence = bannerConfidence(version)
			result.Evidence = evidence
			result.DetectionPath = "protocol-fingerprint"
			return
		}
		result.ServiceName = "mysql"
		result.Version = "MySQL service (no handshake)"
		result.Confidence = "low"
		result.Evidence = "port open; no mysql handshake"
		result.DetectionPath = "mysql-portmap"
		return
	}
	if !s.GhostMode && port == 33060 {
		result.ServiceName = "mysqlx"
		result.Version = "MySQL X Protocol service"
		result.Confidence = "low"
		result.Evidence = "port map"
		result.DetectionPath = "portmap"
		return
	}

	if !s.GhostMode {
		if service, ver, confidence, evidence, path, ok := s.tryProtocolFingerprint(port); ok {
			result.ServiceName = service
			result.Version = ver
			result.Confidence = confidence
			result.Evidence = evidence
			result.Hostname = hostnameFromEvidence(evidence)
			result.DetectionPath = path
			return
		}
	}

	// For HTTP ports, send active request first
	if shouldParseAsHTTP(port) && !s.GhostMode {
		var fp *tlsFingerprint
		banner, fp = s.grabHTTPBannerWithTLS(port)
		if fp != nil {
			result.TLS = true
			result.TLSVersion = fp.Version
			result.TLSCipher = fp.Cipher
			result.TLSALPN = fp.ALPN
			result.TLSServerName = fp.SNI
			result.TLSIssuer = fp.Issuer
		}
	}

	if banner == "" && !s.GhostMode && s.DeepVersion && mappedFTP {
		deepProbeAttempted = true
		banner = s.probeTextServiceOnConn(conn, "\r\n\r\n")
		deepProbeUsed = banner != ""
	}

	// If no banner yet, try passive read
	if banner == "" && (!s.DeepVersion || !mappedFTP) {
		banner = s.tryPassiveBanner(conn)
	}

	if banner == "" && !s.GhostMode {
		if connectedBanner, attempted := s.tryConnectedTextProbe(conn, port); attempted {
			banner = connectedBanner
			if banner == "" {
				result.ServiceName = s.PortManager.GetServiceName(port, "")
				if result.ServiceName != "" {
					result.Version = noGreetingVersionForPort(port)
					result.Confidence = "low"
					result.Evidence = noGreetingEvidenceForPort(port)
					result.DetectionPath = "connected-probe"
				}
				if !s.DeepVersion || normalizeVersionProbeService(result.ServiceName) != "ftp" {
					return
				}
			}
		}
	}

	// Deep version mode tries focused, bounded probes before the default fallback path.
	if banner == "" && !s.GhostMode && s.DeepVersion && !deepProbeAttempted {
		deepProbeAttempted = true
		banner = s.tryDeepVersionProbe(port, s.PortManager.GetServiceName(port, ""))
		deepProbeUsed = banner != ""
	}
	// If still no banner, use active probes only outside ghost mode.
	if banner == "" && !s.GhostMode && (!deepProbeAttempted || !mappedFTP) {
		banner = s.tryServiceProbe(port)
	}
	if banner == "" && !s.GhostMode && s.PortManager.GetServiceName(port, "") == "" {
		banner = s.tryGenericServiceProbes(port)
	}
	if banner == "" && !s.GhostMode && s.Exhaustive && s.PortManager.GetServiceName(port, "") == "" {
		if fp, ok := s.detectTLSFingerprintWithTimeout(port, 450*time.Millisecond, 900*time.Millisecond); ok {
			result.TLS = true
			result.TLSVersion = fp.Version
			result.TLSCipher = fp.Cipher
			result.TLSALPN = fp.ALPN
			result.TLSServerName = fp.SNI
			result.TLSIssuer = fp.Issuer
			result.ServiceName = "tls"
			result.Version = strings.TrimSpace(strings.Join([]string{fp.Version, fp.Cipher}, " "))
			result.Confidence = "high"
			result.Evidence = "tls handshake on non-standard port"
			result.DetectionPath = "exhaustive-tls"
			return
		}
		banner = s.tryExhaustiveServiceProbes(port)
	}

	// Special handling for SMB/NetBIOS session service.
	if banner == "" && (port == 139 || port == 445) && !s.GhostMode {
		smbInfo, method := s.detectSMBVersion(port)
		if smbInfo != "" {
			result.ServiceName = s.PortManager.GetServiceName(port, "")
			if result.ServiceName == "" {
				result.ServiceName = "microsoft-ds"
			}
			result.Version = smbInfo
			result.Confidence = "high"
			result.Evidence = method
			if method != "raw smb negotiate" {
				result.Confidence = "low"
			} else {
				result.Evidence = "SMB NEGOTIATE response; selected " + smbInfo + "; product/OS not established"
			}
			result.DetectionPath = "smb-specialized"
			return
		}
	}

	// If we still have no banner, use default service name
	if banner == "" {
		mappedService := s.PortManager.GetServiceName(port, "")
		if result.TLS {
			result.ServiceName = "tls"
			result.Version = strings.TrimSpace(result.TLSVersion + " " + result.TLSCipher)
			result.Confidence = "high"
			result.Evidence = "tls handshake; no application banner"
			result.DetectionPath = "tls-fingerprint"
			return
		}
		if !s.GhostMode && shouldAttemptTLSFingerprint(port, mappedService) {
			if fp, ok := s.detectTLSFingerprint(port); ok {
				result.TLS = true
				result.TLSVersion = fp.Version
				result.TLSCipher = fp.Cipher
				result.TLSALPN = fp.ALPN
				result.TLSServerName = fp.SNI
				result.TLSIssuer = fp.Issuer
				result.ServiceName = inferTLServiceByPort(port, mappedService)
				result.Version = strings.TrimSpace(strings.Join([]string{fp.Version, fp.Cipher}, " "))
				if result.ServiceName == "winrm" && result.Version == "" {
					result.Version = "Microsoft WinRM over TLS"
				}
				result.Confidence, result.Evidence = tlsOnlyIdentification(result.ServiceName)
				result.DetectionPath = "tls-fingerprint"
				return
			}
		}
		result.ServiceName = mappedService
		if result.ServiceName == "msrpc" {
			result.Version = "Microsoft Windows RPC"
			result.Confidence = "low"
			result.Evidence = fmt.Sprintf("port map on tcp/%d; no DCE/RPC response", port)
			result.DetectionPath = "portmap+heuristic"
			return
		}
		if result.ServiceName != "" {
			if version := noGreetingVersionForPort(port); version != "" {
				result.Version = version
				result.Evidence = noGreetingEvidenceForPort(port)
			} else {
				result.Evidence = "port map"
			}
			result.Confidence = "low"
			result.DetectionPath = "portmap"
		} else {
			result.ServiceName = "unknown"
			result.Version = "TCP service (no recognizable response)"
			result.Confidence = "low"
			result.Evidence = fmt.Sprintf("tcp/%d open; no recognizable protocol response", port)
			result.DetectionPath = "open-port-fallback"
		}
		return
	}

	// Parse the banner to extract service and version
	serviceName, version := parseObservedBanner(banner)
	if !s.GhostMode && (port == 21 || serviceName == "ftp") && (serviceName == "" || (serviceName == "ftp" && isWeakFTPVersion(version))) {
		if ftpBanner := s.probeFTP(port); ftpBanner != "" {
			if ftpService, ftpVersion := parseObservedBanner(ftpBanner); ftpService == "ftp" {
				serviceName = ftpService
				if ftpVersion != "" && (version == "" || !isWeakFTPVersion(ftpVersion)) {
					version = ftpVersion
					banner = ftpBanner
				}
			}
		}
	}
	if !s.GhostMode && s.DeepVersion && serviceName != "" && shouldDeepenVersion(serviceName, version) {
		if deepBanner := s.tryDeepVersionProbe(port, serviceName); deepBanner != "" {
			if deepService, deepVersion := parseObservedBanner(deepBanner); deepService != "" && deepVersion != "" {
				deepProbeUsed = true
				serviceName = deepService
				if deepVersion != "" && (version == "" || isWeakVersion(version)) {
					version = deepVersion
					banner = deepBanner
				}
			}
		}
	}

	// Use service name from banner if found, otherwise use port mapping
	if serviceName != "" {
		result.ServiceName = serviceName
		result.Version = version
		if result.ServiceName == "http" && isLikelyHTTPProxyPort(port) {
			result.ServiceName = "http-proxy"
		}
		if (port == 5985 || port == 5986 || port == 47001) && serviceName == "http" {
			lowerBanner := strings.ToLower(banner)
			if strings.Contains(lowerBanner, "wsman") || strings.Contains(lowerBanner, "microsoft-httpapi") {
				result.ServiceName = "winrm"
				if result.Version == "" {
					result.Version = "Microsoft WinRM"
				}
			}
		}
		if version != "" {
			result.Confidence = bannerIdentificationConfidence(banner, version)
			result.Evidence = "protocol banner"
		} else {
			result.Confidence = bannerIdentificationConfidence(banner, "")
			if fallback := unparsedVersionForPort(port); fallback != "" {
				result.Version = fallback
				result.Evidence = "protocol response received but not recognized"
			} else {
				result.Evidence = "protocol banner (generic)"
			}
		}
		if s.DeepVersion || s.probeContext != nil {
			if evidence := evidenceFromBanner(banner); evidence != "" {
				result.Evidence = evidence
			}
		}
		result.DetectionPath = "banner-parser"
		if deepProbeUsed {
			if evidence := evidenceFromBanner(banner); evidence != "" {
				result.Evidence = evidence
			} else {
				result.Evidence = "deep version probe"
			}
			result.DetectionPath = "deep-version"
			if version == "" && result.Evidence == "" {
				result.Evidence = "deep version probe (generic)"
			}
		}
		if result.TLS && result.ServiceName == "http" {
			result.ServiceName = "https"
		}
		if !result.TLS && !s.GhostMode && shouldAttemptTLSFingerprint(port, result.ServiceName) {
			if fp, ok := s.detectTLSFingerprint(port); ok {
				result.TLS = true
				result.TLSVersion = fp.Version
				result.TLSCipher = fp.Cipher
				result.TLSALPN = fp.ALPN
				result.TLSServerName = fp.SNI
				result.TLSIssuer = fp.Issuer
				if result.ServiceName == "http" {
					result.ServiceName = inferTLServiceByPort(port, result.ServiceName)
				}
				if result.Version == "" {
					result.Version = strings.TrimSpace(strings.Join([]string{fp.Version, fp.Cipher}, " "))
				}
				if result.Evidence == "" {
					result.Evidence = "tls handshake"
				} else {
					result.Evidence += "+tls"
				}
				result.DetectionPath += "+tls"
			}
		}
	} else {
		if !s.GhostMode && shouldRetryMappedTextProbe(port, result.ServiceName) {
			if retryBanner := s.tryServiceProbe(port); retryBanner != "" {
				if retryService, retryVersion := parseObservedBanner(retryBanner); retryService != "" {
					banner = retryBanner
					result.ServiceName = retryService
					result.Version = retryVersion
					result.Confidence = bannerIdentificationConfidence(retryBanner, retryVersion)
					result.Evidence = "protocol probe"
					result.DetectionPath = "active-probe"
					return
				}
			}
		}
		result.ServiceName = s.PortManager.GetServiceName(port, "")
		if result.ServiceName != "" {
			if version := unparsedVersionForPort(port); version != "" {
				result.Version = version
				result.Evidence = "protocol response received but not recognized"
			} else {
				result.Evidence = "port map (unparsed banner)"
			}
			result.Confidence = "low"
			result.DetectionPath = "portmap-fallback"
		} else {
			result.ServiceName = "unknown"
			result.Version = "TCP service (no recognizable response)"
			result.Confidence = "low"
			result.Evidence = fmt.Sprintf("tcp/%d open; no recognizable protocol response", port)
			result.DetectionPath = "open-port-fallback"
		}
	}
}

func unparsedVersionForPort(port int) string {
	switch port {
	case 4848:
		return "HTTP service (unparsed response)"
	case 7676:
		return "JMS service (unparsed response)"
	case 9300:
		return "Elasticsearch transport service (version not disclosed)"
	default:
		return ""
	}
}

func isLikelyHTTPProxyPort(port int) bool {
	switch port {
	case 8080, 3128, 8000, 8008, 8888:
		return true
	default:
		return false
	}
}

func shouldRetryMappedTextProbe(port int, currentService string) bool {
	if currentService != "" {
		return false
	}
	switch port {
	case 25, 110, 143, 465, 587, 993, 995:
		return true
	default:
		return false
	}
}

func (s *Scanner) tryConnectedTextProbe(conn net.Conn, port int) (string, bool) {
	switch port {
	case 25, 587, 2525:
		return s.probeTextServiceOnConn(conn, "EHLO gomap.local\r\n"), true
	case 110:
		return s.probeTextServiceOnConn(conn, "CAPA\r\n"), true
	case 143:
		return s.probeTextServiceOnConn(conn, "a001 CAPABILITY\r\n"), true
	default:
		return "", false
	}
}

func (s *Scanner) probeTextServiceOnConn(conn net.Conn, payload string) string {
	timeout := s.boundedServiceTimeout(900*time.Millisecond, 1800*time.Millisecond)
	return exchangeTextTransaction(conn, payload, timeout)
}

func noGreetingVersionForPort(port int) string {
	switch port {
	case 21, 2121:
		return "FTP service (no greeting)"
	case 25, 465, 587, 2525:
		return "SMTP service (no greeting)"
	case 110, 995:
		return "POP3 service (no greeting)"
	case 143, 993:
		return "IMAP service (no greeting)"
	case 3389:
		return "RDP service (unconfirmed)"
	case 4848:
		return "HTTP service (no response)"
	case 7676:
		return "JMS service (no greeting)"
	case 3920:
		return "TLS service (no handshake)"
	default:
		return ""
	}
}

func noGreetingEvidenceForPort(port int) string {
	switch port {
	case 21, 2121:
		return "port open; no ftp greeting"
	case 25, 465, 587, 2525:
		return "port open; no smtp greeting"
	case 110, 995:
		return "port open; no pop3 greeting"
	case 143, 993:
		return "port open; no imap greeting"
	case 3389:
		return "RDP TCP/3389 open; no negotiation response"
	case 4848:
		return "port open; no HTTP response"
	case 7676:
		return "port open; no JMS greeting"
	case 3920:
		return "port open; no TLS handshake"
	default:
		return "port open; no greeting"
	}
}

func isWeakFTPVersion(version string) bool {
	v := strings.ToLower(strings.TrimSpace(version))
	return v == "" ||
		v == "ftp service" ||
		v == "service ready" ||
		v == "service ready for new user" ||
		v == "ftp server ready" ||
		v == "ready"
}

// tryPassiveBanner reads banner without sending any data
func (s *Scanner) tryPassiveBanner(conn net.Conn) string {
	passiveTimeout := s.currentTimeout()
	if passiveTimeout < 900*time.Millisecond {
		passiveTimeout = 900 * time.Millisecond
	}
	if err := conn.SetReadDeadline(time.Now().Add(passiveTimeout)); err != nil {
		return ""
	}
	return readTextGreeting(conn)
}

// grabHTTPBanner attempts to grab HTTP banner and all headers
func (s *Scanner) grabHTTPBanner(port int) string {
	banner, _ := s.grabHTTPBannerWithTLS(port)
	return banner
}

func (s *Scanner) grabHTTPBannerWithTLS(port int) (string, *tlsFingerprint) {
	return s.grabHTTPBannerTransport(port, shouldUseTLSForHTTP(port))
}

func (s *Scanner) grabHTTPBannerTransport(port int, useTLS bool) (string, *tlsFingerprint) {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.currentTimeout()
	if timeout < 750*time.Millisecond {
		timeout = 750 * time.Millisecond
	}

	var conn net.Conn
	var err error
	var fp *tlsFingerprint

	// Try TLS first on common HTTPS ports for realistic service/version discovery.
	if useTLS {
		tlsConn, tlsErr := s.dialTLS(address, timeout, &tls.Config{
			InsecureSkipVerify: true, // Banner grabbing only
			ServerName:         s.Host,
		})
		if tlsErr == nil {
			conn = tlsConn
			state := tlsFingerprintFromState(tlsConn.ConnectionState(), s.Host)
			fp = &state
		}
	}

	if conn == nil {
		conn, err = s.dialTCP(address, timeout)
		if err != nil {
			return "", nil
		}
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", fp
	}
	if _, err := io.WriteString(conn, s.buildHTTPRequest("GET", "/")); err != nil {
		return "", fp
	}
	data, _ := io.ReadAll(io.LimitReader(conn, 64*1024))
	return string(data), fp
}

// tryServiceProbe sends minimal protocol-specific probes to improve detection when passive banners are absent
func (s *Scanner) tryServiceProbe(port int) string {
	if shouldUseFTPProbe(port) {
		return s.probeFTP(port)
	}
	switch port {
	case 25, 465, 587, 2525:
		return s.probeMailService(port, "EHLO gomap.local\r\n", port == 465)
	case 110, 995:
		return s.probeMailService(port, "CAPA\r\n", port == 995)
	case 143, 993:
		return s.probeMailService(port, "a001 CAPABILITY\r\n", port == 993)
	case 6379:
		return s.probeTextService(port, "INFO\r\n")
	case 8009:
		return s.probeAJP(port)
	default:
		return ""
	}
}

func shouldUseFTPProbe(port int) bool {
	switch port {
	case 21, 2121:
		return true
	default:
		return false
	}
}

func shouldDeepenVersion(serviceName, version string) bool {
	if serviceName == "" {
		return false
	}
	return isWeakVersion(version)
}

func isWeakVersion(version string) bool {
	v := strings.ToLower(strings.TrimSpace(version))
	if v == "" {
		return true
	}
	switch v {
	case "service", "service ready", "ready", "unknown":
		return true
	case "ftp service", "ftp server ready", "smtp service", "pop3 service", "imap4rev1", "http":
		return true
	default:
		return false
	}
}

func (s *Scanner) probeFTP(port int) string {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.boundedServiceTimeout(1200*time.Millisecond, 4*time.Second)

	conn, err := s.dialTCP(address, timeout)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	var response strings.Builder

	if greeting := readTextGreeting(conn); greeting != "" {
		response.WriteString(greeting)
		if !textGreetingComplete([]byte(greeting)) {
			return response.String()
		}
		response.WriteByte('\n')
	}

	for _, payload := range []string{"SYST\r\n", "FEAT\r\n", "HELP\r\n"} {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write([]byte(payload)); err != nil {
			break
		}
		if reply := readTextGreeting(conn); reply != "" {
			response.WriteString(reply)
			if !textGreetingComplete([]byte(reply)) {
				break
			}
			response.WriteByte('\n')
		}
	}
	return response.String()
}

func (s *Scanner) probeMailService(port int, payload string, useTLS bool) string {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.boundedServiceTimeout(1200*time.Millisecond, 2500*time.Millisecond)

	var (
		conn net.Conn
		err  error
	)
	if useTLS {
		conn, err = s.dialTLS(address, timeout, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         s.Host,
		})
	} else {
		conn, err = s.dialTCP(address, timeout)
	}
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	var response strings.Builder

	if greeting := readTextGreeting(conn); greeting != "" {
		response.WriteString(greeting)
		if !textGreetingComplete([]byte(greeting)) {
			return response.String()
		}
		response.WriteByte('\n')
	}

	if payload != "" {
		if _, err := conn.Write([]byte(payload)); err != nil {
			return response.String()
		}
		if reply := readTextGreeting(conn); reply != "" {
			response.WriteString(reply)
			response.WriteByte('\n')
		}
	}

	return response.String()
}

func (s *Scanner) tryDeepVersionProbe(port int, serviceName string) string {
	serviceName = normalizeVersionProbeService(serviceName)
	if serviceName == "" {
		return ""
	}
	if serviceName == "ftp" {
		if response := s.probeFTPGenericLines(port); response != "" {
			return response
		}
	}
	if response := s.tryServiceProbeForService(port, serviceName); response != "" {
		return response
	}
	for _, payload := range deepVersionPayloads(serviceName) {
		if response := s.probeTextServiceWriteFirstWithTimeout(port, payload, 700*time.Millisecond, 1500*time.Millisecond); response != "" {
			if service, _ := parseObservedBanner(response); service != "" {
				return response
			}
		}
	}
	return ""
}

func (s *Scanner) probeFTPGenericLines(port int) string {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.boundedServiceTimeout(700*time.Millisecond, 1500*time.Millisecond)

	conn, err := s.dialTCP(address, timeout)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("\r\n\r\n")); err != nil {
		return ""
	}

	response, _ := io.ReadAll(io.LimitReader(conn, 4096))
	return string(response)
}

func (s *Scanner) tryServiceProbeForService(port int, serviceName string) string {
	serviceName = normalizeVersionProbeService(serviceName)
	switch serviceName {
	case "ftp":
		return s.probeFTP(port)
	case "smtp":
		return s.probeMailService(port, "EHLO gomap.local\r\n", port == 465)
	case "pop3":
		return s.probeMailService(port, "CAPA\r\n", port == 995)
	case "imap":
		return s.probeMailService(port, "a001 CAPABILITY\r\n", port == 993)
	case "redis":
		return s.probeTextService(port, "INFO\r\n")
	case "ajp13":
		return s.probeAJP(port)
	default:
		return ""
	}
}

func deepVersionPayloads(serviceName string) []string {
	serviceName = normalizeVersionProbeService(serviceName)
	switch serviceName {
	case "http", "http-proxy", "winrm":
		return []string{"HEAD / HTTP/1.0\r\n\r\n", "OPTIONS / HTTP/1.0\r\n\r\n"}
	case "ftp":
		return []string{"SYST\r\n", "FEAT\r\n"}
	case "smtp":
		return []string{"EHLO gomap.local\r\n", "HELP\r\n"}
	case "pop3":
		return []string{"CAPA\r\n"}
	case "imap":
		return []string{"a001 CAPABILITY\r\n"}
	case "redis":
		return []string{"INFO\r\n"}
	default:
		return nil
	}
}

func normalizeVersionProbeService(serviceName string) string {
	switch strings.ToLower(strings.TrimSpace(serviceName)) {
	case "smtps":
		return "smtp"
	case "pop3s":
		return "pop3"
	case "imaps":
		return "imap"
	default:
		return strings.ToLower(strings.TrimSpace(serviceName))
	}
}

func evidenceFromBanner(banner string) string {
	if evidence := httpBannerEvidence(banner); evidence != "" {
		return evidence
	}
	if payload, ok := respBulkPayload(banner); ok {
		if matches := redisInfoVersionRE.FindAllSubmatch(payload, -1); len(matches) == 1 {
			return "RESP bulk reply; redis_version:" + string(matches[0][1])
		}
	}
	if end := strings.LastIndexByte(banner, '\n'); end >= 0 {
		if service, _ := parseObservedBanner(banner); service == "irc" {
			_, evidence := ircDisclosure(banner[:end+1])
			if evidence != "" {
				return evidence
			}
		}
	}
	for _, line := range strings.Split(banner, "\n") {
		line = sanitizeVersionString(line)
		if line == "" {
			continue
		}
		return line
	}
	return ""
}

func hostnameFromEvidence(evidence string) string {
	patterns := []string{
		"cert CN=",
		"NetBIOS_Computer_Name=",
		"NetBIOS_Computer_Name: ",
		"DNS_Computer_Name=",
		"DNS_Computer_Name: ",
		"Target_Name=",
		"Target_Name: ",
	}
	for _, pattern := range patterns {
		if idx := strings.Index(evidence, pattern); idx >= 0 {
			value := evidence[idx+len(pattern):]
			value = strings.Split(value, ";")[0]
			value = strings.Split(value, ",")[0]
			value = strings.TrimSpace(value)
			value = strings.Trim(value, "[]()")
			if value != "" {
				return sanitizeVersionString(value)
			}
		}
	}
	return ""
}

// probeTextService performs a short connect/write/read interaction for text-based protocols
func (s *Scanner) probeTextService(port int, payload string) string {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.ioTimeout(750 * time.Millisecond)
	if timeout < 750*time.Millisecond {
		timeout = 750 * time.Millisecond
	}

	conn, err := s.dialTCP(address, timeout)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()

	return exchangeTextTransaction(conn, payload, timeout)
}

// tryGenericServiceProbes improves detection for services exposed on non-standard ports.
func (s *Scanner) tryGenericServiceProbes(port int) string {
	probes := []string{
		s.buildHTTPRequest("GET", "/"),
		"\r\n",
		"HELP\r\n",
	}

	for _, payload := range probes {
		if response := s.probeTextServiceWriteFirst(port, payload); response != "" {
			if service, _ := parseObservedBanner(response); service != "" {
				return response
			}
		}
	}
	return ""
}

// tryExhaustiveServiceProbes adds a small, explicit probe matrix for silent
// or relocated services. It is opt-in because each probe opens a new bounded
// connection and can add latency on hosts with many open ports.
func (s *Scanner) tryExhaustiveServiceProbes(port int) string {
	for _, payload := range exhaustiveServiceProbePayloads() {
		if response := s.probeTextServiceWriteFirstWithTimeout(port, payload, 350*time.Millisecond, 700*time.Millisecond); response != "" {
			if service, _ := parseObservedBanner(response); service != "" {
				return response
			}
		}
	}
	return ""
}

func exhaustiveServiceProbePayloads() []string {
	return []string{
		"EHLO gomap.local\r\n",
		"CAPA\r\n",
		"INFO\r\n",
		"a001 CAPABILITY\r\n",
		"NICK gomap\r\nUSER gomap 0 * :GoMap\r\n",
		"OPTIONS rtsp://gomap.local/ RTSP/1.0\r\nCSeq: 1\r\n\r\n",
		"OPTIONS sip:gomap.local SIP/2.0\r\nVia: SIP/2.0/TCP gomap.local;branch=z9hG4bK-gomap\r\n\r\n",
		"RFB 003.008\r\n",
		"version\r\n",
	}
}

func (s *Scanner) probeTextServiceWriteFirst(port int, payload string) string {
	return s.probeTextServiceWriteFirstWithTimeout(port, payload, 500*time.Millisecond, 900*time.Millisecond)
}

func (s *Scanner) probeTextServiceWriteFirstWithTimeout(port int, payload string, minTimeout, maxTimeout time.Duration) string {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.boundedServiceTimeout(minTimeout, maxTimeout)

	conn, err := s.dialTCP(address, timeout)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()

	return exchangeTextTransaction(conn, payload, timeout)
}

// tryProtocolFingerprint performs protocol-aware detection for services that often need active handshakes.
func (s *Scanner) tryProtocolFingerprint(port int) (service, version, confidence, evidence, path string, ok bool) {
	mapped := s.PortManager.GetServiceName(port, "")
	if mapped == "msrpc" || (port >= 49152 && mapped == "") {
		if evidence, detected := s.detectDCERPC(port); detected {
			return "msrpc", "DCE/RPC 5.0", "high", evidence, "protocol-fingerprint", true
		}
	}
	switch port {
	case 1099, 8686:
		if s.detectRMI(port) {
			return "java-rmi", "Java RMI (JRMP)", "high", "JRMP StreamProtocol acknowledged; PingAck", "protocol-fingerprint", true
		}
	case 6667, 6697:
		if response := s.probeTextService(port, "NICK gomap\r\nUSER gomap 0 * :GoMap\r\n"); response != "" {
			if service, version := parseObservedBanner(response); service == "irc" {
				if version == "" {
					version = "IRC service"
				}
				evidence := evidenceFromBanner(response)
				if _, incomplete := observedBannerText(response); incomplete {
					evidence += "; incomplete disclosure; product/version withheld"
				}
				return service, version, bannerIdentificationConfidence(response, version), evidence, "protocol-fingerprint", true
			}
		}
	case 53:
		if version = s.detectDNSVersionTCP(port); version != "" {
			return "domain", version, "medium", "CHAOS TXT version.bind reply; fixed query ID matched; server-declared text, not authenticated product identity", "protocol-fingerprint", true
		}
	case 111:
		if ver, detected := s.detectONCRPCProgram(port, 100000, []uint32{4, 3, 2}); detected {
			return "rpcbind", fmt.Sprintf("rpcbind v%d", ver), "high", rpcAcceptedEvidence(100000, ver, port), "protocol-fingerprint", true
		}
	case 2049:
		if ver, detected := s.detectONCRPCProgram(port, 100003, []uint32{4, 3, 2}); detected {
			return "nfs", fmt.Sprintf("NFS v%d", ver), "high", rpcAcceptedEvidence(100003, ver, port), "protocol-fingerprint", true
		}
	case 1433:
		if version, evidence := s.detectTDSPrelogin(port); version != "" {
			return "mssql", version, "medium", evidence, "protocol-fingerprint", true
		}
	case 3389:
		if version, confidence, evidence, detected := s.detectRDPInfo(port); detected {
			return "ms-wbt-server", version, confidence, evidence, "protocol-fingerprint", true
		}
	case 389:
		if s.detectLDAPBind(port, false) {
			return "ldap", "LDAP", "medium", "ldap bind response", "protocol-fingerprint", true
		}
	case 636:
		if s.detectLDAPBind(port, true) {
			return "ldaps", "LDAP over TLS", "medium", "ldap bind response (tls)", "protocol-fingerprint", true
		}
	case 5985, 5986, 47001:
		if version, evidence := s.detectWSManHTTP(port); evidence != "" {
			service := "http"
			if port == 5986 {
				service = "https"
			}
			return service, version, bannerConfidence(version), evidence, "protocol-fingerprint", true
		}
	case 8009:
		if s.detectAJP(port) {
			return "ajp13", "Apache JServ Protocol (AJP/1.3)", "high", "ajp cping/cpong", "protocol-fingerprint", true
		}
	}
	if shouldProbeDynamicONCRPC(port) {
		if service, version, ok := s.detectDynamicONCRPCService(port); ok {
			return service, version, "high", rpcAcceptedEvidence(rpcProgramForService(service), rpcVersionFromServiceVersion(service, version), port), "protocol-fingerprint", true
		}
	}
	return "", "", "", "", "", false
}

// Dynamic ONC/RPC commonly uses registered high-port ranges. Avoid probing
// every application port with an RPC call before its own protocol.
func shouldProbeDynamicONCRPC(port int) bool {
	return port >= 32768
}

type oncRPCProbe struct {
	program  uint32
	versions []uint32
	service  string
	name     string
}

func (s *Scanner) detectDynamicONCRPCService(port int) (service, version string, ok bool) {
	probes := []oncRPCProbe{
		{program: 100005, versions: []uint32{3, 2, 1}, service: "mountd", name: "mountd"},
		{program: 100021, versions: []uint32{4, 3, 1}, service: "nlockmgr", name: "NFS lock manager"},
		{program: 100024, versions: []uint32{1}, service: "status", name: "rpc.statd"},
		{program: 100003, versions: []uint32{4, 3, 2}, service: "nfs", name: "NFS"},
		{program: 100227, versions: []uint32{3, 2}, service: "nfs_acl", name: "NFS ACL"},
	}
	for _, probe := range probes {
		for _, ver := range probe.versions {
			accepted, responded := s.oncRPCNullCall(port, probe.program, ver)
			if accepted {
				return probe.service, fmt.Sprintf("%s v%d", probe.name, ver), true
			}
			if !responded {
				return "", "", false
			}
		}
	}
	return "", "", false
}

func rpcProgramForService(service string) uint32 {
	switch service {
	case "rpcbind":
		return 100000
	case "nfs":
		return 100003
	case "mountd":
		return 100005
	case "nlockmgr":
		return 100021
	case "status":
		return 100024
	case "nfs_acl":
		return 100227
	default:
		return 0
	}
}

func rpcServiceName(service string) string {
	switch service {
	case "nfs":
		return "NFS"
	case "nlockmgr":
		return "NFS lock manager"
	case "status":
		return "rpc.statd"
	case "nfs_acl":
		return "NFS ACL"
	default:
		return service
	}
}

func rpcVersionFromServiceVersion(service, version string) uint32 {
	prefix := rpcServiceName(service) + " v"
	if strings.HasPrefix(version, prefix) {
		var v uint32
		if _, err := fmt.Sscanf(strings.TrimPrefix(version, prefix), "%d", &v); err == nil {
			return v
		}
	}
	return 0
}

func rpcAcceptedEvidence(program, version uint32, port int) string {
	if version == 0 {
		return fmt.Sprintf("RPC #%d accepted on tcp/%d", program, port)
	}
	return fmt.Sprintf("RPC #%d accepted v%d on tcp/%d", program, version, port)
}

func (s *Scanner) detectONCRPCProgram(port int, program uint32, versions []uint32) (uint32, bool) {
	for _, version := range versions {
		accepted, _ := s.oncRPCNullCall(port, program, version)
		if accepted {
			return version, true
		}
	}
	return 0, false
}

func (s *Scanner) oncRPCNullCall(port int, program, version uint32) (accepted, responded bool) {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.ioTimeout(1200 * time.Millisecond)
	if timeout < 1200*time.Millisecond {
		timeout = 1200 * time.Millisecond
	}

	conn, err := s.dialTCP(address, timeout)
	if err != nil {
		return false, false
	}
	defer func() { _ = conn.Close() }()

	xid := uint32(0x676f0000) | uint32(rand.IntN(0xffff))
	call := buildONCRPCNullCall(xid, program, version)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(call); err != nil {
		return false, false
	}

	buf, err := readRPCRecord(conn)
	if err != nil {
		return false, false
	}
	return parseONCRPCReply(buf, xid)
}

func buildONCRPCNullCall(xid, program, version uint32) []byte {
	payload := make([]byte, 40)
	binary.BigEndian.PutUint32(payload[0:4], xid)
	binary.BigEndian.PutUint32(payload[4:8], 0)  // CALL
	binary.BigEndian.PutUint32(payload[8:12], 2) // RPC version
	binary.BigEndian.PutUint32(payload[12:16], program)
	binary.BigEndian.PutUint32(payload[16:20], version)
	binary.BigEndian.PutUint32(payload[20:24], 0) // NULL procedure
	binary.BigEndian.PutUint32(payload[24:28], 0) // AUTH_NULL credential
	binary.BigEndian.PutUint32(payload[28:32], 0)
	binary.BigEndian.PutUint32(payload[32:36], 0) // AUTH_NULL verifier
	binary.BigEndian.PutUint32(payload[36:40], 0)

	msg := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(msg[0:4], uint32(len(payload))|0x80000000)
	copy(msg[4:], payload)
	return msg
}

func parseONCRPCReply(data []byte, xid uint32) (accepted, valid bool) {
	if len(data) < 28 {
		return false, false
	}
	if binary.BigEndian.Uint32(data[0:4]) != uint32(len(data)-4)|0x80000000 {
		return false, false
	}
	payload := data[4:]
	if len(payload) < 24 {
		return false, false
	}
	if binary.BigEndian.Uint32(payload[0:4]) != xid {
		return false, false
	}
	if binary.BigEndian.Uint32(payload[4:8]) != 1 {
		return false, false
	}
	if binary.BigEndian.Uint32(payload[8:12]) != 0 {
		return false, true
	}

	verifierSize := binary.BigEndian.Uint32(payload[16:20])
	if uint64(verifierSize) > uint64(len(payload)-24) {
		return false, false
	}
	verifierLen := int(verifierSize)
	acceptOffset := 20 + roundUp4(verifierLen)
	if acceptOffset+4 > len(payload) {
		return false, false
	}
	status := binary.BigEndian.Uint32(payload[acceptOffset : acceptOffset+4])
	if status == 0 && acceptOffset+4 != len(payload) {
		return false, false // NULL success has no procedure result body.
	}
	return status == 0, true
}

func roundUp4(n int) int {
	if n%4 == 0 {
		return n
	}
	return n + (4 - n%4)
}

func (s *Scanner) detectAJP(port int) bool {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.ioTimeout(1200 * time.Millisecond)
	if timeout < 1200*time.Millisecond {
		timeout = 1200 * time.Millisecond
	}

	conn, err := s.dialTCP(address, timeout)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()

	// AJP13 CPING packet: 0x1234 + len=1 + payload=0x0a
	cping := []byte{0x12, 0x34, 0x00, 0x01, 0x0a}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(cping); err != nil {
		return false
	}
	return readAJPReply(conn)
}

func (s *Scanner) probeAJP(port int) string {
	if s.detectAJP(port) {
		return "AJP/1.3"
	}
	return ""
}

func (s *Scanner) detectDNSVersionTCP(port int) string {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.ioTimeout(1500 * time.Millisecond)
	if timeout < 1500*time.Millisecond {
		timeout = 1500 * time.Millisecond
	}

	conn, err := s.dialTCP(address, timeout)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()

	query := buildDNSVersionBindQuery()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return ""
	}

	buf, err := readDNSMessage(conn)
	if err != nil {
		return ""
	}
	return parseDNSVersionBindResponse(buf)
}

func buildDNSVersionBindQuery() []byte {
	payload := []byte{
		0x13, 0x37, // ID
		0x01, 0x00, // standard query, recursion desired
		0x00, 0x01, // QDCOUNT
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
		0x07, 'v', 'e', 'r', 's', 'i', 'o', 'n',
		0x04, 'b', 'i', 'n', 'd',
		0x00,
		0x00, 0x10, // TXT
		0x00, 0x03, // CH
	}
	msg := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(msg[0:2], uint16(len(payload)))
	copy(msg[2:], payload)
	return msg
}

func detectMySQLGreetingFromConn(conn net.Conn, timeout time.Duration) (string, string) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", ""
	}
	buf, err := readMySQLPacket(conn)
	if err != nil {
		return "", ""
	}
	return parseMySQLInitialPacket(buf)
}

func parseMySQLInitialPacket(packet []byte) (string, string) {
	if version := parseMySQLHandshakePacket(packet); version != "" {
		return version, "mysql handshake: " + version
	}
	if len(packet) < 8 || packet[3] != 0 || packet[4] != 0xff || mysqlPayloadLength(packet) != len(packet)-4 {
		return "", ""
	}
	message := packet[7:]
	if message[0] == '#' {
		if len(message) < 7 {
			return "", ""
		}
		message = message[6:]
	}
	text := sanitizeVersionString(string(message))
	if text == "" {
		return "", ""
	}
	return "MySQL (connection rejected)", fmt.Sprintf("MySQL ERR %d: %s", binary.LittleEndian.Uint16(packet[5:7]), text)
}

func parseMySQLHandshakePacket(packet []byte) string {
	// MySQL packet: [3-byte len][1-byte seq][protocol=0x0a][version string...]
	if len(packet) < 7 || packet[3] != 0 || packet[4] != 0x0a || mysqlPayloadLength(packet) != len(packet)-4 {
		return ""
	}

	payload := string(packet[5:])
	end := strings.IndexByte(payload, 0x00)
	if end <= 0 {
		return ""
	}
	v := payload[:end]
	if binaryTextObservation(v) || strings.ContainsAny(v, "\r\n\t") {
		return ""
	}
	if strings.Contains(strings.ToLower(v), "mariadb") {
		return "MariaDB " + sanitizeVersionString(v)
	}
	return "MySQL " + sanitizeVersionString(v)
}

func sanitizeVersionString(version string) string {
	version = strings.TrimSpace(version)
	version = strings.Trim(version, "-")
	version = strings.ReplaceAll(version, "\n", " ")
	version = strings.ReplaceAll(version, "\r", " ")
	return version
}

func (s *Scanner) detectTDSPrelogin(port int) (string, string) {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.ioTimeout(1200 * time.Millisecond)
	if timeout < 1200*time.Millisecond {
		timeout = 1200 * time.Millisecond
	}

	conn, err := s.dialTCP(address, timeout)
	if err != nil {
		return "", ""
	}
	defer func() { _ = conn.Close() }()

	return probeTDSPrelogin(conn, timeout)
}

func (s *Scanner) detectRDPInfo(port int) (version, confidence, evidence string, ok bool) {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.boundedServiceTimeout(900*time.Millisecond, 1800*time.Millisecond)

	conn, err := s.dialTCP(address, timeout)
	if err != nil {
		return "", "", "", false
	}
	defer func() { _ = conn.Close() }()
	return s.probeRDPInfo(conn, timeout)
}

func (s *Scanner) probeRDPInfo(conn net.Conn, timeout time.Duration) (version, confidence, evidence string, ok bool) {
	// TPKT + X.224 connection request with RDP Negotiation Request:
	// request SSL or CredSSP, then inspect the selected protocol.
	req := []byte{
		0x03, 0x00, 0x00, 0x13,
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x08, 0x00,
		0x03, 0x00, 0x00, 0x00,
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", "", "", false
	}
	if n, err := conn.Write(req); err != nil || n != len(req) {
		return "", "", "", false
	}

	buf, err := readRDPConfirm(conn)
	if err != nil {
		return "", "", "", false
	}
	version, confidence, evidence, ok = rdpDisclosure(buf)
	selected, selectedOK := parseRDPNegotiationProtocol(buf)
	if selectedOK && selected != 0 {
		if cn, tlsOK := s.readRDPTLSCertificateCN(conn); tlsOK {
			evidence += "; TLS handshake completed; certificate not verified"
			if cn != "" {
				evidence += "; cert CN=" + cn
			}
		} else {
			evidence += "; TLS handshake not completed"
		}
	}
	return
}

func parseRDPNegotiationProtocol(data []byte) (uint32, bool) {
	if !validRDPConfirm(data) || len(data) != 19 || data[11] != 2 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(data[15:19]), true
}

func rdpProtocolName(protocol uint32) string {
	names := make([]string, 0, 3)
	if protocol == 0 {
		return "standard RDP security"
	}
	if protocol&0x01 != 0 {
		names = append(names, "TLS")
	}
	if protocol&0x02 != 0 {
		names = append(names, "CredSSP")
	}
	if protocol&0x08 != 0 {
		names = append(names, "CredSSP Early User Auth")
	}
	if len(names) == 0 {
		return fmt.Sprintf("protocol 0x%x", protocol)
	}
	return strings.Join(names, "/")
}

func (s *Scanner) readRDPTLSCertificateCN(conn net.Conn) (string, bool) {
	tlsConn := tls.Client(conn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         s.Host,
	})
	if err := tlsConn.Handshake(); err != nil {
		return "", false
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", true
	}
	cn := state.PeerCertificates[0].Subject.CommonName
	if binaryTextObservation(cn) || strings.ContainsAny(cn, ";,=\r\n\t") {
		return "", true
	}
	return sanitizeVersionString(cn), true
}

func (s *Scanner) detectLDAPBind(port int, useTLS bool) bool {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.ioTimeout(1200 * time.Millisecond)
	if timeout < 1200*time.Millisecond {
		timeout = 1200 * time.Millisecond
	}

	var (
		conn net.Conn
		err  error
	)

	if useTLS {
		conn, err = s.dialTLS(address, timeout, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         s.Host,
		})
	} else {
		conn, err = s.dialTCP(address, timeout)
	}
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()

	return probeLDAPBind(conn, timeout)
}

func (s *Scanner) detectWSManHTTP(port int) (string, string) {
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))
	timeout := s.ioTimeout(1500 * time.Millisecond)
	if timeout < 1500*time.Millisecond {
		timeout = 1500 * time.Millisecond
	}

	var (
		conn net.Conn
		err  error
	)
	if port == 5986 {
		conn, err = s.dialTLS(address, timeout, &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         s.Host,
		})
	} else {
		conn, err = s.dialTCP(address, timeout)
	}
	if err != nil {
		return "", ""
	}
	defer func() { _ = conn.Close() }()

	return probeWSManHTTP(conn, s.buildHTTPRequest("OPTIONS", "/wsman"), timeout)
}

// detectSMBVersion attempts to detect SMB version through multiple methods
func (s *Scanner) detectSMBVersion(port int) (string, string) {
	if port == 139 {
		return "NetBIOS session service (unconfirmed)", "port map on tcp/139; no SMB session established"
	}
	address := net.JoinHostPort(s.Host, fmt.Sprintf("%d", port))

	if rawSMB := s.attemptRawSMBDetection(address); rawSMB != "" {
		return rawSMB, "raw smb negotiate"
	}

	return "SMB service", "SMB negotiate attempted; no dialect returned"
}

func shouldUseTLSForHTTP(port int) bool {
	switch port {
	case 3920, 443, 4848, 5986, 6443, 7443, 8181, 8443, 9443:
		return true
	default:
		return false
	}
}

// attemptRawSMBDetection tries to detect SMB by reading raw response
func (s *Scanner) attemptRawSMBDetection(address string) string {
	conn, err := s.dialTCP(address, s.Timeout)
	if err != nil {
		return ""
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(s.Timeout)); err != nil {
		return ""
	}
	request := buildSMBNegotiate()
	if n, err := conn.Write(request); err != nil || n != len(request) {
		return ""
	}
	frame, err := readSMBMessage(conn)
	if err != nil {
		return ""
	}
	if len(frame) < 8 || string(frame[4:8]) != "\xfeSMB" {
		return "" // This request offers SMB2/3 only, not legacy SMB1.
	}
	return s.analyzeSMBResponse(frame[4:])
}

func buildSMBNegotiate() []byte {
	// SMB 3.1.1 requires negotiate contexts; offer only dialects supported by this probe.
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	packet := make([]byte, 4+64+36+2*len(dialects))
	binary.BigEndian.PutUint32(packet, uint32(len(packet)-4))
	copy(packet[4:], "\xfeSMB")
	binary.LittleEndian.PutUint16(packet[8:], 64)
	binary.LittleEndian.PutUint16(packet[18:], 1) // Credit request.
	body := packet[68:]
	binary.LittleEndian.PutUint16(body, 36)
	binary.LittleEndian.PutUint16(body[2:], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:], 1) // Signing enabled.
	_, _ = cryptorand.Read(body[12:28])
	for i, dialect := range dialects {
		binary.LittleEndian.PutUint16(body[36+2*i:], dialect)
	}
	return packet
}

// analyzeSMBResponse validates the protocol before interpreting a negotiated dialect.
func (s *Scanner) analyzeSMBResponse(data []byte) string {
	if len(data) < 4 {
		return ""
	}

	// Check for SMB2/3 signature (0xFE + "SMB")
	b0 := data[0]
	b1 := data[1]
	b2 := data[2]
	b3 := data[3]

	if b0 == 0xFE && b1 == 0x53 && b2 == 0x4D && b3 == 0x42 {
		return s.extractSMB2Dialect(data)
	}

	// Check for SMB1 signature (0xFF + "SMB")
	if b0 == 0xFF && b1 == 0x53 && b2 == 0x4D && b3 == 0x42 && len(data) >= 35 &&
		data[4] == 0x72 && data[9]&0x80 != 0 && binary.LittleEndian.Uint32(data[5:9]) == 0 {
		return "SMB 1.0 (legacy)"
	}

	return ""
}

// extractSMB2Dialect detects specific SMB2/3 dialect
func (s *Scanner) extractSMB2Dialect(data []byte) string {
	if len(data) < 128 || string(data[:4]) != "\xfeSMB" || binary.LittleEndian.Uint16(data[4:6]) != 64 ||
		binary.LittleEndian.Uint32(data[8:12]) != 0 || binary.LittleEndian.Uint16(data[12:14]) != 0 ||
		binary.LittleEndian.Uint32(data[16:20])&1 == 0 || binary.LittleEndian.Uint32(data[20:24]) != 0 ||
		binary.LittleEndian.Uint64(data[24:32]) != 0 || binary.LittleEndian.Uint64(data[40:48]) != 0 ||
		binary.LittleEndian.Uint16(data[64:66]) != 65 {
		return ""
	}
	securityOffset := int(binary.LittleEndian.Uint16(data[120:122]))
	securityLength := int(binary.LittleEndian.Uint16(data[122:124]))
	if securityLength > 0 && (securityOffset < 128 || securityOffset > len(data) || securityLength > len(data)-securityOffset) {
		return ""
	}

	// DialectRevision follows the 64-byte SMB2 header and four response body bytes.
	dialectRevision := binary.LittleEndian.Uint16(data[68:70])

	switch dialectRevision {
	case 0x0202:
		return "SMB 2.0.2"
	case 0x0210:
		return "SMB 2.1"
	case 0x0300:
		return "SMB 3.0"
	case 0x0302:
		return "SMB 3.0.2"
	}
	return ""
}

func (s *Scanner) buildHTTPRequest(method, path string) string {
	headers := []string{
		fmt.Sprintf("%s %s HTTP/1.1", method, path),
		"Host: " + s.Host,
		"Connection: close",
		"Accept: */*",
		"User-Agent: " + s.httpUserAgent(),
	}
	if spoofIP := s.randomHeaderIP(); spoofIP != "" {
		headers = append(headers, "X-Forwarded-For: "+spoofIP, "X-Real-IP: "+spoofIP)
	}
	return strings.Join(headers, "\r\n") + "\r\n\r\n"
}

func (s *Scanner) httpUserAgent() string {
	if !s.RandomAgent {
		return "gomap/2.x"
	}
	agents := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
		"Mozilla/5.0 (X11; Linux x86_64; rv:134.0) Gecko/20100101 Firefox/134.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
		"curl/8.10.1",
		"Wget/1.24.5",
	}
	return agents[rand.IntN(len(agents))]
}

func (s *Scanner) randomHeaderIP() string {
	if !s.RandomIP || !s.targetPrefix.IsValid() || !s.targetPrefix.Addr().Is4() {
		return ""
	}
	p := s.targetPrefix.Masked()
	addr := p.Addr()
	prefixBits := p.Bits()
	if prefixBits >= 31 {
		return ""
	}
	base := ip4ToUint(addr)
	hostBits := 32 - prefixBits
	hostCount := uint32(1) << hostBits
	if hostCount <= 2 {
		return ""
	}
	hostOffset := uint32(rand.IntN(int(hostCount-2))) + 1
	ip := uintToIP4(base + hostOffset)
	return ip.String()
}

func parseTargetPrefix(cidr, host string) netip.Prefix {
	if cidr != "" {
		if p, err := netip.ParsePrefix(cidr); err == nil {
			return p.Masked()
		}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() {
		return netip.Prefix{}
	}
	// Fallback approximation when scanning a single host.
	return netip.PrefixFrom(ip, 24).Masked()
}

func ip4ToUint(ip netip.Addr) uint32 {
	b := ip.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func uintToIP4(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
