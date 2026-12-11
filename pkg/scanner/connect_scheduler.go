package scanner

import (
	"context"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"time"
)

const (
	automaticRetryBudget         = 10 * time.Second
	automaticRetryPortLimit      = 2048
	automaticRetryWorkers        = 32
	confirmedFractionDenominator = 20
)

// NewAutomaticVerificationBudget bounds extra checks across the complete run.
func NewAutomaticVerificationBudget() *TimeoutRecoveryBudget {
	return &TimeoutRecoveryBudget{attempts: automaticRetryPortLimit, remaining: automaticRetryBudget}
}

type connectTask struct {
	port, attempts int
	lastError      error
	timeoutMS      int64
}

func (t connectTask) issue(open bool) ConnectionIssue {
	errorText := ""
	if t.lastError != nil {
		errorText = t.lastError.Error()
	}
	return ConnectionIssue{Port: t.port, Attempts: t.attempts, Kind: dialErrorKind(t.lastError),
		Error: errorText, TimeoutMS: t.timeoutMS, Recovered: open,
		State: connectionIssueState(dialErrorKind(t.lastError), open)}
}

type connectOutcome struct {
	task   connectTask
	result ScanResult
	before ConnectionIssue
}

// TimeoutVerificationDiagnostics retains primary evidence alongside later replies.
type TimeoutVerificationDiagnostics struct {
	InitialTimeouts int                          `json:"initial_timeouts"`
	Attempts        int                          `json:"attempts"`
	Refused         int                          `json:"refused"`
	Opened          int                          `json:"opened"`
	Unresolved      int                          `json:"unresolved"`
	Workers         int                          `json:"workers"`
	BudgetMS        int64                        `json:"budget_ms"`
	ElapsedMS       int64                        `json:"elapsed_ms"`
	Stop            string                       `json:"stop"`
	Observations    []TimeoutRecoveryObservation `json:"observations,omitempty"`
}

func automaticRetryStop(requested, confirmed, timeouts int) string {
	if timeouts == 0 {
		return "no_timeouts"
	}
	if timeouts*confirmedFractionDenominator > requested || confirmed*confirmedFractionDenominator < requested*(confirmedFractionDenominator-1) {
		return "broad_silence"
	}
	if timeouts > automaticRetryPortLimit {
		return "scope_limit"
	}
	return "completed"
}

func connectRetryWorkers(workers, pending, requested int) int {
	if pending*confirmedFractionDenominator <= requested {
		workers = min(workers, automaticRetryWorkers)
	}
	return max(1, min(workers, pending))
}

func adaptiveConnectWorkers(configured, ports int, enabled bool, rtt time.Duration, err error) int {
	if enabled && configured == 200 && ports >= 4096 && rtt >= 50*time.Millisecond && (err == nil || dialErrorKind(err) == "refused") {
		return min(400, ports)
	}
	return max(1, min(configured, ports))
}

func (s *Scanner) retryConnectTimeout(remaining time.Duration) time.Duration {
	timeout := s.connectTimeout()
	if s.AdaptiveTimeout {
		timeout = min(max(timeout, 1500*time.Millisecond), s.MaxAdaptiveTimeout)
	}
	return min(timeout, remaining)
}

func (s *Scanner) scanConnectRounds(ports []int, detect bool, dial tcpDialFunc) ([]ScanResult, ConnectDiagnostics) {
	ports = uniquePortsOrdered(ports)
	diag := ConnectDiagnostics{AttemptedPorts: len(ports), TimeoutMS: s.Timeout.Milliseconds()}
	if len(ports) == 0 {
		return nil, diag
	}
	if s.GhostMode {
		rand.Shuffle(len(ports), func(i, j int) { ports[i], ports[j] = ports[j], ports[i] })
	}
	workers := max(1, min(s.NumWorkers, len(ports)))
	capacity := workers
	adaptive := s.AutoWorkers && s.AdaptiveTimeout && !s.GhostMode
	if adaptive && s.NumWorkers == 200 && len(ports) >= 4096 {
		capacity = min(400, len(ports))
	}
	var ticker *time.Ticker
	var pace <-chan time.Time
	if s.Rate > 0 {
		ticker = time.NewTicker(max(time.Millisecond, time.Second/time.Duration(s.Rate)))
		defer ticker.Stop()
		pace = ticker.C
	}
	primed := make(chan struct{})
	var once sync.Once
	measuredDial := func(address string, timeout time.Duration) (net.Conn, error) {
		start := time.Now()
		if s.RecoveryBudget != nil {
			s.adaptiveMu.Lock()
			s.lastConnectStart = start
			s.adaptiveMu.Unlock()
		}
		conn, err := dial(address, timeout)
		latency := time.Since(start)
		s.recordDialOutcome(err, latency)
		once.Do(func() {
			workers = adaptiveConnectWorkers(s.NumWorkers, len(ports), adaptive, latency, err)
			close(primed)
		})
		return conn, err
	}
	var results []ScanResult
	finish := func(out connectOutcome) {
		if out.result.IsOpen {
			results = append(results, out.result)
			if s.OnResult != nil {
				s.OnResult(out.result)
			}
		}
		if out.task.lastError == nil {
			return
		}
		if !out.result.IsOpen && dialErrorKind(out.task.lastError) == "refused" {
			diag.RefusedPorts++
			return
		}
		if out.result.IsOpen {
			diag.RecoveredPorts++
		} else {
			diag.UnresolvedPorts++
			if dialErrorKind(out.task.lastError) == "timeout" {
				diag.FilteredPorts++
			}
		}
		diag.Issues = append(diag.Issues, out.task.issue(out.result.IsOpen))
	}
	// Retain only uncertain tasks, not one full ScanResult per requested port.
	run := func(ctx context.Context, tasks []connectTask, first bool, count int, verification *TimeoutVerificationDiagnostics) []connectTask {
		return s.runConnectWave(ctx, ports, tasks, first, count, primed, &workers, pace, measuredDial, detect, verification, finish)
	}
	pending := run(context.Background(), nil, true, capacity, nil)
	diag.WorkerLimit = workers
	for round := 0; round < max(0, s.Retries) && len(pending) > 0; round++ {
		if !s.GhostMode {
			time.Sleep(s.retryBackoff(round))
		}
		count := connectRetryWorkers(workers, len(pending), len(ports))
		pending = run(context.Background(), pending, false, count, nil)
	}
	if s.AutomaticRetries && s.Retries == 0 && s.AdaptiveTimeout && !s.GhostMode && !s.RandomIP && len(s.SourceIPs) == 0 && s.RecoveryBudget == nil && len(pending) > 0 {
		var timeouts []connectTask
		for _, task := range pending {
			if dialErrorKind(task.lastError) == "timeout" {
				timeouts = append(timeouts, task)
			} else {
				finish(connectOutcome{task: task, result: ScanResult{Port: task.port}})
			}
		}
		v := &TimeoutVerificationDiagnostics{InitialTimeouts: len(timeouts), Workers: min(automaticRetryWorkers, workers, len(timeouts)), BudgetMS: automaticRetryBudget.Milliseconds()}
		diag.Verification = v
		v.Stop = automaticRetryStop(len(ports), len(results)+diag.RefusedPorts, len(timeouts))
		pending = timeouts
		if v.Stop == "completed" {
			pending = s.verifyConnectTimeouts(timeouts, v, func(ctx context.Context, tasks []connectTask) []connectTask {
				return run(ctx, tasks, false, min(automaticRetryWorkers, workers), v)
			})
		} else {
			v.Workers = 0
		}
		v.Unresolved = v.InitialTimeouts - v.Refused - v.Opened
	}
	for _, task := range pending {
		finish(connectOutcome{task: task, result: ScanResult{Port: task.port}})
	}
	slices.SortFunc(results, func(a, b ScanResult) int { return a.Port - b.Port })
	slices.SortFunc(diag.Issues, func(a, b ConnectionIssue) int { return a.Port - b.Port })
	return results, diag
}

func (s *Scanner) verifyConnectTimeouts(pending []connectTask, v *TimeoutVerificationDiagnostics, run func(context.Context, []connectTask) []connectTask) []connectTask {
	budget := s.VerificationBudget
	if budget == nil {
		budget = NewAutomaticVerificationBudget()
	}
	budget.mu.Lock()
	defer budget.mu.Unlock()
	v.BudgetMS = budget.remaining.Milliseconds()
	if budget.attempts <= 0 {
		v.Stop = "attempt_budget"
		v.Workers = 0
		return pending
	}
	if budget.remaining <= 0 {
		v.Stop = "time_budget"
		v.Workers = 0
		return pending
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), budget.remaining)
	defer cancel()
	count := min(budget.attempts, len(pending))
	v.Workers = min(v.Workers, count)
	unchecked := pending[count:]
	next := run(ctx, pending[:count])
	if ctx.Err() != nil || v.Attempts < count {
		v.Stop = "time_budget"
	} else if len(unchecked) > 0 {
		v.Stop = "attempt_budget"
	}
	elapsed := time.Since(start)
	budget.attempts -= v.Attempts
	budget.remaining = max(0, budget.remaining-elapsed)
	v.ElapsedMS = elapsed.Milliseconds()
	return append(next, unchecked...)
}

func (s *Scanner) runConnectWave(ctx context.Context, ports []int, pending []connectTask, first bool, count int, primed <-chan struct{}, workers *int, pace <-chan time.Time, dial tcpDialFunc, detect bool, verification *TimeoutVerificationDiagnostics, finish func(connectOutcome)) []connectTask {
	if !first {
		count = max(1, min(count, len(pending)))
	}
	jobs := make(chan connectTask, count)
	completed := make(chan connectOutcome, count)
	remaining := make(map[int]connectTask, len(pending))
	for _, task := range pending {
		remaining[task.port] = task
	}
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if first && id != 0 {
				<-primed
				if id >= *workers {
					return
				}
			}
			for task := range jobs {
				before := ConnectionIssue{}
				if task.lastError != nil {
					before = task.issue(false)
				}
				if s.GhostMode {
					s.addJitter()
				}
				result := s.scanPortWithDialPolicy(task.port, detect, func(address string, timeout time.Duration) (net.Conn, error) {
					if pace != nil {
						select {
						case <-pace:
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					}
					if ctx.Done() == nil {
						s.AttemptLimiter.Wait()
					} else if err := s.AttemptLimiter.WaitContext(ctx); err != nil {
						return nil, err
					}
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					if !first {
						remaining := time.Duration(1<<63 - 1)
						if deadline, ok := ctx.Deadline(); ok {
							remaining = time.Until(deadline)
						}
						timeout = s.retryConnectTimeout(remaining)
						if timeout < time.Millisecond {
							return nil, context.DeadlineExceeded
						}
					}
					task.attempts++
					task.timeoutMS = timeout.Milliseconds()
					conn, err := dial(address, timeout)
					if err != nil {
						task.lastError = err
					}
					return conn, err
				}, 0, false)
				completed <- connectOutcome{task: task, result: result, before: before}
			}
		}(i)
	}
	go func() {
		defer func() { close(jobs); wg.Wait(); close(completed) }()
		if first {
			for _, port := range ports {
				jobs <- connectTask{port: port}
			}
			return
		}
		slices.SortFunc(pending, func(a, b connectTask) int { return a.port - b.port })
		for _, task := range pending {
			select {
			case jobs <- task:
			case <-ctx.Done():
				return
			}
		}
	}()
	var next []connectTask
	for out := range completed {
		delete(remaining, out.task.port)
		if verification != nil && out.task.attempts > out.before.Attempts {
			kind := dialErrorKind(out.task.lastError)
			if out.result.IsOpen {
				kind = "open"
				verification.Opened++
			} else if kind == "refused" {
				verification.Refused++
			}
			verification.Attempts++
			errorText := ""
			if !out.result.IsOpen && out.task.lastError != nil {
				errorText = out.task.lastError.Error()
			}
			verification.Observations = append(verification.Observations, TimeoutRecoveryObservation{Before: out.before, Kind: kind, Error: errorText, TimeoutMS: out.task.timeoutMS})
		}
		if !out.result.IsOpen && isRetryableDialError(out.task.lastError) {
			next = append(next, out.task)
		} else {
			finish(out)
		}
	}
	for _, task := range remaining {
		next = append(next, task)
	}
	return next
}
