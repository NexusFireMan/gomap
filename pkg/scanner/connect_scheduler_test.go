package scanner

import (
	"context"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestAutomaticVerificationPreservesEvidenceAndScope(t *testing.T) {
	s := NewScanner("fixture.invalid", false)
	s.AutomaticRetries = true
	s.NumWorkers = 8
	ports := make([]int, 1000)
	for i := range ports {
		ports[i] = i + 1
	}
	var mu sync.Mutex
	calls := make(map[int]int)
	firstPass := 0
	var closes atomic.Int32
	streamed := make(map[int]int)
	s.OnResult = func(r ScanResult) { streamed[r.Port]++ }
	results, diag := s.scanPortsReportWithDial(append(ports, 22, 100), false, func(address string, timeout time.Duration) (net.Conn, error) {
		_, text, _ := net.SplitHostPort(address)
		port, _ := strconv.Atoi(text)
		mu.Lock()
		calls[port]++
		attempt := calls[port]
		if attempt == 1 {
			firstPass++
		} else if firstPass != len(ports) {
			t.Error("retry held up first-pass discovery")
		}
		mu.Unlock()
		if port%100 == 0 && (attempt == 1 || port == 1000) {
			return nil, os.ErrDeadlineExceeded
		}
		if attempt > 1 && timeout < 1500*time.Millisecond {
			t.Errorf("verification deadline too short: %s", timeout)
		}
		if port == 22 || port == 100 {
			return countedScanConn{closes: &closes}, nil
		}
		return nil, syscall.ECONNREFUSED
	})
	v := diag.Verification
	if v == nil || v.InitialTimeouts != 10 || v.Attempts != 10 || v.Refused != 8 || v.Opened != 1 || v.Unresolved != 1 || v.Stop != "completed" {
		t.Fatalf("verification=%+v", v)
	}
	if len(results) != 2 || closes.Load() != 2 || streamed[22] != 1 || streamed[100] != 1 || len(streamed) != 2 || diag.AttemptedPorts != 1000 || diag.RefusedPorts != 997 || diag.FilteredPorts != 1 || diag.UnresolvedPorts != 1 || diag.RecoveredPorts != 1 {
		t.Fatalf("lost/duplicated state: results=%v diag=%+v streamed=%v", results, diag, streamed)
	}
	for _, observation := range v.Observations {
		before := observation.Before
		if before.Kind != "timeout" || before.State != "filtered" || before.Attempts != 1 || before.Error == "" || observation.TimeoutMS < 1500 {
			t.Fatalf("lost original timeout/verification evidence: %+v", observation)
		}
	}
	for port, attempts := range calls {
		want := 1
		if port%100 == 0 {
			want = 2
		}
		if attempts != want {
			t.Fatalf("port=%d attempts=%d want=%d", port, attempts, want)
		}
	}
}

func TestAutomaticVerificationRejectsBroadSilence(t *testing.T) {
	for _, tt := range []struct {
		requested, confirmed, timeouts int
		want                           string
	}{
		{1000, 1000, 0, "no_timeouts"}, {1000, 950, 50, "completed"},
		{1000, 949, 51, "broad_silence"}, {65535, 64535, 1000, "completed"},
		{65535, 62459, 3076, "scope_limit"}, {1, 0, 1, "broad_silence"},
	} {
		if got := automaticRetryStop(tt.requested, tt.confirmed, tt.timeouts); got != tt.want {
			t.Fatalf("policy %+v: %s", tt, got)
		}
	}
	s := NewScanner("fixture.invalid", false)
	s.AutomaticRetries = true
	var calls atomic.Int32
	_, diag := s.scanPortsReportWithDial([]int{1, 2, 3}, false, func(string, time.Duration) (net.Conn, error) {
		calls.Add(1)
		return nil, os.ErrDeadlineExceeded
	})
	if calls.Load() != 3 || diag.FilteredPorts != 3 || diag.RefusedPorts != 0 || diag.Verification == nil || diag.Verification.Attempts != 0 || diag.Verification.Stop != "broad_silence" {
		t.Fatalf("silent scan expanded or fabricated closed states: calls=%d diag=%+v", calls.Load(), diag)
	}
}

func TestAutomaticWorkerPolicyHonorsLimitsAndResponses(t *testing.T) {
	for _, tt := range []struct {
		workers, ports int
		enabled        bool
		rtt            time.Duration
		err            error
		want           int
	}{
		{200, 65535, true, 100 * time.Millisecond, syscall.ECONNREFUSED, 400},
		{200, 65535, true, 100 * time.Millisecond, nil, 400},
		{200, 65535, true, time.Millisecond, nil, 200},
		{200, 1000, true, 100 * time.Millisecond, nil, 200},
		{64, 65535, true, 100 * time.Millisecond, nil, 64},
		{200, 65535, false, 100 * time.Millisecond, nil, 200},
		{200, 65535, true, time.Second, os.ErrDeadlineExceeded, 200},
		{200, 65535, true, time.Second, syscall.EHOSTUNREACH, 200},
	} {
		if got := adaptiveConnectWorkers(tt.workers, tt.ports, tt.enabled, tt.rtt, tt.err); got != tt.want {
			t.Fatalf("worker policy %+v: got %d", tt, got)
		}
	}
}

func TestRetryTimeoutRespectsFixedMaximumAndRemainingBudget(t *testing.T) {
	s := NewScanner("fixture.invalid", false)
	if s.retryConnectTimeout(time.Hour) != 1500*time.Millisecond {
		t.Fatal("retry deadline cannot accommodate a delayed response")
	}
	s.MaxAdaptiveTimeout = time.Second
	if s.retryConnectTimeout(time.Hour) != time.Second || s.retryConnectTimeout(20*time.Millisecond) != 20*time.Millisecond {
		t.Fatal("retry exceeded explicit maximum or remaining connection budget")
	}
	s.AdaptiveTimeout = false
	if s.retryConnectTimeout(time.Hour) != s.Timeout {
		t.Fatal("fixed timeout overridden")
	}
}

func TestRetryWorkerLimits(t *testing.T) {
	for _, tt := range []struct{ workers, pending, requested, want int }{
		{200, 500, 65535, 32}, {8, 500, 65535, 8}, {200, 1, 1000, 1},
		{200, 50000, 65535, 200}, {200, 50, 1000, 32},
	} {
		if got := connectRetryWorkers(tt.workers, tt.pending, tt.requested); got != tt.want {
			t.Fatalf("retry worker limit %+v: %d", tt, got)
		}
	}
}

func TestStartupAutoWorkerPoolDrainsInactiveWorkers(t *testing.T) {
	for _, workers := range []int{200, 64} {
		s := NewScanner("fixture.invalid", false)
		s.AutoWorkers, s.NumWorkers = true, workers
		ports := make([]int, 4096)
		for i := range ports {
			ports[i] = i + 1
		}
		var calls atomic.Int32
		_, diag := s.scanPortsReportWithDial(ports, false, func(string, time.Duration) (net.Conn, error) {
			calls.Add(1)
			return nil, os.ErrDeadlineExceeded
		})
		if calls.Load() != 4096 || diag.WorkerLimit != workers || diag.UnresolvedPorts != 4096 || diag.RefusedPorts != 0 {
			t.Fatalf("inactive workers lost work: calls=%d diag=%+v", calls.Load(), diag)
		}
	}
}

func TestCanceledVerificationRetainsUnattemptedOutcomes(t *testing.T) {
	s := NewScanner("fixture.invalid", false)
	s.AttemptLimiter = NewAttemptLimiter(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var pending []connectTask
	for port := 1; port <= 100; port++ {
		pending = append(pending, connectTask{port: port, attempts: 1, lastError: os.ErrDeadlineExceeded, timeoutMS: 500})
	}
	v := &TimeoutVerificationDiagnostics{}
	workers, calls, refused := 1, 0, 0
	next := s.runConnectWave(ctx, nil, pending, false, 1, nil, &workers, nil, func(string, time.Duration) (net.Conn, error) {
		calls++
		cancel()
		return nil, syscall.ECONNREFUSED
	}, false, v, func(out connectOutcome) {
		if dialErrorKind(out.task.lastError) == "refused" {
			refused++
		}
	})
	if calls != 1 || refused != 1 || len(next) != 99 || v.Attempts != 1 {
		t.Fatalf("cancellation lost evidence or spent pacing grants: calls=%d refused=%d remaining=%d verification=%+v", calls, refused, len(next), v)
	}
	for _, task := range next {
		if task.attempts != 1 || dialErrorKind(task.lastError) != "timeout" {
			t.Fatalf("unattempted port changed state: %+v", task)
		}
	}
}

func TestAutomaticVerificationBudgetIsSharedAcrossHosts(t *testing.T) {
	budget := &TimeoutRecoveryBudget{attempts: 1, remaining: time.Second}
	for host := 0; host < 2; host++ {
		s := NewScanner("fixture.invalid", false)
		s.AutomaticRetries, s.VerificationBudget = true, budget
		s.NumWorkers = 1
		ports := make([]int, 20)
		for i := range ports {
			ports[i] = i + 1
		}
		attempts := make(map[int]int)
		_, diag := s.scanPortsReportWithDial(ports, false, func(address string, _ time.Duration) (net.Conn, error) {
			_, text, _ := net.SplitHostPort(address)
			port, _ := strconv.Atoi(text)
			attempts[port]++
			if port == 20 && attempts[port] == 1 {
				return nil, os.ErrDeadlineExceeded
			}
			return nil, syscall.ECONNREFUSED
		})
		if diag.Verification == nil {
			t.Fatal("missing automatic-verification budget evidence")
		}
		if host == 0 && (diag.RefusedPorts != 20 || diag.Verification.Attempts != 1 || attempts[20] != 2) {
			t.Fatalf("first host did not spend the shared attempt: %+v", diag)
		}
		if host == 1 && (diag.RefusedPorts != 19 || diag.FilteredPorts != 1 || diag.Verification.Attempts != 0 || diag.Verification.Stop != "attempt_budget" || attempts[20] != 1) {
			t.Fatalf("second host replenished the shared budget: %+v", diag)
		}
	}
}
