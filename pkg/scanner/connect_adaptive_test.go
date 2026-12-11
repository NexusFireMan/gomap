package scanner

import (
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestConnectAdaptiveUsesResponsesNotSilence(t *testing.T) {
	for _, outcome := range []error{nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}} {
		s := NewScanner("fixture.invalid", false)
		s.recordDialOutcome(outcome, 300*time.Millisecond)
		if got := s.connectTimeout(); got != time.Second {
			t.Fatalf("outcome=%v: timeout=%s, want 1s including variation", outcome, got)
		}
		rtt, variation := s.ewmaLatency, s.latencyVariation
		for range 100 {
			s.recordDialOutcome(os.ErrDeadlineExceeded, 4*time.Second)
		}
		if s.ewmaLatency != rtt || s.latencyVariation != variation || s.connectTimeout() != 1100*time.Millisecond {
			t.Fatal("silent ports distorted measured RTT or caused unbounded backoff")
		}
		s.MaxAdaptiveTimeout = 800 * time.Millisecond
		if s.connectTimeout() != s.MaxAdaptiveTimeout {
			t.Fatal("maximum timeout ignored")
		}
		s.AdaptiveTimeout = false
		if s.connectTimeout() != s.Timeout {
			t.Fatal("fixed timeout ignored")
		}
	}
}

func TestConnectAdaptiveStableVPNAndJitter(t *testing.T) {
	s := NewScanner("fixture.invalid", false)
	for range 50 {
		s.recordDialOutcome(syscall.ECONNREFUSED, 45*time.Millisecond)
	}
	if s.connectTimeout() != 500*time.Millisecond {
		t.Fatal("stable 45ms RTT should not inflate the configured floor")
	}
	s.recordDialOutcome(syscall.ECONNREFUSED, 450*time.Millisecond)
	if s.connectTimeout() <= 600*time.Millisecond {
		t.Fatal("measured jitter was still capped at configured timeout + 100ms")
	}
	for range 100 {
		s.recordDialOutcome(syscall.ECONNREFUSED, 45*time.Millisecond)
	}
	if s.connectTimeout() != 500*time.Millisecond {
		t.Fatal("adaptive timeout did not settle after transient jitter")
	}
}

func TestConnectFirstResponsePrimesAdaptiveWorkers(t *testing.T) {
	s := NewScanner("fixture.invalid", false)
	s.NumWorkers = 4
	var calls atomic.Int32
	_, diag := s.scanPortsReportWithDial([]int{1, 2, 3, 4}, false, func(_ string, timeout time.Duration) (net.Conn, error) {
		if calls.Add(1) > 1 {
			s.adaptiveMu.Lock()
			primed := s.ewmaLatency > 0
			s.adaptiveMu.Unlock()
			if !primed {
				t.Error("parallel workers started before the first timing sample")
			}
		}
		if timeout < 500*time.Millisecond || timeout > s.MaxAdaptiveTimeout {
			t.Errorf("unbounded adaptive dial: %s", timeout)
		}
		return nil, syscall.ECONNREFUSED
	})
	if diag.RefusedPorts != 4 || diag.FilteredPorts != 0 || diag.UnresolvedPorts != 0 || s.failureCount != 4 {
		t.Fatalf("refusal accounting changed: %+v failures=%d", diag, s.failureCount)
	}
}

func BenchmarkConnectRefusedPorts(b *testing.B) {
	ports := make([]int, 1000)
	for i := range ports {
		ports[i] = i + 1
	}
	for b.Loop() {
		s := NewScanner("fixture.invalid", false)
		_, diag := s.scanPortsReportWithDial(ports, false, func(string, time.Duration) (net.Conn, error) {
			return nil, syscall.ECONNREFUSED
		})
		if diag.RefusedPorts != len(ports) {
			b.Fatal("missing refusals")
		}
	}
}

func TestConnectAdaptiveNeverConvertsSilenceToClosed(t *testing.T) {
	for _, retries := range []int{0, 1} {
		s := NewScanner("fixture.invalid", false)
		s.Retries = retries
		s.BackoffBase = time.Nanosecond
		s.recordDialOutcome(syscall.ECONNREFUSED, 300*time.Millisecond)
		calls := 0
		_, diag := s.scanPortsReportWithDial([]int{443}, false, func(_ string, timeout time.Duration) (net.Conn, error) {
			calls++
			if timeout < time.Second {
				t.Errorf("measured delay ignored: %s", timeout)
			}
			if retries == 1 && calls == 2 {
				return nil, syscall.ECONNREFUSED
			}
			return nil, os.ErrDeadlineExceeded
		})
		if calls != retries+1 || diag.RefusedPorts != retries || diag.FilteredPorts != 1-retries || diag.UnresolvedPorts != 1-retries {
			t.Fatalf("retries=%d calls=%d diag=%+v", retries, calls, diag)
		}
	}
}
