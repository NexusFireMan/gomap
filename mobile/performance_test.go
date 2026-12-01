package mobile

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/NexusFireMan/gomap/v2/pkg/scanner"
)

func TestSurveyPerformanceProfilesAndValidation(t *testing.T) {
	for _, want := range []surveyPerformance{
		{"balanced", 32, 100, 750, 400, 16, 4000},
		{"conservative", 16, 50, 1500, 800, 8, 4000},
		{"fast", 64, 200, 750, 400, 16, 4000},
	} {
		got, err := surveyPerformanceFor(want.Profile, 0)
		if err != nil || got != want {
			t.Fatal(got, err)
		}
		for _, timeout := range []int64{250, 2500, 5000} {
			custom, err := surveyPerformanceFor(want.Profile, timeout)
			want.TimeoutMS = timeout
			if err != nil || custom != want {
				t.Fatal(custom, want, err)
			}
		}
	}
	for _, profile := range []string{"", "FAST", "unknown"} {
		if session, err := StartSurveyWithProfile("127.0.0.1", "22", false, false, profile, 750); err == nil || session != nil {
			t.Fatal("accepted invalid profile before starting work")
		}
	}
	for _, timeout := range []int64{-1, 1, 249, 251, 5001, 10000} {
		if session, err := StartSurveyWithProfile("127.0.0.1", "22", false, false, "balanced", timeout); err == nil || session != nil {
			t.Fatal("accepted invalid timeout before starting work")
		}
	}
}

func TestSurveyPerformancePropagationAndSharedBudget(t *testing.T) {
	for _, profile := range []string{"conservative", "balanced", "fast"} {
		t.Run(profile, func(t *testing.T) {
			plan, err := planSurvey("10.0.11.0/30", "22,80", true, false)
			if err != nil {
				t.Fatal(err)
			}
			plan.performance, _ = surveyPerformanceFor(profile, 2500)
			var mu sync.Mutex
			var shared *scanner.AttemptLimiter
			_, final := readSurvey(t, startSurvey(plan, func(_ context.Context, _ string, ports []int, opts scanner.ConnectOptions, emit func(scanner.ScanResult) error) (scanner.ConnectSummary, error) {
				mu.Lock()
				if shared == nil {
					shared = opts.AttemptLimiter
				}
				if shared == nil || shared != opts.AttemptLimiter || opts.Rate != plan.performance.Rate {
					t.Error("attempt budget not shared across hosts/phases")
				}
				mu.Unlock()
				if opts.Workers == 1 {
					if opts.Timeout != time.Duration(plan.performance.DiscoveryTimeoutMS)*time.Millisecond || opts.DetectServices {
						t.Error("discovery profile not applied", opts)
					}
					return scanner.ConnectSummary{}, emit(scanner.ScanResult{Port: 443, State: "closed"})
				}
				if opts.Workers != plan.performance.Workers/2 || opts.Timeout != 2500*time.Millisecond || !opts.DetectServices {
					t.Error("port profile not applied", opts)
				}
				summary := scanner.ConnectSummary{Requested: len(ports)}
				for _, port := range ports {
					if err := emit(scanner.ScanResult{Port: port, State: "closed"}); err != nil {
						return summary, err
					}
					summary.Completed++
					summary.Closed++
				}
				return summary, nil
			}))
			if final.Error != "" || final.Settings == nil || *final.Settings != plan.performance || final.Summary.Completed != 4 {
				t.Fatal(final)
			}
		})
	}
}
