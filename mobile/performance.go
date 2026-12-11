package mobile

import (
	"errors"

	"github.com/NexusFireMan/gomap/v2/pkg/scanner"
)

type surveyPerformance struct {
	Profile            string `json:"profile"`
	Workers            int    `json:"workers"`
	Rate               int    `json:"rate"`
	TimeoutMS          int64  `json:"timeout_ms"`
	DiscoveryTimeoutMS int64  `json:"discovery_timeout_ms"`
	DiscoveryWorkers   int    `json:"discovery_workers"`
	ServiceBudgetMS    int    `json:"service_budget_ms"`
}

func surveyPerformanceFor(profile string, timeoutMS int64) (surveyPerformance, error) {
	p := surveyPerformance{Profile: profile, Workers: 32, Rate: 100, TimeoutMS: 750, DiscoveryTimeoutMS: 400, DiscoveryWorkers: 16, ServiceBudgetMS: 4000}
	switch profile {
	case "conservative":
		p.Workers, p.Rate, p.TimeoutMS, p.DiscoveryTimeoutMS, p.DiscoveryWorkers = 16, 50, 1500, 800, 8
	case "balanced":
	case "fast":
		p.Workers, p.Rate = 64, 200
	default:
		return p, errors.New("unknown mobile performance profile")
	}
	if timeoutMS != 0 {
		if timeoutMS < 250 || timeoutMS > 5000 || timeoutMS%250 != 0 {
			return p, errors.New("connection timeout must be 250-5000 ms in steps of 250 ms")
		}
		p.TimeoutMS = timeoutMS
	}
	return p, nil
}

// StartSurveyWithProfile selects bounded mobile pacing/concurrency and an optional
// connection timeout override (zero uses the profile default). CLI settings and
// the four-second service-identification budget remain unchanged.
func StartSurveyWithProfile(target, ports string, services, discoverOnly bool, profile string, timeoutMS int64) (*Session, error) {
	performance, err := surveyPerformanceFor(profile, timeoutMS)
	if err != nil {
		return nil, err
	}
	plan, err := planSurvey(target, ports, services, discoverOnly)
	if err != nil {
		return nil, err
	}
	plan.performance = performance
	return startSurvey(plan, scanner.ScanConnectContext), nil
}
