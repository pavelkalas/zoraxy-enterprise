package analytic

import (
	"testing"

	"imuslab.com/zoraxy/mod/statistic"
)

func TestMergeDomainMetrics(t *testing.T) {
	merged := mergeDailySummaryExports([]*statistic.DailySummaryExport{
		{DomainMetrics: map[string]statistic.DomainMetric{"example.com": {Requests: 2, Errors: 1, DurationNanos: 20, TimedRequests: 2}}},
		{},
		{DomainMetrics: map[string]statistic.DomainMetric{"example.com": {Requests: 3, Errors: 2, DurationNanos: 30, TimedRequests: 3}}},
	})
	got := merged.DomainMetrics["example.com"]
	if got.Requests != 5 || got.Errors != 3 || got.DurationNanos != 50 || got.TimedRequests != 5 {
		t.Fatalf("incorrect merged metrics: %+v", got)
	}
}
