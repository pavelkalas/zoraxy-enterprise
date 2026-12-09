package statistic

import (
	"testing"
	"time"
)

func TestDomainMetricsConcurrentAndRoundTrip(t *testing.T) {
	c := &Collector{DailySummary: NewDailySummary(), Option: &CollectorOption{}, incr: unboundedIncr}
	for i := 0; i < 100; i++ {
		c.RecordRequest(RequestInfo{Target: "Example.com", StatusCode: 503, DurationNanos: 1000000})
	}
	deadline := time.Now().Add(5 * time.Second)
	var exported *DailySummaryExport
	for {
		exported = c.GetExportSummary()
		if exported.DomainMetrics["example.com"].Requests == 100 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("metrics were not recorded: %+v", exported.DomainMetrics)
		}
		time.Sleep(time.Millisecond)
	}
	got := exported.DomainMetrics["example.com"]
	if got.Errors != 100 || got.TimedRequests != 100 || got.DurationNanos != 100000000 {
		t.Fatalf("wrong metrics: %+v", got)
	}
	restored := DailySummaryExportToSummary(*exported)
	if restored.DomainMetrics["example.com"] != got {
		t.Fatal("metrics changed during persistence conversion")
	}
	legacy := DailySummaryExportToSummary(DailySummaryExport{})
	if legacy.DomainMetrics == nil {
		t.Fatal("legacy summaries must initialize domain metrics")
	}
}
