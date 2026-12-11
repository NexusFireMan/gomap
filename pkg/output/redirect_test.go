package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/NexusFireMan/gomap/v2/pkg/scanner"
)

func TestRedirectVisibleWithoutDetails(t *testing.T) {
	result := scanner.ScanResult{Port: 80, IsOpen: true, ServiceName: "http", Version: "nginx", HTTPRedirect: "HTTP 301 -> http://web.fixture.invalid/\nforged"}
	for _, compact := range []bool{false, true} {
		formatter := NewOutputFormatter(true, false)
		formatter.Compact = compact
		var table, stream bytes.Buffer
		if err := formatter.WriteResults(&table, []scanner.ScanResult{result}); err != nil {
			t.Fatal(err)
		}
		if err := formatter.WriteStreamResult(&stream, "127.0.0.1", result); err != nil {
			t.Fatal(err)
		}
		for _, data := range []string{table.String(), stream.String()} {
			if !strings.Contains(data, "HTTP 301 -> http://web.fixture.invalid/") || strings.Contains(data, "\nforged") {
				t.Fatalf("missing or unsafe redirect: %q", data)
			}
		}
	}
}

func TestRedirectSurvivesJSONAndJSONL(t *testing.T) {
	result := scanner.ScanResult{Port: 80, IsOpen: true, HTTPRedirect: "HTTP 302 -> /login"}
	results := map[string][]scanner.ScanResult{"fixture.invalid": {result}}
	var document, lines bytes.Buffer
	if err := PrintJSONReport(&document, "fixture.invalid", []int{80}, []string{"fixture.invalid"}, results, true, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := PrintJSONLReport(&lines, "fixture.invalid", []string{"fixture.invalid"}, results); err != nil {
		t.Fatal(err)
	}
	var report scanReport
	if err := json.Unmarshal(document.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Hosts) != 1 || len(report.Hosts[0].Results) != 1 || report.Hosts[0].Results[0].HTTPRedirect != result.HTTPRedirect {
		t.Fatalf("missing JSON redirect: %s", document.Bytes())
	}
	var record jsonlRecord
	if err := json.Unmarshal(lines.Bytes(), &record); err != nil || record.HTTPRedirect != result.HTTPRedirect {
		t.Fatalf("missing JSONL redirect: %s (%v)", lines.Bytes(), err)
	}
}
