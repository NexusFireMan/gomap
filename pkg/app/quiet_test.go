package app

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestQuietKeepsResultsWithoutProgressOrSummaries(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	for _, mode := range []struct {
		name           string
		stream, mobile bool
	}{
		{"desktop", false, false}, {"desktop-stream", true, false},
		{"mobile", false, true}, {"mobile-stream", true, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = reader.Close() }()
			original := os.Stdout
			os.Stdout = writer
			defer func() { os.Stdout = original }()
			path := filepath.Join(t.TempDir(), "quiet.txt")
			scanErr := ExecuteScan(ScanRequest{Target: "127.0.0.1", PortsFlag: port, Format: "text", Quiet: true, Stream: mode.stream, Mobile: mode.mobile, OutputPath: path})
			_ = writer.Close()
			os.Stdout = original
			progress, readErr := io.ReadAll(reader)
			if scanErr != nil || readErr != nil || len(progress) != 0 {
				t.Fatalf("err=%v read=%v progress=%q", scanErr, readErr, progress)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(data), port) || !strings.Contains(string(data), "open") {
				t.Fatalf("quiet lost results: %q", data)
			}
			for _, forbidden := range []string{"Exposure", "Coverage", "Performance", "Completed scan", "Scan finished"} {
				if strings.Contains(string(data), forbidden) {
					t.Fatalf("quiet includes %s: %q", forbidden, data)
				}
			}
		})
	}
	path := filepath.Join(t.TempDir(), "quiet.json")
	if err := ExecuteScan(ScanRequest{Target: "127.0.0.1", PortsFlag: port, Format: "json", Quiet: true, OutputPath: path}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(data, &report); err != nil || report["metrics"] == nil || report["hosts"] == nil {
		t.Fatalf("quiet altered structured report: %s (%v)", data, err)
	}
}
