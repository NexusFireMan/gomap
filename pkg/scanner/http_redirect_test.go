package scanner

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHTTPRedirectHint(t *testing.T) {
	for _, tt := range []struct{ name, response, want string }{
		{"absolute", "HTTP/1.1 301 Moved Permanently\r\nServer: nginx\r\nLocation: http://web.fixture.invalid/\r\n\r\n", "HTTP 301 -> http://web.fixture.invalid/ (redirect host: web.fixture.invalid; possible vhost)"},
		{"relative", "HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n", "HTTP 302 -> /login"},
		{"protocol relative", "HTTP/1.1 307 Temporary Redirect\r\nLocation: //web.fixture.invalid/path\r\n\r\n", "HTTP 307 -> //web.fixture.invalid/path (redirect host: web.fixture.invalid; possible vhost)"},
		{"credentials", "HTTP/1.1 308 Redirect\r\nLocation: https://user:secret@web.fixture.invalid/\r\n\r\n", "HTTP 308 -> https://web.fixture.invalid/ (redirect host: web.fixture.invalid; possible vhost)"},
		{"not redirect", "HTTP/1.1 200 OK\r\nLocation: /login\r\n\r\n", ""},
		{"missing", "HTTP/1.1 301 Redirect\r\nServer: nginx\r\n\r\n", ""},
		{"truncated", "HTTP/1.1 301 Redirect\r\nLocation: http://web.fixture.invalid/\r\n", ""},
		{"duplicate", "HTTP/1.1 301 Redirect\r\nLocation: /one\r\nLocation: /two\r\n\r\n", ""},
		{"body forgery", "HTTP/1.1 301 Redirect\r\n\r\nLocation: http://forged.invalid/", ""},
		{"unsafe scheme", "HTTP/1.1 301 Redirect\r\nLocation: javascript:alert(1)\r\n\r\n", ""},
		{"invalid URL", "HTTP/1.1 301 Redirect\r\nLocation: http://host/%zz\r\n\r\n", ""},
		{"oversized", "HTTP/1.1 301 Redirect\r\nLocation: /" + strings.Repeat("a", 1024) + "\r\n\r\n", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := httpRedirectHint(tt.response); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBannerKeepsRedirectWithoutDeepVersion(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	defer func() { _ = server.Close() }()
	if err := server.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		_, err := io.WriteString(server, "HTTP/1.1 301 Moved Permanently\r\nServer: nginx\r\nLocation: http://web.fixture.invalid/\r\nContent-Length: 0\r\n\r\n")
		written <- err
	}()
	// Controlled/passive mode uses the supplied pipe, never a real network dial.
	s := NewScanner("fixture.invalid", true)
	result := ScanResult{Port: 80, IsOpen: true}
	s.grabBanner(client, 80, &result)
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if result.ServiceName != "http" || result.Version != "nginx" || !strings.Contains(result.HTTPRedirect, "web.fixture.invalid") || !strings.Contains(result.Evidence, "Location: http://web.fixture.invalid/") || result.Hostname != "" {
		t.Fatalf("redirect was lost, or mistaken for server identity: %+v", result)
	}
}

func TestMergeRedirectFollowsSelectedObservation(t *testing.T) {
	old := ScanResult{Port: 80, ServiceName: "http", Version: "old", Confidence: "low", HTTPRedirect: "HTTP 301 -> /old", Evidence: "old response"}
	next := ScanResult{Port: 80, ServiceName: "http", Version: "new", Confidence: "high", Evidence: "new response"}
	merged := mergeOpenResult(old, next)
	if merged.Version != "new" || merged.HTTPRedirect != "" || merged.Evidence != "new response" {
		t.Fatalf("redirect mixed between observations: %+v", merged)
	}
}
