package gomap

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Invoke Run only in a dedicated child because its short-circuit paths exit.
func TestCLIEntryPointHelper(t *testing.T) {
	if os.Getenv("GOMAP_CLI_ENTRY_TEST") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{"gomap"}, os.Args[i+1:]...)
			Run()
			os.Exit(90) // Help/version/error paths must exit rather than start a scan.
		}
	}
	t.Fatal("entry-point helper requires an argument separator")
}

func runCLIEntryPoint(t *testing.T, args ...string) (stdout, stderr string, status int) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, append([]string{"-test.run=^TestCLIEntryPointHelper$", "--"}, args...)...)
	command.Env = append(os.Environ(), "GOMAP_CLI_ENTRY_TEST=1")
	command.Dir = t.TempDir()
	command.WaitDelay = time.Second
	var out, diagnostics bytes.Buffer
	command.Stdout, command.Stderr = &out, &diagnostics
	err = command.Run()
	if ctx.Err() != nil {
		t.Fatalf("CLI fixture did not terminate: %v", ctx.Err())
	}
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("cannot run CLI fixture: %v", err)
		}
		status = exit.ExitCode()
	}
	return ansiRegex.ReplaceAllString(out.String(), ""), ansiRegex.ReplaceAllString(diagnostics.String(), ""), status
}

func TestCLIEntryPointExitAndStreams(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		code int
		out  string
		err  string
	}{
		{"short-help", []string{"-h"}, 0, "", "Usage:"},
		{"long-help", []string{"--help"}, 0, "", "Usage:"},
		{"short-version", []string{"-v"}, 0, "gomap:", ""},
		{"long-version", []string{"--version"}, 0, "gomap:", ""},
		{"missing-target", nil, 1, "", "Usage:"},
		{"unknown-option", []string{"--not-a-gomap-option"}, 1, "", "flag provided but not defined"},
		{"missing-value", []string{"--workers"}, 1, "", "flag -workers"},
		{"bad-boolean", []string{"--stream=not-a-bool"}, 1, "", "invalid boolean value"},
		{"validate-before-version", []string{"--version", "--format=invalid"}, 1, "", "invalid --format"},
		{"negative-workers", []string{"--version", "--workers=-1"}, 1, "", "--workers cannot be negative"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, status := runCLIEntryPoint(t, tc.args...)
			if status != tc.code {
				t.Fatalf("exit=%d want=%d; stdout=%q stderr=%q", status, tc.code, stdout, stderr)
			}
			if tc.out == "" {
				if stdout != "" {
					t.Fatalf("diagnostic path leaked stdout: %q", stdout)
				}
			} else if !strings.Contains(stdout, tc.out) || !strings.Contains(stdout, RepoURL) || !strings.Contains(stdout, ModulePath) {
				t.Fatalf("version metadata missing: %q", stdout)
			}
			if tc.err == "" && stderr != "" || tc.err != "" && !strings.Contains(stderr, tc.err) {
				t.Fatalf("stderr=%q want marker=%q", stderr, tc.err)
			}
			if strings.Contains(stdout+stderr, "Scanning ") || strings.Contains(stdout+stderr, "Host Exposure Summary") {
				t.Fatal("short-circuit command reached scan output")
			}
		})
	}
}

func TestCLIEntryPointVersionPreservesOutputFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing-report.json")
	const sentinel = "existing report must remain untouched\n"
	if err := os.WriteFile(path, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, status := runCLIEntryPoint(t, "--version", "--format=json", "--out", path)
	if status != 0 || stderr != "" || !strings.Contains(stdout, "gomap:") {
		t.Fatalf("version command failed: exit=%d stdout=%q stderr=%q", status, stdout, stderr)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != sentinel {
		t.Fatalf("version command altered report: %q %v", data, err)
	}
}
