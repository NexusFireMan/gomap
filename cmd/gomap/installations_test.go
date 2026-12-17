package gomap

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func installationFixture(t testing.TB, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
		t.Fatal(err)
	}
}

func captureInstallationReport(t *testing.T, run func() error) (string, error) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "report-*")
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = f
	defer func() { os.Stdout = previous; _ = f.Close() }()
	runErr := run()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return ansiRegex.ReplaceAllString(string(data), ""), runErr
}

func TestInstallationInspectionEligibility(t *testing.T) {
	for _, state := range []string{"manual", "packaged", "unknown-owner", "bad-version", "empty-version"} {
		t.Run(state, func(t *testing.T) {
			dir := t.TempDir()
			binary := filepath.Join(dir, "gomap")
			installationFixture(t, binary, "fixture; never executed")
			var reads, queries int
			installs := inspectGomapInstallations([]string{binary, binary, dir, filepath.Join(dir, "missing"), ""}, binary, map[string]bool{binary: true},
				func(path string) (string, error) {
					reads++
					if path != binary {
						t.Fatal("unexpected candidate", path)
					}
					if state == "bad-version" {
						return "untrusted partial result", errors.New("not a version")
					}
					if state == "empty-version" {
						return "", nil
					}
					return "2.7.0", nil
				}, func(string) (string, bool, error) {
					queries++
					if state == "packaged" {
						return "gomap:amd64", true, nil
					}
					if state == "unknown-owner" {
						return "", false, errors.New("database failure")
					}
					return "", false, nil
				})
			if len(installs) != 1 || reads != 1 || queries != 1 {
				t.Fatal("non-regular/duplicate candidates were inspected", installs, reads, queries)
			}
			got := installs[0]
			if !got.Active || !got.InPath || !got.Exists || got.RemovalSupported != (state == "manual") || got.OwnershipUnknown != (state == "unknown-owner") {
				t.Fatal("incorrect eligibility", got)
			}
			if state == "bad-version" && got.Version != "" {
				t.Fatal("failed version read retained untrusted data")
			}
		})
	}
}

func TestInstallationAliasesAndRelativePATH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires optional Windows privileges")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	rel := filepath.Join("bin", "gomap")
	installationFixture(t, rel, "fixture; never executed")
	abs := filepath.Join(dir, rel)
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(abs, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", "bin")
	reads := 0
	installs := inspectGomapInstallations([]string{alias, rel, abs}, rel, pathBinarySet(),
		func(string) (string, error) { reads++; return "2.7.0", nil },
		func(string) (string, bool, error) { return "", false, nil })
	if len(installs) != 1 || reads != 1 || installs[0].Path != abs || !installs[0].InPath || !installs[0].Active {
		t.Fatal("alias deduplication/relative active path failed", installs, reads)
	}
}

func TestInstallationRemovalOutcomes(t *testing.T) {
	manual := gomapInstallation{Path: "manual", DisplayPath: "manual", RemovalSupported: true}
	packaged := gomapInstallation{Path: "package", DisplayPath: "package", PackageManaged: true, PackageName: "gomap:amd64", RemovalSupported: true}
	unknown := gomapInstallation{Path: "unknown", OwnershipUnknown: true, RemovalSupported: true}
	failed := gomapInstallation{Path: "failed", DisplayPath: "failed", RemovalSupported: true}
	for _, tc := range []struct {
		name     string
		installs []gomapInstallation
		calls    string
		fail     bool
	}{
		{"empty", nil, "", true},
		{"manual", []gomapInstallation{manual}, "manual", false},
		{"package", []gomapInstallation{packaged}, "", true},
		{"unknown", []gomapInstallation{unknown}, "", true},
		{"unsupported", []gomapInstallation{{Path: "unsupported"}}, "", true},
		{"mixed", []gomapInstallation{packaged, unknown, manual}, "manual", false},
		{"partial-failure", []gomapInstallation{manual, failed}, "manual,failed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			text, err := captureInstallationReport(t, func() error {
				return removeDetectedInstallations(tc.installs, func(path string) bool {
					calls = append(calls, path)
					return path != "failed"
				})
			})
			if (err != nil) != tc.fail || strings.Join(calls, ",") != tc.calls {
				t.Fatal("removal outcome mismatch", calls, err)
			}
			if tc.name == "partial-failure" && (!strings.Contains(text, "Removed gomap from manual") || !strings.Contains(err.Error(), "failed")) {
				t.Fatal("partial failure/success not retained", text, err)
			}
		})
	}
}

func TestInstallationDoctorReports(t *testing.T) {
	for _, tc := range []struct {
		installs []gomapInstallation
		want     string
	}{
		{nil, "No gomap installations"},
		{[]gomapInstallation{{DisplayPath: "unknown", OwnershipUnknown: true}}, "ownership check failed; automatic removal disabled"},
		{[]gomapInstallation{{DisplayPath: "active", Active: true, InPath: true, RemovalSupported: true}, {DisplayPath: "other", InPath: true, PackageManaged: true, PackageName: "gomap:amd64"}}, "Multiple gomap binaries"},
		{[]gomapInstallation{{DisplayPath: "active", Active: true, InPath: true}, {DisplayPath: "other"}}, "Additional gomap copies"},
	} {
		text, err := captureInstallationReport(t, func() error { return printDoctorReport(tc.installs) })
		if err != nil || !strings.Contains(text, tc.want) {
			t.Fatal("doctor report missing state", text, err)
		}
	}
}

func TestInstallationSafeLocalRemoval(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "gomap")
	installationFixture(t, file, "temporary fixture")
	if tryRemoveFromPath(filepath.Join(dir, "missing")) || tryRemoveFromPath(dir) {
		t.Fatal("directory/missing path accepted")
	}
	if runtime.GOOS != "windows" {
		alias := filepath.Join(dir, "alias")
		if err := os.Symlink(file, alias); err != nil {
			t.Fatal(err)
		}
		if tryRemoveFromPath(alias) {
			t.Fatal("symlink passed direct removal guard")
		}
	}
	if !tryRemoveFromPath(file) {
		t.Fatal("temporary regular file not removed")
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("fixture remains", err)
	}
}

func TestInstallationPackageOwnerParsing(t *testing.T) {
	for _, tc := range []struct{ text, want string }{
		{"gomap: /fixture/gomap\n", "gomap"},
		{"gomap:amd64: /fixture/gomap\n", "gomap:amd64"},
		{"gomap:amd64: /fixture/gomap\ngomap:arm64: /fixture/gomap\n", "gomap:amd64, gomap:arm64"},
		{"gomap: /other/gomap\n", ""}, {"gomap", ""}, {"", ""},
		{"bad\x1bname: /fixture/gomap\n", ""},
	} {
		got, ok := parsePackageOwner(tc.text, "/fixture/gomap")
		if got != tc.want || ok != (tc.want != "") {
			t.Fatal("owner parse mismatch", tc, got, ok)
		}
	}
}

func TestInstallationPackageQueryFailures(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("local command fixture uses a Unix shell")
	}
	dir := t.TempDir()
	installationFixture(t, filepath.Join(dir, "dpkg"), "#!/bin/sh\nprintf '%s' \"$GOMAP_OWNER_STDOUT\"\nprintf '%s' \"$GOMAP_OWNER_STDERR\" >&2\nexit \"$GOMAP_OWNER_EXIT\"\n")
	t.Setenv("PATH", dir)
	for _, tc := range []struct {
		out, stderr, status, owner string
		fail                       bool
	}{
		{"gomap:amd64: /fixture/gomap\n", "", "0", "gomap:amd64", false},
		{"", "dpkg-query: no path found matching pattern /fixture/gomap\n", "1", "", false},
		{"", "database is damaged", "1", "", true},
		{"gomap: /other\n", "", "0", "", true},
		{"", "", "0", "", true},
		{"", "error", "2", "", true},
	} {
		t.Setenv("GOMAP_OWNER_STDOUT", tc.out)
		t.Setenv("GOMAP_OWNER_STDERR", tc.stderr)
		t.Setenv("GOMAP_OWNER_EXIT", tc.status)
		name, managed, err := packageOwner("/fixture/gomap")
		if (err != nil) != tc.fail || name != tc.owner || managed != (tc.owner != "") {
			t.Fatal("package query outcome mismatch", tc, name, managed, err)
		}
	}
	t.Setenv("PATH", t.TempDir())
	if name, managed, err := packageOwner("/fixture/gomap"); err != nil || managed || name != "" {
		t.Fatal("absent dpkg should allow non-Debian installations", name, managed, err)
	}
}

func TestDiagnosticCommandBounds(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("local command fixture uses a Unix shell")
	}
	dir := t.TempDir()
	for _, stream := range []string{"stdout", "stderr"} {
		path := filepath.Join(dir, stream)
		redirect := ""
		if stream == "stderr" {
			redirect = " >&2"
		}
		installationFixture(t, path, "#!/bin/sh\nprintf '%s' '"+strings.Repeat("x", diagnosticOutputLimit+1)+"'"+redirect+"\n")
		out, stderr, err := runDiagnosticCommand(time.Second, path)
		if err == nil || len(out) > diagnosticOutputLimit || len(stderr) > diagnosticOutputLimit {
			t.Fatal("command output was not bounded", len(out), len(stderr), err)
		}
	}
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep unavailable for cancellation fixture")
	}
	_, _, err = runDiagnosticCommand(30*time.Millisecond, sleep, "30")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("command deadline not propagated", err)
	}
}

func TestInstallationVersionFailures(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("local command fixture uses a Unix shell")
	}
	for _, script := range []string{
		"printf 'gomap: 2.7.0\\n'; exit 1",
		"printf 'other tool version 2.7.0\\n'",
		"printf 'gomap: 2.7.0\\033]unsafe\\n'",
		"printf 'gomap: 2.7.0\\n'; printf '%s' '" + strings.Repeat("x", diagnosticOutputLimit+1) + "'",
	} {
		path := filepath.Join(t.TempDir(), "gomap")
		installationFixture(t, path, "#!/bin/sh\n"+script+"\n")
		if version, err := readBinaryVersion(path); err == nil || version != "" {
			t.Fatal("failed/unsafe version disclosure accepted", version, err)
		}
	}
}
