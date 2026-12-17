package gomap

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type updateArchiveEntry struct {
	name, data string
	mode       os.FileMode
}

func updateArchiveFixture(t testing.TB, format string, entries ...updateArchiveEntry) []byte {
	t.Helper()
	var data bytes.Buffer
	if format == ".zip" {
		writer := zip.NewWriter(&data)
		for _, entry := range entries {
			header := &zip.FileHeader{Name: entry.name, Method: zip.Store}
			header.SetMode(entry.mode)
			file, err := writer.CreateHeader(header)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write([]byte(entry.data)); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		gz := gzip.NewWriter(&data)
		writer := tar.NewWriter(gz)
		for _, entry := range entries {
			header := &tar.Header{Name: entry.name, Mode: 0o755, Size: int64(len(entry.data)), Typeflag: tar.TypeReg}
			if entry.mode&os.ModeSymlink != 0 {
				header.Typeflag, header.Size, header.Linkname = tar.TypeSymlink, 0, "not-a-real-target"
			}
			if err := writer.WriteHeader(header); err != nil {
				t.Fatal(err)
			}
			if header.Size > 0 {
				if _, err := writer.Write([]byte(entry.data)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return data.Bytes()
}

func writeUpdateFixture(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertNoUpdateTemps(t testing.TB, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".gomap-extract-") || strings.HasPrefix(entry.Name(), ".gomap-update-") {
			t.Fatal("temporary update file leaked", entry.Name())
		}
	}
}

func TestUpdateArchiveValidation(t *testing.T) {
	for _, format := range []string{".tar.gz", ".zip"} {
		for _, tc := range []struct {
			name    string
			entries []updateArchiveEntry
			valid   bool
		}{
			{"root", []updateArchiveEntry{{"README.md", "documentation", 0o644}, {"gomap", "fixture binary", 0o755}}, true},
			{"nested", []updateArchiveEntry{{"release/gomap.exe", "fixture binary", 0o755}}, true},
			{"missing", []updateArchiveEntry{{"README.md", "documentation", 0o644}}, false},
			{"empty", []updateArchiveEntry{{"gomap", "", 0o755}}, false},
			{"link", []updateArchiveEntry{{"gomap", "target", os.ModeSymlink | 0o777}}, false},
			{"duplicate", []updateArchiveEntry{{"gomap", "one", 0o755}, {"nested/gomap", "two", 0o755}}, false},
			{"mixed-binaries", []updateArchiveEntry{{"gomap", "one", 0o755}, {"gomap.exe", "two", 0o755}}, false},
			{"parent", []updateArchiveEntry{{"../gomap", "one", 0o755}}, false},
			{"absolute", []updateArchiveEntry{{"/gomap", "one", 0o755}}, false},
		} {
			t.Run(format+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				archive, dst := filepath.Join(dir, "release"+format), filepath.Join(dir, "extracted")
				writeUpdateFixture(t, archive, updateArchiveFixture(t, format, tc.entries...))
				if !tc.valid {
					writeUpdateFixture(t, dst, []byte("previous binary"))
				}
				err := extractBinaryFromArchive(archive, dst)
				if (err == nil) != tc.valid {
					t.Fatalf("valid=%t error=%v", tc.valid, err)
				}
				got, err := os.ReadFile(dst)
				want := "previous binary"
				if tc.valid {
					want = "fixture binary"
				}
				if err != nil || string(got) != want {
					t.Fatalf("destination=%q want=%q error=%v", got, want, err)
				}
				if tc.valid && runtime.GOOS != "windows" {
					info, err := os.Stat(dst)
					if err != nil || info.Mode().Perm() != 0o755 {
						t.Fatal("extracted binary not executable", err)
					}
				}
				assertNoUpdateTemps(t, dir)
			})
		}
	}
}

func TestUpdateArchiveCorruptionAndLimits(t *testing.T) {
	for _, format := range []string{".tar.gz", ".zip"} {
		original := updateArchiveFixture(t, format, updateArchiveEntry{"gomap", "fixture binary", 0o755})
		corrupt := bytes.Clone(original)
		if format == ".tar.gz" {
			corrupt[len(corrupt)-8] ^= 1 // CRC after the tar end marker.
		} else {
			index := bytes.Index(corrupt, []byte("PK\x01\x02"))
			corrupt[index+16] ^= 1 // Central-directory CRC of the binary entry.
		}
		for _, data := range [][]byte{corrupt, original[:len(original)/2], []byte("not an archive")} {
			dir := t.TempDir()
			archive, dst := filepath.Join(dir, "release"+format), filepath.Join(dir, "binary")
			writeUpdateFixture(t, archive, data)
			writeUpdateFixture(t, dst, []byte("keep"))
			if err := extractBinaryFromArchive(archive, dst); err == nil {
				t.Fatal("corrupt archive accepted", format)
			}
			got, err := os.ReadFile(dst)
			if err != nil || string(got) != "keep" {
				t.Fatal("failed extraction changed destination", err)
			}
			assertNoUpdateTemps(t, dir)
		}
		entries := make([]updateArchiveEntry, maxUpdateEntries+1)
		for i := range entries {
			entries[i] = updateArchiveEntry{fmt.Sprintf("file-%d", i), "", 0o644}
		}
		entries[0] = updateArchiveEntry{"gomap", "fixture binary", 0o755}
		dir := t.TempDir()
		archive := filepath.Join(dir, "release"+format)
		writeUpdateFixture(t, archive, updateArchiveFixture(t, format, entries...))
		if err := extractBinaryFromArchive(archive, filepath.Join(dir, "binary")); err == nil {
			t.Fatal("entry limit ignored", format)
		}
		assertNoUpdateTemps(t, dir)
	}
}

func TestUpdateArchiveOversizedBinary(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "release.tar.gz")
	for _, tc := range []struct {
		name, message string
		size          int64
	}{
		{"gomap", "binary entry", maxUpdateBinaryBytes + 1},
		{"documentation", "expanded size limit", maxUpdateArchiveBytes + 1},
	} {
		var data bytes.Buffer
		gz := gzip.NewWriter(&data)
		writer := tar.NewWriter(gz)
		if err := writer.WriteHeader(&tar.Header{Name: tc.name, Typeflag: tar.TypeReg, Mode: 0o755, Size: tc.size}); err != nil {
			t.Fatal(err)
		}
		// The declared size must fail before reading or allocating a huge body.
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		writeUpdateFixture(t, archive, data.Bytes())
		if err := extractBinaryFromArchive(archive, filepath.Join(dir, "binary")); err == nil || !strings.Contains(err.Error(), tc.message) {
			t.Fatal("oversized declaration was not rejected early", err)
		}
	}
	zipData := updateArchiveFixture(t, ".zip", updateArchiveEntry{"gomap", "fixture binary", 0o755})
	index := bytes.Index(zipData, []byte("PK\x01\x02"))
	binary.LittleEndian.PutUint32(zipData[index+24:], maxUpdateBinaryBytes+1)
	archive = filepath.Join(dir, "release.zip")
	writeUpdateFixture(t, archive, zipData)
	if err := extractBinaryFromArchive(archive, filepath.Join(dir, "binary")); err == nil {
		t.Fatal("oversized ZIP declaration accepted")
	}
	assertNoUpdateTemps(t, dir)
}

func TestUpdateChecksumValidation(t *testing.T) {
	dir := t.TempDir()
	archive, checksum := filepath.Join(dir, "release.tar.gz"), filepath.Join(dir, "checksums.txt")
	writeUpdateFixture(t, archive, []byte("fixture archive"))
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte("fixture archive")))
	for _, tc := range []struct {
		name, text string
		valid      bool
	}{
		{"valid", digest + "  release.tar.gz\n", true},
		{"binary-mode", digest + " *release.tar.gz\n", true},
		{"uppercase", strings.ToUpper(digest) + "  release.tar.gz\r\n", true},
		{"missing", digest + "  other.tar.gz\n", false},
		{"mismatch", strings.Repeat("0", 64) + "  release.tar.gz\n", false},
		{"invalid-hex", strings.Repeat("z", 64) + "  release.tar.gz\n", false},
		{"short", "abcd release.tar.gz\n", false},
		{"extra-field", digest + " extra release.tar.gz\n", false},
		{"malformed-and-valid", digest + " extra release.tar.gz\n" + digest + "  release.tar.gz\n", false},
		{"duplicate", strings.Repeat(digest+"  release.tar.gz\n", 2), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeUpdateFixture(t, checksum, []byte(tc.text))
			if err := verifyChecksum(archive, "release.tar.gz", checksum); (err == nil) != tc.valid {
				t.Fatal("unexpected checksum result", err)
			}
		})
	}
	writeUpdateFixture(t, checksum, []byte(digest+"  release.tar.gz\n"))
	if err := verifyReleaseDownload(archive, "release.tar.gz", "fixture://checksums", func(url, dst string) error {
		if url != "fixture://checksums" || dst != checksum {
			t.Fatal("unexpected checksum download parameters")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateReleaseAssetSelection(t *testing.T) {
	ext := ".tar.gz"
	if runtime.GOOS == "windows" {
		ext = ".zip"
	}
	name := "gomap_2.7.0_" + runtime.GOOS + "_" + runtime.GOARCH + ext
	for _, tc := range []struct {
		name, tag string
		names     []string
		valid     bool
	}{
		{"exact", "v2.7.0", []string{"unrelated" + name, "checksums.txt", name}, true},
		{"no-prefix", "2.7.0", []string{name, "checksums.txt"}, true},
		{"substring", "v2.7.0", []string{"other-" + name, "checksums.txt"}, false},
		{"traversal", "v2.7.0", []string{"../" + name, "checksums.txt"}, false},
		{"duplicate", "v2.7.0", []string{name, name, "checksums.txt"}, false},
		{"duplicate-checksums", "v2.7.0", []string{name, "checksums.txt", "checksums.txt"}, false},
		{"bad-tag", "../../v2.7.0", []string{name, "checksums.txt"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assets := make([]map[string]string, 0, len(tc.names))
			for _, asset := range tc.names {
				assets = append(assets, map[string]string{"name": asset, "browser_download_url": "https://example.invalid/fixture"})
			}
			data, err := json.Marshal(map[string]any{"tag_name": tc.tag, "assets": assets})
			if err != nil {
				t.Fatal(err)
			}
			var release githubRelease
			if err := json.Unmarshal(data, &release); err != nil {
				t.Fatal(err)
			}
			got, url, checksum := pickReleaseAssets(release)
			if (url != "") != tc.valid || tc.valid && (got != name || checksum == "") {
				t.Fatal("unexpected asset selection", got, url, checksum)
			}
		})
	}
}

func TestUpdateAtomicFailurePreservesDestination(t *testing.T) {
	dir := t.TempDir()
	dst, src := filepath.Join(dir, "destination"), filepath.Join(dir, "source")
	writeUpdateFixture(t, dst, []byte("keep"))
	if err := replaceBinaryAtomically(src, dst); err == nil {
		t.Fatal("missing source accepted")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "keep" {
		t.Fatal("missing source changed destination", err)
	}
	writeUpdateFixture(t, src, []byte("fixture binary"))
	blocked := filepath.Join(dir, "directory")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := replaceBinaryAtomically(src, blocked); err == nil {
		t.Fatal("directory replaced")
	}
	if err := replaceBinaryAtomically(blocked, dst); err == nil {
		t.Fatal("directory accepted as binary source")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "keep" {
		t.Fatal("copy failure changed destination", err)
	}
	assertNoUpdateTemps(t, dir)
}

func TestUpdateExtractionIOFailures(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "binary")
	writeUpdateFixture(t, dst, []byte("keep"))
	for _, name := range []string{"missing.zip", "missing.tar.gz", "unsupported.txt"} {
		if err := extractBinaryFromArchive(filepath.Join(dir, name), dst); err == nil {
			t.Fatal("missing/unsupported archive accepted", name)
		}
		if got, err := os.ReadFile(dst); err != nil || string(got) != "keep" {
			t.Fatal("IO failure changed destination", err)
		}
		assertNoUpdateTemps(t, dir)
	}
	archive := filepath.Join(dir, "release.zip")
	writeUpdateFixture(t, archive, updateArchiveFixture(t, ".zip", updateArchiveEntry{"gomap", "fixture binary", 0o755}))
	if err := extractBinaryFromArchive(archive, filepath.Join(dir, "missing", "binary")); err == nil {
		t.Fatal("missing destination directory accepted")
	}
	if err := extractBinaryFromArchive(archive, dir); err == nil {
		t.Fatal("destination directory replaced")
	}
	assertNoUpdateTemps(t, dir)
}
