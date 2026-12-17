package gomap

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxUpdateBinaryBytes  = 128 << 20
	maxUpdateArchiveBytes = 256 << 20
	maxUpdateEntries      = 1024
)

// Validate into a private sibling file; a failed archive must not replace dst.
func extractBinaryFromArchive(archivePath, dst string) error {
	f, err := os.CreateTemp(filepath.Dir(dst), ".gomap-extract-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	defer func() { _ = f.Close() }()
	switch {
	case strings.HasSuffix(archivePath, ".tar.gz"):
		err = extractUpdateTar(archivePath, f)
	case strings.HasSuffix(archivePath, ".zip"):
		err = extractUpdateZip(archivePath, f)
	default:
		err = fmt.Errorf("unsupported archive format: %s", archivePath)
	}
	if err != nil {
		return err
	}
	if err := f.Chmod(0o755); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), dst)
}

func updateBinaryEntry(name string) (bool, error) {
	base := path.Base(name)
	if base != "gomap" && base != "gomap.exe" {
		return false, nil
	}
	if path.IsAbs(name) || path.Clean(name) != name || strings.HasPrefix(name, "../") || strings.ContainsAny(name, "\\:\x00") {
		return false, fmt.Errorf("invalid release binary path")
	}
	return true, nil
}

func extractUpdateTar(archive string, dst io.Writer) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	limited := &io.LimitedReader{R: gz, N: maxUpdateArchiveBytes + 1}
	reader := tar.NewReader(limited)
	found := false
	for count := 0; ; count++ {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if count >= maxUpdateEntries {
			return fmt.Errorf("too many release archive entries")
		}
		if header.Size > limited.N {
			return fmt.Errorf("release archive exceeds expanded size limit")
		}
		candidate, err := updateBinaryEntry(header.Name)
		if err != nil {
			return err
		}
		if !candidate {
			continue
		}
		if found || header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > maxUpdateBinaryBytes {
			return fmt.Errorf("invalid or duplicate release binary entry")
		}
		found = true
		if _, err := io.Copy(dst, reader); err != nil {
			return err
		}
	}
	// tar EOF precedes the gzip footer. Drain to validate the CRC and size too.
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return err
	}
	if limited.N == 0 || !found {
		return fmt.Errorf("release archive exceeds limit or contains no binary")
	}
	return nil
}

func extractUpdateZip(archive string, dst io.Writer) error {
	zr, err := zip.OpenReader(archive)
	if err != nil {
		return err
	}
	defer func() { _ = zr.Close() }()
	if len(zr.File) > maxUpdateEntries {
		return fmt.Errorf("too many release archive entries")
	}
	var selected *zip.File
	for _, entry := range zr.File {
		candidate, err := updateBinaryEntry(entry.Name)
		if err != nil {
			return err
		}
		if !candidate {
			continue
		}
		if selected != nil || !entry.Mode().IsRegular() || entry.UncompressedSize64 == 0 || entry.UncompressedSize64 > maxUpdateBinaryBytes {
			return fmt.Errorf("invalid or duplicate release binary entry")
		}
		selected = entry
	}
	if selected == nil {
		return fmt.Errorf("gomap binary not found in zip")
	}
	r, err := selected.Open()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	n, err := io.Copy(dst, io.LimitReader(r, maxUpdateBinaryBytes+1))
	if err != nil {
		return err
	}
	if n == 0 || n > maxUpdateBinaryBytes {
		return fmt.Errorf("release binary exceeds limit or is empty")
	}
	return nil
}
