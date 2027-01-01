package analyze

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxArchiveFiles = 5000
	maxArchiveBytes = 256 << 20
)

// UnpackArchive extracts zip and tar archives into dst. It reports whether the
// input was an archive. Paths are confined to dst, symlinks are skipped, and
// extraction is capped in file count and total size.
func UnpackArchive(src, dst string) (bool, error) {
	data, err := os.ReadFile(src)
	if err != nil {
		return false, err
	}
	lower := strings.ToLower(filepath.Base(src))

	switch {
	case len(data) >= 4 && bytes.Equal(data[:4], []byte{'P', 'K', 0x03, 0x04}):
		return true, unpackZip(src, dst)
	case len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b:
		return true, unpackTarGz(src, dst)
	case strings.HasSuffix(lower, ".tar"):
		return true, unpackTar(src, dst)
	case strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz"):
		return true, errors.New("archive signature is not valid for its extension")
	default:
		return false, nil
	}
}

func unpackZip(src, dst string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	var total int64
	var files int
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		files++
		if files > maxArchiveFiles {
			return fmt.Errorf("archive has more than %d files", maxArchiveFiles)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = writeArchiveFile(dst, f.Name, rc, &total)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

func unpackTarGz(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip: %w", err)
	}
	defer gz.Close()
	return unpackTarReader(tar.NewReader(gz), dst)
}

func unpackTar(src, dst string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	return unpackTarReader(tar.NewReader(f), dst)
}

func unpackTarReader(tr *tar.Reader, dst string) error {
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	var total int64
	var files int
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		files++
		if files > maxArchiveFiles {
			return fmt.Errorf("archive has more than %d files", maxArchiveFiles)
		}
		if err := writeArchiveFile(dst, hdr.Name, tr, &total); err != nil {
			return err
		}
	}
}

func writeArchiveFile(dst, name string, r io.Reader, total *int64) error {
	clean := path.Clean(strings.ReplaceAll(name, "\\", "/"))
	if clean == "." || clean == "" || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || clean == ".." {
		return nil
	}
	target := filepath.Join(dst, filepath.FromSlash(clean))
	rel, err := filepath.Rel(dst, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		if os.IsExist(err) {
			return nil
		}
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(r, maxArchiveBytes-*total+1))
	closeErr := out.Close()
	*total += n
	if *total > maxArchiveBytes {
		return fmt.Errorf("archive expands beyond %d MB", maxArchiveBytes>>20)
	}
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}
