package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const (
	maxSampleBytes = 512 << 20
	maxSampleFiles = 20000
)

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"__pycache__":  true,
	".venv":        true,
	"venv":         true,
}

type Case struct {
	ID        string `json:"id"`
	Target    string `json:"target"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"created_at"`
}

func NewCaseID() (string, error) {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("c%s-%s", time.Now().UTC().Format("20060102"), hex.EncodeToString(b[:])), nil
}

func ValidCaseID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return true
}

func (h Home) CaseDir(id string) string {
	return filepath.Join(h.CasesDir(), id)
}

func (h Home) SamplePath(c Case) string {
	base := filepath.Join(h.CaseDir(c.ID), "sample")
	if c.Kind == "directory" {
		return base
	}
	return filepath.Join(base, c.Name)
}

// Open copies a file or directory into the case vault. The original is never modified.
func (h Home) Open(target string) (Case, error) {
	abs, err := filepath.Abs(target)
	if err != nil {
		return Case{}, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return Case{}, fmt.Errorf("open target: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Case{}, errors.New("target is a symlink; pass the real file or directory")
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return Case{}, errors.New("target must be a regular file or directory")
	}
	if err := h.Ensure(); err != nil {
		return Case{}, err
	}

	id, err := NewCaseID()
	if err != nil {
		return Case{}, err
	}
	dir := h.CaseDir(id)
	if _, err := os.Stat(dir); err == nil {
		return Case{}, fmt.Errorf("case %s already exists", id)
	}

	c := Case{
		ID:        id,
		Target:    abs,
		Name:      filepath.Base(abs),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	sample := filepath.Join(dir, "sample")
	if err := os.MkdirAll(sample, 0o755); err != nil {
		return Case{}, err
	}

	if info.IsDir() {
		c.Kind = "directory"
		c.SHA256, c.Size, err = copyTree(abs, sample)
	} else {
		c.Kind = "file"
		if info.Size() > maxSampleBytes {
			err = fmt.Errorf("target is larger than %d MB", maxSampleBytes>>20)
		} else {
			c.SHA256, c.Size, err = copyFile(abs, filepath.Join(sample, c.Name))
		}
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return Case{}, err
	}
	if err := SaveCase(h.CaseDir(id), c); err != nil {
		_ = os.RemoveAll(dir)
		return Case{}, err
	}
	return c, nil
}

func LoadCase(dir string) (Case, error) {
	var c Case
	if err := ReadJSON(filepath.Join(dir, "case.json"), &c); err != nil {
		return Case{}, err
	}
	return c, nil
}

func SaveCase(dir string, c Case) error {
	return WriteJSON(filepath.Join(dir, "case.json"), c)
}

func (h Home) ListCases() ([]Case, error) {
	entries, err := os.ReadDir(h.CasesDir())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var cases []Case
	for _, e := range entries {
		if !e.IsDir() || !ValidCaseID(e.Name()) {
			continue
		}
		c, err := LoadCase(filepath.Join(h.CasesDir(), e.Name()))
		if err == nil {
			cases = append(cases, c)
		}
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].CreatedAt > cases[j].CreatedAt })
	return cases, nil
}

func (h Home) DeleteCase(id string) error {
	if !ValidCaseID(id) {
		return fmt.Errorf("invalid case id %q", id)
	}
	return os.RemoveAll(h.CaseDir(id))
}

func copyFile(src, dst string) (string, int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	closeErr := out.Close()
	if err != nil {
		return "", 0, err
	}
	if closeErr != nil {
		return "", 0, closeErr
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func copyTree(root, dstRoot string) (string, int64, error) {
	treeHash := sha256.New()
	var total int64
	var files int

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		files++
		if files > maxSampleFiles {
			return fmt.Errorf("target has more than %d files", maxSampleFiles)
		}
		total += info.Size()
		if total > maxSampleBytes {
			return fmt.Errorf("target is larger than %d MB", maxSampleBytes>>20)
		}
		dst := filepath.Join(dstRoot, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		sum, _, err := copyFile(path, dst)
		if err != nil {
			return err
		}
		fmt.Fprintf(treeHash, "%s\x00%s\n", filepath.ToSlash(rel), sum)
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(treeHash.Sum(nil)), total, nil
}
