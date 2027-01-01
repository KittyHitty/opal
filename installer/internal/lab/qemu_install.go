package lab

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	QEMUVersion = "11.2.0"
	// Official QEMU Windows installer from qemu.weilnetz.de. Opal runs it with
	// __COMPAT_LAYER=RunAsInvoker and /D=<labs/qemu/qemu> so it extracts without
	// elevation into the Opal lab directory.
	QEMUWindowsURL    = "https://qemu.weilnetz.de/w64/qemu-w64-setup-20261218.exe"
	QEMUWindowsSHA512 = "ce9e978ccf715a9cb987c7097ce7e99eb60567af771672eb215895943e89e3e0fa86dafa21394cd4dcfcb9b3f796515c43daa3dd1bef8983917bcc0466a6d2c8"
	KernelURL         = "https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/x86_64/netboot/vmlinuz-virt"
	KernelSHA256      = "0c41150f2c75a1edf0456ffeb54880837fd9cba86cbf3a351c4a1c94b6ab7978"
	BusyboxURL        = "https://busybox.net/downloads/binaries/1.35.0-x86_64-linux-musl/busybox"
	BusyboxSHA256     = "6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348"
	GuestBinaryName   = "opal-guest-linux-amd64"
)

type QEMUBackend struct {
	Dir     string
	QEMU    string
	Kernel  string
	Busybox string
	Guest   string
	Version string
}

type qemuManifest struct {
	Provider    string `json:"provider"`
	Version     string `json:"version"`
	QEMU        string `json:"qemu"`
	Kernel      string `json:"kernel"`
	Busybox     string `json:"busybox"`
	Guest       string `json:"guest"`
	InstalledAt string `json:"installed_at"`
}

func QEMUDir(homeRoot string) string {
	return filepath.Join(homeRoot, "labs", "qemu")
}

func LoadQEMU(homeRoot string) (QEMUBackend, error) {
	dir := QEMUDir(homeRoot)
	data, err := os.ReadFile(filepath.Join(dir, "lab.json"))
	if err != nil {
		return QEMUBackend{}, errors.New("QEMU lab is not installed; run `opal lab install`")
	}
	var m qemuManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return QEMUBackend{}, fmt.Errorf("read QEMU lab manifest: %w", err)
	}
	resolve := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
	b := QEMUBackend{
		Dir:     dir,
		QEMU:    resolve(m.QEMU),
		Kernel:  resolve(m.Kernel),
		Busybox: resolve(m.Busybox),
		Guest:   resolve(m.Guest),
		Version: m.Version,
	}
	for _, p := range []string{b.QEMU, b.Kernel, b.Busybox, b.Guest} {
		if _, err := os.Stat(p); err != nil {
			return QEMUBackend{}, fmt.Errorf("QEMU lab is incomplete (%s): %w", p, err)
		}
	}
	return b, nil
}

// InstallQEMU fetches or locates QEMU, the Linux kernel, busybox, and the guest
// observer, stores them under OPAL_HOME/labs/qemu, and verifies every download
// against a pinned hash. QEMU itself is auto-fetched only on Windows/x64.
func InstallQEMU(ctx context.Context, homeRoot, guestSource string, logf func(string, ...any)) (QEMUBackend, error) {
	if runtime.GOARCH != "amd64" {
		return QEMUBackend{}, fmt.Errorf("the QEMU lab currently supports x86_64 hosts, not %s", runtime.GOARCH)
	}
	dir := QEMUDir(homeRoot)
	assets := filepath.Join(dir, "assets")
	if err := os.MkdirAll(assets, 0o755); err != nil {
		return QEMUBackend{}, err
	}
	tmp := filepath.Join(dir, ".install-tmp")
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return QEMUBackend{}, err
	}
	defer os.RemoveAll(tmp)

	qemuPath, err := ensureQEMU(ctx, dir, tmp, logf)
	if err != nil {
		return QEMUBackend{}, err
	}
	kernelPath, err := ensureAsset(ctx, tmp, assets, "vmlinuz-virt", KernelURL, KernelSHA256, "sha256", logf)
	if err != nil {
		return QEMUBackend{}, err
	}
	busyboxPath, err := ensureAsset(ctx, tmp, assets, "busybox", BusyboxURL, BusyboxSHA256, "sha256", logf)
	if err != nil {
		return QEMUBackend{}, err
	}
	guestPath := filepath.Join(assets, "opal-guest")
	if guestSource == "" {
		if _, err := os.Stat(guestPath); err != nil {
			return QEMUBackend{}, errors.New("guest observer not found; use a release archive that includes " + GuestBinaryName)
		}
	} else {
		data, err := os.ReadFile(guestSource)
		if err != nil {
			return QEMUBackend{}, fmt.Errorf("read guest observer: %w", err)
		}
		if len(data) < 4096 || string(data[:4]) != "\x7fELF" {
			return QEMUBackend{}, fmt.Errorf("%s is not a Linux ELF guest observer", guestSource)
		}
		if err := os.WriteFile(guestPath, data, 0o755); err != nil {
			return QEMUBackend{}, err
		}
	}

	rel := func(p string) string {
		r, err := filepath.Rel(dir, p)
		if err != nil {
			return p
		}
		return r
	}
	m := qemuManifest{
		Provider:    "qemu",
		Version:     QEMUVersion,
		QEMU:        rel(qemuPath),
		Kernel:      rel(kernelPath),
		Busybox:     rel(busyboxPath),
		Guest:       rel(guestPath),
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return QEMUBackend{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "lab.json"), append(body, '\n'), 0o644); err != nil {
		return QEMUBackend{}, err
	}
	return LoadQEMU(homeRoot)
}

func ensureQEMU(ctx context.Context, dir, tmp string, logf func(string, ...any)) (string, error) {
	if runtime.GOOS != "windows" {
		path, err := exec.LookPath("qemu-system-x86_64")
		if err != nil {
			return "", errors.New("qemu-system-x86_64 was not found in PATH; install QEMU with your package manager and re-run `opal lab install`")
		}
		return path, nil
	}

	qemuDir := filepath.Join(dir, "qemu")
	if path := findQEMU(qemuDir); path != "" {
		return path, nil
	}
	setup := os.Getenv("OPAL_QEMU_SETUP")
	if setup == "" {
		setup = filepath.Join(tmp, "qemu-setup.exe")
		if logf != nil {
			logf("downloading QEMU for Windows (about 190 MB)...")
		}
		if err := download(ctx, QEMUWindowsURL, setup); err != nil {
			return "", fmt.Errorf("download QEMU: %w", err)
		}
	}
	if err := verifyFile(setup, "sha512", QEMUWindowsSHA512); err != nil {
		return "", fmt.Errorf("QEMU setup verification failed: %w", err)
	}
	if logf != nil {
		logf("extracting QEMU into the Opal lab directory (no admin required)...")
	}
	cmd := exec.CommandContext(ctx, setup, "/S", "/D="+qemuDir)
	cmd.Env = append(os.Environ(), "__COMPAT_LAYER=RunAsInvoker")
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	// The NSIS installer creates Start Menu shortcuts even in silent mode.
	// Remove them only if this run created the folder; never touch a user's
	// pre-existing QEMU shortcuts.
	startMenu := filepath.Join(os.Getenv("APPDATA"), "Microsoft", "Windows", "Start Menu", "Programs", "QEMU")
	_, existedBefore := os.Stat(startMenu)
	runErr := cmd.Run()
	if os.IsNotExist(existedBefore) {
		_ = os.RemoveAll(startMenu)
	}

	deadline := time.Now().Add(90 * time.Second)
	for {
		if path := findQEMU(qemuDir); path != "" {
			return path, nil
		}
		if time.Now().After(deadline) {
			if runErr != nil {
				return "", fmt.Errorf("QEMU setup failed: %w", runErr)
			}
			return "", errors.New("QEMU setup finished but qemu-system-x86_64.exe was not found")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func findQEMU(dir string) string {
	var found string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || found != "" {
			return nil
		}
		if strings.EqualFold(d.Name(), "qemu-system-x86_64.exe") {
			found = path
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

func ensureAsset(ctx context.Context, tmp, assets, name, url, want, algo string, logf func(string, ...any)) (string, error) {
	dst := filepath.Join(assets, name)
	if err := verifyFile(dst, algo, want); err == nil {
		return dst, nil
	}
	tmpPath := filepath.Join(tmp, name)
	if logf != nil {
		logf("downloading %s...", name)
	}
	if err := download(ctx, url, tmpPath); err != nil {
		return "", fmt.Errorf("download %s: %w", name, err)
	}
	if err := verifyFile(tmpPath, algo, want); err != nil {
		return "", fmt.Errorf("%s verification failed: %w", name, err)
	}
	_ = os.Remove(dst)
	if err := os.Rename(tmpPath, dst); err != nil {
		return "", err
	}
	return dst, nil
}

func download(ctx context.Context, url, dst string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "opal/1.0")
	client := &http.Client{Timeout: 20 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", url, resp.StatusCode)
	}
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, resp.Body)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func verifyFile(path, algo, want string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var h io.Writer
	var sum func() []byte
	switch algo {
	case "sha512":
		s := sha512.New()
		h, sum = s, func() []byte { return s.Sum(nil) }
	default:
		s := sha256.New()
		h, sum = s, func() []byte { return s.Sum(nil) }
	}
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(sum())
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("expected %s, got %s", want, got)
	}
	return nil
}
