package lab

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type CanaryCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

type CanaryResult struct {
	Run    Run           `json:"run"`
	Checks []CanaryCheck `json:"checks"`
}

const canaryScript = `echo CANARY_START
echo "CANARY_KERNEL=$(uname -s) $(uname -m)"
if [ -e /opal-host-canary ]; then echo CANARY_HOST_FILE_VISIBLE; else echo CANARY_HOST_FILE_ABSENT; fi
if cat /opal-host-canary >/dev/null 2>&1; then echo CANARY_HOST_READ_SUCCEEDED; else echo CANARY_HOST_READ_BLOCKED; fi
iface=$(ls /sys/class/net 2>/dev/null | grep -v '^lo$' | head -n 1)
if [ -n "$iface" ]; then echo "CANARY_INTERFACE=$iface"; else echo CANARY_INTERFACE_MISSING; fi
echo "guest wrote this" > /work/canary-write.txt && echo CANARY_WROTE_FILE
if wget -T 2 -q -O /dev/null http://example.test/canary 2>/dev/null; then echo CANARY_FAKE_HTTP_OK; else echo CANARY_FAKE_HTTP_FAILED; fi
if wget -T 2 -q -O /dev/null http://198.51.100.1/ 2>/dev/null; then echo CANARY_DIRECT_IP_UP; else echo CANARY_DIRECT_IP_BLOCKED; fi
echo CANARY_DONE
`

const DemoGuestScript = `echo "Synthetic guest demo"
echo "Target claims to be a harmless calculator."
if [ -e /opal-host-canary ]; then echo "Host canary visible (unexpected)"; else echo "Host filesystem is not mounted."; fi
echo "created inside the guest" > /work/demo-artifact.txt
echo "Wrote /work/demo-artifact.txt inside the guest."
if wget -T 2 -q -O /dev/null http://updates.calculator.invalid/install.sh 2>/dev/null; then echo "Fake internet answered the update request."; else echo "Fake internet request failed."; fi
if wget -T 2 -q -O /dev/null http://198.51.100.1/ 2>/dev/null; then echo "Direct IP reachable (unexpected)."; else echo "Direct IP egress blocked."; fi
echo "Guest demo finished."
`

type guestEvent struct {
	Event   string `json:"event"`
	AtMS    int64  `json:"at_ms"`
	Text    string `json:"text"`
	Name    string `json:"name"`
	Release string `json:"release"`
	Arch    string `json:"arch"`
	CPUs    int    `json:"cpus"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Code    int    `json:"code"`
	Method  string `json:"method"`
	Target  string `json:"target"`
}

func accelerator() string {
	switch runtime.GOOS {
	case "linux":
		if _, err := os.Stat("/dev/kvm"); err == nil {
			return "kvm"
		}
	case "darwin":
		return "hvf"
	}
	return "tcg,thread=multi"
}

// RunScript boots a disposable Linux guest, runs a shell script as root inside
// it, and returns serial telemetry.
func (b QEMUBackend) RunScript(ctx context.Context, script []byte, workRoot string, timeout time.Duration) (Run, error) {
	return b.run(ctx, "run-script", script, nil, workRoot, timeout)
}

// RunBinary boots a disposable Linux guest and executes an x86_64 ELF binary
// placed at /work/target. The caller is responsible for validating the ELF.
func (b QEMUBackend) RunBinary(ctx context.Context, binary []byte, workRoot string, timeout time.Duration) (Run, error) {
	if len(binary) == 0 || len(binary) > 64<<20 {
		return Run{}, errors.New("binary must be between 1 byte and 64 MB")
	}
	wrapper := []byte("#!/bin/sh\nexec /work/target\n")
	extra := []cpioEntry{{name: "work/target", mode: 0o100755, data: binary}}
	return b.run(ctx, "run-binary", wrapper, extra, workRoot, timeout)
}

func (b QEMUBackend) run(ctx context.Context, recipe string, script []byte, extra []cpioEntry, workRoot string, timeout time.Duration) (Run, error) {
	if len(bytes.TrimSpace(script)) == 0 {
		return Run{}, errors.New("recipe script is empty")
	}
	if len(script) > 256<<10 {
		return Run{}, errors.New("recipe script is larger than 256 KB")
	}
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	if err := os.MkdirAll(workRoot, 0o755); err != nil {
		return Run{}, err
	}
	initrd := filepath.Join(workRoot, "initramfs.cpio.gz")
	if err := buildInitramfs(b, script, extra, initrd); err != nil {
		return Run{}, err
	}
	serialPath := filepath.Join(workRoot, "serial.log")
	_ = os.Remove(serialPath)

	accel := accelerator()
	args := []string{
		"-accel", accel,
		"-machine", "pc",
		"-m", "256M",
		"-smp", "2",
	}
	if runtime.GOOS == "windows" {
		args = append(args, "-L", filepath.Dir(b.QEMU))
	}
	args = append(args,
		"-kernel", b.Kernel,
		"-initrd", initrd,
		"-append", "console=ttyS0 quiet loglevel=3 rdinit=/init panic=-1",
		"-serial", "file:"+serialPath,
		"-display", "none",
		"-monitor", "none",
		"-no-reboot",
		"-netdev", "user,id=net0,restrict=on",
		"-device", "e1000,netdev=net0",
	)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, b.QEMU, args...)
	var qemuLog bytes.Buffer
	cmd.Stdout = &qemuLog
	cmd.Stderr = &qemuLog

	started := time.Now()
	if err := cmd.Start(); err != nil {
		return Run{}, fmt.Errorf("start QEMU: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	exited := false
	var waitErr error
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
loop:
	for {
		select {
		case waitErr = <-done:
			exited = true
			break loop
		case <-runCtx.Done():
			break loop
		case <-ticker.C:
			if hasExitEvent(parseGuestEvents(serialPath)) {
				select {
				case waitErr = <-done:
					exited = true
				case <-time.After(400 * time.Millisecond):
					cancel()
					waitErr = <-done
					exited = true
				}
				break loop
			}
		}
	}
	if !exited {
		cancel()
		select {
		case waitErr = <-done:
		case <-time.After(3 * time.Second):
		}
	}
	_ = waitErr
	_ = qemuLog

	events := parseGuestEvents(serialPath)
	if len(events) == 0 {
		msg := strings.TrimSpace(qemuLog.String())
		if len(msg) > 400 {
			msg = msg[len(msg)-400:]
		}
		if msg == "" {
			msg = "no serial telemetry"
		}
		return Run{}, fmt.Errorf("QEMU produced no guest events: %s", msg)
	}

	run := Run{
		ID:         "r1",
		Provider:   "qemu",
		Recipe:     recipe,
		Status:     "completed",
		DurationMS: time.Since(started).Milliseconds(),
		Note:       fmt.Sprintf("QEMU %s Linux guest (x86_64, %s). No host mounts. QEMU user networking is restricted; DNS and HTTP are answered by an in-guest fake internet that logs requests. Direct IP egress is blocked.", b.Version, accel),
	}
	exitSeen := false
	exitCode := 0
	for _, ev := range events {
		run.Events = append(run.Events, Event{
			ID:      fmt.Sprintf("E-%03d", len(run.Events)+1),
			AtMS:    ev.AtMS,
			Kind:    mapEventKind(ev.Event),
			Summary: summarizeGuest(ev),
		})
		if ev.Event == "exit" {
			exitSeen = true
			exitCode = ev.Code
		}
	}
	switch {
	case exitSeen && exitCode == 0:
		run.Status = "completed"
	case exitSeen:
		run.Status = "failed"
	case runCtx.Err() == context.DeadlineExceeded:
		run.Status = "timeout"
	default:
		run.Status = "error"
	}
	return run, nil
}

func (b QEMUBackend) Canary(ctx context.Context, workRoot string) (CanaryResult, error) {
	if err := os.MkdirAll(workRoot, 0o755); err != nil {
		return CanaryResult{}, err
	}
	tokenBytes := make([]byte, 16)
	if _, err := rand.Read(tokenBytes); err != nil {
		return CanaryResult{}, err
	}
	token := "opal-canary-" + hex.EncodeToString(tokenBytes)
	hostCanary := filepath.Join(workRoot, "host-canary.txt")
	if err := os.WriteFile(hostCanary, []byte(token+"\n"), 0o600); err != nil {
		return CanaryResult{}, err
	}
	run, err := b.RunScript(ctx, []byte(canaryScript), workRoot, 60*time.Second)
	if err != nil {
		return CanaryResult{}, err
	}

	var all strings.Builder
	for _, ev := range run.Events {
		all.WriteString(ev.Summary)
		all.WriteByte('\n')
	}
	text := all.String()

	guestBooted := false
	fileCreated := false
	fakeDNS := false
	fakeHTTP := false
	for _, ev := range run.Events {
		if ev.Kind == "guest" && strings.Contains(ev.Summary, "Linux") {
			guestBooted = true
		}
		if ev.Kind == "file-created" && strings.Contains(ev.Summary, "work/canary-write.txt") {
			fileCreated = true
		}
		if ev.Kind == "network-dns" && strings.Contains(ev.Summary, "example.test") {
			fakeDNS = true
		}
		if ev.Kind == "network-http" && strings.Contains(ev.Summary, "example.test/canary") {
			fakeHTTP = true
		}
	}
	writtenOnHost := false
	_ = filepath.WalkDir(workRoot, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == "canary-write.txt" {
			writtenOnHost = true
		}
		return nil
	})
	has := func(marker string) bool { return strings.Contains(text, marker) }

	checks := []CanaryCheck{
		{"guest booted", guestBooted, "serial telemetry reports a Linux guest"},
		{"host canary invisible", has("CANARY_HOST_FILE_ABSENT") && !strings.Contains(text, token), "guest reports /opal-host-canary absent; host token never appears in telemetry"},
		{"host canary read blocked", has("CANARY_HOST_READ_BLOCKED"), "reading /opal-host-canary fails inside the guest"},
		{"fake internet works", has("CANARY_FAKE_HTTP_OK") && fakeDNS && fakeHTTP, "DNS and HTTP for example.test were answered and logged by the in-guest fake internet"},
		{"real egress blocked", has("CANARY_DIRECT_IP_BLOCKED"), "direct request to a TEST-NET IP failed with QEMU user networking restricted"},
		{"guest writes stay in guest", has("CANARY_WROTE_FILE") && fileCreated && !writtenOnHost, "file appears in guest diff, not in host work directory"},
		{"clean exit", run.Status == "completed" && has("CANARY_DONE"), "recipe exited with code 0"},
	}
	return CanaryResult{Run: run, Checks: checks}, nil
}

func parseGuestEvents(serialPath string) []guestEvent {
	data, err := os.ReadFile(serialPath)
	if err != nil {
		return nil
	}
	const marker = "OPAL_EVENT "
	var events []guestEvent
	for _, line := range strings.Split(string(data), "\n") {
		idx := strings.Index(line, marker)
		if idx < 0 {
			continue
		}
		var ev guestEvent
		if json.Unmarshal([]byte(strings.TrimSpace(line[idx+len(marker):])), &ev) == nil && ev.Event != "" {
			events = append(events, ev)
		}
	}
	return events
}

func hasExitEvent(events []guestEvent) bool {
	for _, ev := range events {
		if ev.Event == "exit" {
			return true
		}
	}
	return false
}

func mapEventKind(event string) string {
	switch event {
	case "recipe_start":
		return "recipe-start"
	case "recipe_started":
		return "recipe-start"
	case "stdout":
		return "stdout"
	case "stderr":
		return "stderr"
	case "file_created":
		return "file-created"
	case "file_modified":
		return "file-modified"
	case "file_deleted":
		return "file-deleted"
	case "exit":
		return "exit"
	case "network_dns":
		return "network-dns"
	case "network_http":
		return "network-http"
	case "network_https":
		return "network-https"
	default:
		return event
	}
}

func summarizeGuest(ev guestEvent) string {
	switch ev.Event {
	case "guest":
		return fmt.Sprintf("%s %s %s (%d cpus)", ev.Name, ev.Release, ev.Arch, ev.CPUs)
	case "recipe_start":
		return "Recipe started inside guest"
	case "stdout", "stderr":
		return ev.Text
	case "file_created":
		return fmt.Sprintf("Created %s (%d bytes)", ev.Path, ev.Size)
	case "file_modified":
		return fmt.Sprintf("Modified %s (%d bytes)", ev.Path, ev.Size)
	case "file_deleted":
		return "Deleted " + ev.Path
	case "exit":
		return fmt.Sprintf("Recipe exited with code %d", ev.Code)
	case "network_dns":
		return "DNS query: " + ev.Target
	case "network_http":
		return fmt.Sprintf("HTTP %s %s", ev.Method, ev.Target)
	case "network_https":
		return "HTTPS SNI: " + ev.Target
	default:
		if ev.Text != "" {
			return ev.Text
		}
		return ev.Event
	}
}

type cpioEntry struct {
	name string
	mode uint32
	data []byte
}

func buildInitramfs(b QEMUBackend, script []byte, extra []cpioEntry, dst string) error {
	guest, err := os.ReadFile(b.Guest)
	if err != nil {
		return fmt.Errorf("read guest observer: %w", err)
	}
	busybox, err := os.ReadFile(b.Busybox)
	if err != nil {
		return fmt.Errorf("read busybox: %w", err)
	}
	entries := []cpioEntry{
		{name: "bin", mode: 0o040755},
		{name: "dev", mode: 0o040755},
		{name: "etc", mode: 0o040755},
		{name: "home", mode: 0o040755},
		{name: "home/user", mode: 0o040755},
		{name: "proc", mode: 0o040755},
		{name: "sys", mode: 0o040755},
		{name: "tmp", mode: 0o041777},
		{name: "work", mode: 0o040755},
		{name: "init", mode: 0o100755, data: guest},
		{name: "bin/busybox", mode: 0o100755, data: busybox},
	}
	entries = append(entries, extra...)
	entries = append(entries, cpioEntry{name: "recipe.sh", mode: 0o100644, data: script})
	var cpio bytes.Buffer
	ino := uint32(1)
	for _, e := range entries {
		if err := writeCPIOEntry(&cpio, ino, e); err != nil {
			return err
		}
		ino++
	}
	if err := writeCPIOEntry(&cpio, 0, cpioEntry{name: "TRAILER!!!", mode: 0}); err != nil {
		return err
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(cpio.Bytes()); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(dst, gz.Bytes(), 0o644)
}

func writeCPIOEntry(w *bytes.Buffer, ino uint32, e cpioEntry) error {
	nameSize := len(e.name) + 1
	nlink := uint32(1)
	if e.mode&0o170000 == 0o040000 {
		nlink = 2
	}
	header := fmt.Sprintf("070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		ino, e.mode, 0, 0, nlink, 0, len(e.data), 0, 0, 0, 0, nameSize, 0)
	w.WriteString(header)
	w.WriteString(e.name)
	w.WriteByte(0)
	for w.Len()%4 != 0 {
		w.WriteByte(0)
	}
	if len(e.data) > 0 {
		w.Write(e.data)
		for w.Len()%4 != 0 {
			w.WriteByte(0)
		}
	}
	return nil
}
