//go:build linux

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	marker       = "OPAL_EVENT "
	guestTimeout = 25 * time.Second
)

var (
	startedAt = time.Now()
	outMu     sync.Mutex
	console   *os.File
)

func emit(event string, fields map[string]any) {
	if fields == nil {
		fields = map[string]any{}
	}
	fields["event"] = event
	fields["at_ms"] = time.Since(startedAt).Milliseconds()
	body, err := json.Marshal(fields)
	if err != nil {
		return
	}
	outMu.Lock()
	defer outMu.Unlock()
	if console != nil {
		fmt.Fprintf(console, "%s%s\n", marker, body)
	}
}

func main() {
	setupSystem()
	emit("guest", map[string]any{
		"name":    "Linux",
		"release": kernelRelease(),
		"arch":    runtime.GOARCH,
		"cpus":    runtime.NumCPU(),
	})
	setupApplets()

	before := snapshot()
	emit("recipe_start", nil)

	ctx, cancel := context.WithTimeout(context.Background(), guestTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/busybox", "sh", "/recipe.sh")
	cmd.Dir = "/work"
	cmd.Env = []string{
		"PATH=/bin:/usr/bin",
		"HOME=/home/user",
		"USER=user",
		"TMPDIR=/tmp",
		"AWS_ACCESS_KEY_ID=AKIADECOYNOTREAL",
		"AWS_SECRET_ACCESS_KEY=decoy",
	}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		emit("stderr", map[string]any{"text": "failed to start recipe: " + err.Error()})
		emit("exit", map[string]any{"code": 127})
		finish()
		return
	}
	var readers sync.WaitGroup
	readers.Add(2)
	go streamLines(stdout, "stdout", &readers)
	go streamLines(stderr, "stderr", &readers)
	waitErr := cmd.Wait()
	readers.Wait()

	code := 0
	if waitErr != nil {
		code = 1
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		}
		if ctx.Err() == context.DeadlineExceeded {
			emit("stderr", map[string]any{"text": "recipe timed out after 25s"})
			code = 124
		}
	}
	emitFileDiff(before, snapshot())
	emit("exit", map[string]any{"code": code})
	finish()
}

func finish() {
	if console != nil {
		_ = console.Sync()
	}
	time.Sleep(250 * time.Millisecond)
	_ = syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	// QEMU is normally terminated by the host once it sees the exit event.
	time.Sleep(5 * time.Second)
	os.Exit(0)
}

func setupSystem() {
	for _, d := range []string{"/dev", "/proc", "/sys", "/tmp", "/work", "/home/user"} {
		_ = os.MkdirAll(d, 0o755)
	}
	_ = os.Chmod("/tmp", 0o777)
	_ = syscall.Mount("devtmpfs", "/dev", "devtmpfs", 0, "")
	if _, err := os.Stat("/dev/console"); err != nil {
		_ = syscall.Mknod("/dev/console", syscall.S_IFCHR|0o600, 0x0501)
	}
	_ = syscall.Mount("proc", "/proc", "proc", 0, "")
	_ = syscall.Mount("sysfs", "/sys", "sysfs", 0, "")
	f, err := os.OpenFile("/dev/console", os.O_RDWR, 0)
	if err == nil {
		console = f
	} else {
		console = os.Stdout
	}
}

func setupApplets() {
	applets := []string{
		"sh", "cat", "ls", "echo", "id", "uname", "wget", "nc", "touch", "rm",
		"mkdir", "head", "grep", "sleep", "base64", "chmod", "cp", "mv", "date",
		"env", "ps", "find", "sha256sum", "timeout", "true", "false", "whoami",
		"hostname", "printf", "dd", "stat", "pwd", "readlink", "mktemp", "tee",
	}
	for _, name := range applets {
		link := filepath.Join("/bin", name)
		if _, err := os.Lstat(link); err == nil {
			continue
		}
		_ = os.Symlink("busybox", link)
	}
	_ = os.MkdirAll("/usr/bin", 0o755)
	_ = os.MkdirAll("/usr/sbin", 0o755)
}

func kernelRelease() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(data))
}

func streamLines(r io.Reader, event string, wg *sync.WaitGroup) {
	defer wg.Done()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for sc.Scan() {
		text := sc.Text()
		if len(text) > 500 {
			text = text[:499] + "…"
		}
		emit(event, map[string]any{"text": text})
	}
}

type fileState struct {
	Size int64
	Hash string
}

func snapshot() map[string]fileState {
	files := map[string]fileState{}
	count := 0
	for _, root := range []string{"/work", "/home/user", "/tmp"} {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !d.Type().IsRegular() || count >= 1000 {
				return nil
			}
			count++
			info, err := d.Info()
			if err != nil {
				return nil
			}
			rel := strings.TrimPrefix(filepath.ToSlash(path), "/")
			state := fileState{Size: info.Size()}
			if info.Size() <= 4<<20 {
				state.Hash = hashFile(path)
			}
			files[rel] = state
			return nil
		})
	}
	return files
}

func hashFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	_, _ = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}

func emitFileDiff(before, after map[string]fileState) {
	var paths []string
	for p := range after {
		paths = append(paths, p)
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		b, hadBefore := before[p]
		a, hasAfter := after[p]
		switch {
		case !hadBefore && hasAfter:
			emit("file_created", map[string]any{"path": p, "size": a.Size})
		case hadBefore && !hasAfter:
			emit("file_deleted", map[string]any{"path": p})
		case hadBefore && hasAfter && (a.Hash != b.Hash || a.Size != b.Size):
			emit("file_modified", map[string]any{"path": p, "size": a.Size})
		}
	}
}
