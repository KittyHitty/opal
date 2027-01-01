//go:build linux

package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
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
	setupNetwork()
	startFakeNetwork()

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
	for _, d := range []string{"/dev", "/proc", "/sys", "/tmp", "/work", "/home/user", "/etc"} {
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
		"hostname", "printf", "dd", "stat", "pwd", "readlink", "mktemp", "tee", "ip",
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

func setupNetwork() {
	_ = os.MkdirAll("/etc", 0o755)
	_ = os.WriteFile("/etc/resolv.conf", []byte("nameserver 127.0.0.1\n"), 0o644)
	_ = os.WriteFile("/etc/hosts", []byte("127.0.0.1 localhost\n"), 0o644)
	_ = os.WriteFile("/etc/nsswitch.conf", []byte("hosts: files dns\n"), 0o644)
	for _, args := range [][]string{
		{"ip", "link", "set", "lo", "up"},
		{"ip", "link", "set", "eth0", "up"},
		{"ip", "addr", "add", "10.0.2.15/24", "dev", "eth0"},
		{"ip", "route", "add", "default", "via", "10.0.2.2"},
	} {
		_ = exec.Command("/bin/busybox", args...).Run()
	}
}

func startFakeNetwork() {
	startFakeDNS()
	startFakeHTTP()
	startFakeHTTPS()
}

func startFakeDNS() {
	pc, err := net.ListenPacket("udp", "127.0.0.1:53")
	if err != nil {
		return
	}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			reply, name := dnsReply(append([]byte(nil), buf[:n]...))
			if reply != nil {
				emit("network_dns", map[string]any{"target": name})
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
}

func dnsReply(query []byte) ([]byte, string) {
	if len(query) < 17 {
		return nil, ""
	}
	off := 12
	var labels []string
	for off < len(query) {
		l := int(query[off])
		off++
		if l == 0 {
			break
		}
		if l > 63 || off+l > len(query) {
			return nil, ""
		}
		labels = append(labels, string(query[off:off+l]))
		off += l
	}
	if off+4 > len(query) {
		return nil, ""
	}
	qtype := binary.BigEndian.Uint16(query[off : off+2])
	qend := off + 4
	name := strings.Join(labels, ".")
	resp := make([]byte, 0, 128)
	resp = append(resp, query[:2]...) // ID
	flags := uint16(0x8180)
	answers := uint16(0)
	if qtype == 1 {
		answers = 1
	}
	resp = append(resp, byte(flags>>8), byte(flags))
	resp = append(resp, 0, 1) // QDCOUNT
	resp = append(resp, byte(answers>>8), byte(answers), 0, 0, 0, 0)
	resp = append(resp, query[12:qend]...)
	if answers == 1 {
		resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1)
	}
	return resp, name
}

func startFakeHTTP() {
	ln, err := net.Listen("tcp", "127.0.0.1:80")
	if err != nil {
		return
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Host + r.URL.RequestURI()
		emit("network_http", map[string]any{"method": r.Method, "target": target})
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "Opal fake internet\n")
	})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
}

func startFakeHTTPS() {
	cert, err := selfSignedCert()
	if err != nil {
		return
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			emit("network_https", map[string]any{"target": hello.ServerName})
			return nil, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:443", cfg)
	if err != nil {
		return
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
}

func selfSignedCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "opal-fake-internet"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"*"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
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
