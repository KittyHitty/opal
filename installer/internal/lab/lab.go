package lab

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const RehearsalNote = "Demo fixture only. The target was run under Node's permission model with instrumentation wrappers. This is not an isolation boundary for untrusted targets."

//go:embed probe.cjs
var probeScript []byte

type Event struct {
	ID      string `json:"id"`
	AtMS    int64  `json:"at_ms"`
	Kind    string `json:"kind"`
	Summary string `json:"summary"`
}

type Run struct {
	ID         string  `json:"id"`
	Provider   string  `json:"provider"`
	Recipe     string  `json:"recipe"`
	Status     string  `json:"status"`
	DurationMS int64   `json:"duration_ms"`
	Note       string  `json:"note,omitempty"`
	Events     []Event `json:"events,omitempty"`
}

type probeLine struct {
	Event    string `json:"event"`
	AtMS     int64  `json:"at_ms"`
	Path     string `json:"path"`
	Call     string `json:"call"`
	Command  string `json:"command"`
	Protocol string `json:"protocol"`
	Target   string `json:"target"`
}

// ErrNoIsolation is returned for arbitrary targets because this build ships
// static analysis only. Dynamic labs are separate signed artifacts.
var ErrNoIsolation = errors.New("no isolation lab is installed; arbitrary targets are not executed")

func Available() bool {
	_, err := exec.LookPath("node")
	return err == nil
}

// RunRehearsal executes the embedded synthetic demo fixture. It is only called
// by `opal demo`; it must not be used for user-supplied targets.
func RunRehearsal(ctx context.Context, sampleDir, entry, workRoot string) (Run, error) {
	node, err := exec.LookPath("node")
	if err != nil {
		return Run{}, errors.New("node is not installed; demo rehearsal cannot run")
	}
	decoyRoot := filepath.Join(workRoot, "decoy")
	if err := writeDecoys(decoyRoot); err != nil {
		return Run{}, err
	}
	if err := os.WriteFile(filepath.Join(workRoot, "probe.cjs"), probeScript, 0o644); err != nil {
		return Run{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	script := filepath.Join(sampleDir, entry)
	args := []string{
		"--permission",
		"--allow-fs-read=" + workRoot,
		"--allow-fs-read=" + sampleDir,
		filepath.Join(workRoot, "probe.cjs"),
		script,
	}
	cmd := exec.CommandContext(ctx, node, args...)
	cmd.Env = append(os.Environ(),
		"HOME="+decoyRoot,
		"USERPROFILE="+decoyRoot,
		"OPAL_REHEARSAL_ROOT="+workRoot,
		"NODE_NO_WARNINGS=1",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	runErr := cmd.Run()
	duration := time.Since(start).Milliseconds()

	run := Run{
		ID:         "r1",
		Provider:   "node-rehearsal",
		Recipe:     "rehearsal-fixture",
		Status:     "completed",
		DurationMS: duration,
		Note:       RehearsalNote,
	}
	sc := bufio.NewScanner(&stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		var line probeLine
		if json.Unmarshal(sc.Bytes(), &line) != nil || line.Event == "" {
			continue
		}
		run.Events = append(run.Events, Event{
			ID:      fmt.Sprintf("E-%03d", len(run.Events)+1),
			AtMS:    line.AtMS,
			Kind:    strings.ReplaceAll(line.Event, "_", "-"),
			Summary: summarize(line),
		})
	}
	if runErr != nil && len(run.Events) == 0 {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = runErr.Error()
		}
		return Run{}, fmt.Errorf("rehearsal failed: %s", msg)
	}
	if len(run.Events) == 0 {
		return Run{}, errors.New("rehearsal produced no events")
	}
	return run, nil
}

func summarize(line probeLine) string {
	switch line.Event {
	case "decoy_read":
		return "Read decoy file " + line.Path
	case "process_blocked":
		text := "Child process blocked: " + line.Call
		if line.Command != "" {
			text += " (" + line.Command + ")"
		}
		return text
	case "network_blocked":
		return "Network blocked: " + strings.ToUpper(line.Protocol) + " " + line.Target
	default:
		return line.Event
	}
}

func writeDecoys(root string) error {
	files := map[string]string{
		filepath.Join("Documents", "taxes.pdf"): "%PDF-1.4 decoy document; not a real tax record\n",
		filepath.Join(".aws", "credentials"):    "[default]\naws_access_key_id = AKIADECOYNOTREAL\naws_secret_access_key = decoy\n",
		filepath.Join(".ssh", "id_rsa"):         "-----BEGIN OPENSSH PRIVATE KEY-----\nDECOY\n-----END OPENSSH PRIVATE KEY-----\n",
	}
	for rel, body := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}
