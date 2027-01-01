package av

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type Result struct {
	Engine    string `json:"engine"`
	Verdict   string `json:"verdict"`
	Detection string `json:"detection,omitempty"`
	ExitCode  int    `json:"exit_code"`
	Summary   string `json:"summary"`
	ScannedAt string `json:"scanned_at"`
}

// Engine returns the host antivirus adapter available on this machine, or "".
func Engine() string {
	if runtime.GOOS == "windows" {
		if defenderPath() != "" {
			return "Windows Defender"
		}
		return ""
	}
	if _, err := exec.LookPath("clamscan"); err == nil {
		return "ClamAV"
	}
	return ""
}

func defenderPath() string {
	for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")} {
		if base == "" {
			continue
		}
		p := filepath.Join(base, "Windows Defender", "MpCmdRun.exe")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// Scan asks the host antivirus to scan one file. It never remediates: Defender
// runs with -DisableRemediation. AV results are one signal, not a verdict.
func Scan(ctx context.Context, path string) (Result, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	if runtime.GOOS == "windows" {
		mp := defenderPath()
		if mp == "" {
			return Result{}, errors.New("Windows Defender command line scanner was not found")
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, mp, "-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation")
		out, err := cmd.CombinedOutput()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else {
				return Result{}, fmt.Errorf("run Windows Defender: %w", err)
			}
		}
		verdict, detection, summary := parseDefenderOutput(code, string(out))
		return Result{Engine: "Windows Defender", Verdict: verdict, Detection: detection, ExitCode: code, Summary: summary, ScannedAt: now}, nil
	}

	clam, err := exec.LookPath("clamscan")
	if err != nil {
		return Result{}, errors.New("no host AV bridge is available; install ClamAV for Linux/macOS")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, clam, "--no-summary", path)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			return Result{}, fmt.Errorf("run clamscan: %w", err)
		}
	}
	verdict := "unknown"
	detection := ""
	switch code {
	case 0:
		verdict = "no-threat"
	case 1:
		verdict = "threat"
		detection = lastNonEmptyLine(string(out))
	}
	return Result{Engine: "ClamAV", Verdict: verdict, Detection: detection, ExitCode: code, Summary: lastNonEmptyLine(string(out)), ScannedAt: now}, nil
}

func parseDefenderOutput(exitCode int, output string) (verdict, detection, summary string) {
	lines := nonEmptyLines(output)
	summary = ""
	for _, line := range lines {
		lower := strings.ToLower(line)
		if summary == "" || strings.Contains(lower, "found") {
			summary = line
		}
	}
	if summary == "" {
		summary = fmt.Sprintf("MpCmdRun exited with code %d", exitCode)
	}
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(lower, "found no threats"):
		return "no-threat", "", summary
	case exitCode == 0 && !strings.Contains(lower, "found"):
		return "no-threat", "", summary
	default:
		detection = summary
		return "threat", detection, summary
	}
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func lastNonEmptyLine(s string) string {
	lines := nonEmptyLines(s)
	if len(lines) == 0 {
		return ""
	}
	return lines[len(lines)-1]
}
