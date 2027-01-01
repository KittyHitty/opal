package app

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getopal/opal/installer/internal/demoassets"
	"github.com/getopal/opal/installer/internal/report"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestInstallAnalyzeAndDemo(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	user := filepath.Join(root, "user")
	t.Setenv("OPAL_HOME", home)
	t.Setenv("OPAL_USER_HOME", user)

	code, out, errOut := run(t, "install", "--yes", "--static-only", "--agents", "opencode,claude")
	if code != 0 {
		t.Fatalf("install failed (%d): %s%s", code, out, errOut)
	}
	if !strings.Contains(out, "Installed.") {
		t.Fatalf("install output missing confirmation:\n%s", out)
	}
	for _, name := range []string{"AGENTS.md", "INSTRUCTIONS.md", "GUIDE.md", "agent/SKILL.md", "policy.json", "lock.json"} {
		if _, err := os.Stat(filepath.Join(home, filepath.FromSlash(name))); err != nil {
			t.Errorf("missing %s: %v", name, err)
		}
	}
	for _, path := range []string{
		filepath.Join(user, ".config", "opencode", "skills", "opal", "SKILL.md"),
		filepath.Join(user, ".claude", "skills", "opal", "SKILL.md"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("missing adapter %s: %v", path, err)
		}
	}

	if code, out, errOut = run(t, "doctor"); code != 0 {
		t.Fatalf("doctor failed (%d):\n%s%s", code, out, errOut)
	}
	if code, _, errOut = run(t, "sync"); code != 0 {
		t.Fatalf("sync failed (%d): %s", code, errOut)
	}

	target := filepath.Join(root, "target")
	if err := demoassets.Write(target); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = run(t, "analyze", target, "--json")
	if code != 0 {
		t.Fatalf("analyze failed (%d): %s%s", code, out, errOut)
	}
	var result analysisResult
	if err := json.Unmarshal([]byte(out), &result); err != nil {
		t.Fatalf("analyze json: %v\n%s", err, out)
	}
	if result.Outcome != "Observed capability gap" || result.CapabilityGap != "high" {
		t.Fatalf("unexpected assessment: %+v", result)
	}
	for _, path := range []string{result.ReportMD, result.ReportHTML, result.ReportJSON} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("report missing %s: %v", path, err)
		}
	}
	html, err := os.ReadFile(result.ReportHTML)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "<!doctype html>") || !strings.Contains(string(html), "Prompt-injection text aimed at AI agents") {
		t.Error("HTML report is missing expected content")
	}

	if _, err := exec.LookPath("node"); err == nil {
		code, out, errOut = run(t, "demo", "--json")
		if code != 0 {
			t.Fatalf("demo failed (%d): %s%s", code, out, errOut)
		}
		var demoResult analysisResult
		if err := json.Unmarshal([]byte(out), &demoResult); err != nil {
			t.Fatalf("demo json: %v\n%s", err, out)
		}
		var rep report.Report
		data, err := os.ReadFile(demoResult.ReportJSON)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &rep); err != nil {
			t.Fatal(err)
		}
		if len(rep.LabRuns) != 1 || rep.LabRuns[0].Provider != "node-rehearsal" || len(rep.LabRuns[0].Events) < 4 {
			t.Fatalf("unexpected demo lab runs: %+v", rep.LabRuns)
		}
	}

	playbookDir := filepath.Join(home, "custom", "playbooks")
	if err := os.MkdirAll(playbookDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(playbookDir, "team.md"), []byte("Team playbook: verify install hooks first."), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut = run(t, "sync"); code != 0 {
		t.Fatalf("sync after custom playbook failed (%d): %s", code, errOut)
	}
	instructions, err := os.ReadFile(filepath.Join(home, "INSTRUCTIONS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(instructions), "Team playbook: verify install hooks first.") {
		t.Error("custom playbook was not merged into INSTRUCTIONS.md")
	}
}
