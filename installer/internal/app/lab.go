package app

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/getopal/opal/installer/internal/agent"
	"github.com/getopal/opal/installer/internal/lab"
	"github.com/getopal/opal/installer/internal/store"
)

type labRunResult struct {
	CaseID        string  `json:"case_id"`
	Run           lab.Run `json:"run"`
	Outcome       string  `json:"outcome"`
	CapabilityGap string  `json:"capability_gap"`
	FindingCount  int     `json:"finding_count"`
	ReportMD      string  `json:"report_md"`
	ReportHTML    string  `json:"report_html"`
	ReportJSON    string  `json:"report_json"`
}

func (a *app) labCmd(args []string) int {
	if len(args) == 0 {
		return a.fail(errors.New("usage: opal lab <status|install|canary|run|remove> ..."))
	}
	switch args[0] {
	case "status":
		return a.labStatus(args[1:])
	case "install":
		return a.labInstall(args[1:])
	case "canary":
		return a.labCanary(args[1:])
	case "run":
		return a.labRun(args[1:])
	case "remove":
		return a.labRemove(args[1:])
	default:
		return a.fail(fmt.Errorf("unknown lab subcommand %q", args[0]))
	}
}

func (a *app) labStatus(args []string) int {
	if err := requireNoArgs("lab status", args); err != nil {
		return a.fail(err)
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	b, err := lab.LoadQEMU(h.Root)
	if err != nil {
		fmt.Fprintln(a.out, "qemu lab: not installed")
		return 1
	}
	fmt.Fprintln(a.out, "qemu lab: installed")
	fmt.Fprintf(a.out, "version: %s\n", b.Version)
	fmt.Fprintf(a.out, "directory: %s\n", b.Dir)
	fmt.Fprintf(a.out, "qemu: %s\n", b.QEMU)
	fmt.Fprintf(a.out, "kernel: %s\n", b.Kernel)
	fmt.Fprintf(a.out, "busybox: %s\n", b.Busybox)
	fmt.Fprintf(a.out, "guest: %s\n", b.Guest)
	return 0
}

func (a *app) labInstall(args []string) int {
	if err := requireNoArgs("lab install", args); err != nil {
		return a.fail(err)
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	lock, err := h.LoadLock()
	if err != nil {
		return a.fail(err)
	}
	userHome, err := agent.UserHome()
	if err != nil {
		return a.fail(err)
	}
	if err := a.provisionQEMU(h, &lock, userHome); err != nil {
		return a.fail(err)
	}
	if _, err := syncHome(h, lock, userHome); err != nil {
		return a.fail(err)
	}
	fmt.Fprintln(a.out, "QEMU lab installed and verified; run-script recipe is enabled.")
	return 0
}

func (a *app) labCanary(args []string) int {
	fs := flag.NewFlagSet("lab canary", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseBoolFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return a.fail(errors.New("usage: opal lab canary [--json]"))
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	b, err := lab.LoadQEMU(h.Root)
	if err != nil {
		return a.fail(err)
	}
	result, err := a.runCanary(h, b)
	if err != nil {
		return a.fail(err)
	}
	if *asJSON {
		if err := a.printJSON(result); err != nil {
			return a.fail(err)
		}
		return exitForChecks(result.Checks)
	}
	a.printCanary(result)
	return exitForChecks(result.Checks)
}

func (a *app) labRun(args []string) int {
	fs := flag.NewFlagSet("lab run", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	caseID := fs.String("case", "", "case id")
	recipe := fs.String("recipe", "", "recipe name (run-script or run-binary)")
	asJSON := fs.Bool("json", false, "print JSON")
	fs.Usage = func() {
		fmt.Fprintln(a.errOut, "Usage: opal lab run --case <case-id> --recipe run-script|run-binary [--json]")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 || *caseID == "" || *recipe == "" {
		return a.fail(errors.New("usage: opal lab run --case <case-id> --recipe run-script|run-binary [--json]"))
	}
	if *recipe != "run-script" && *recipe != "run-binary" {
		return a.fail(fmt.Errorf("unsupported recipe %q; available recipes: run-script, run-binary", *recipe))
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	c, err := loadCase(h, *caseID)
	if err != nil {
		return a.fail(err)
	}
	if c.Kind != "file" {
		return a.fail(errors.New("lab recipes require a single file, not a directory or archive"))
	}
	sample := h.SamplePath(c)
	b, err := lab.LoadQEMU(h.Root)
	if err != nil {
		return a.fail(err)
	}
	workRoot, err := os.MkdirTemp(filepath.Join(h.Root, "cache"), "run-*")
	if err != nil {
		return a.fail(err)
	}
	defer os.RemoveAll(workRoot)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	var run lab.Run
	switch *recipe {
	case "run-script":
		if !isShellScript(sample) {
			cancel()
			return a.fail(errors.New("run-script requires a .sh file or a script with a shell shebang"))
		}
		script, readErr := os.ReadFile(sample)
		if readErr != nil {
			cancel()
			return a.fail(readErr)
		}
		if len(script) > 256<<10 {
			cancel()
			return a.fail(errors.New("script is larger than 256 KB"))
		}
		run, err = b.RunScript(ctx, script, workRoot, 60*time.Second)
	case "run-binary":
		data, readErr := os.ReadFile(sample)
		if readErr != nil {
			cancel()
			return a.fail(readErr)
		}
		if len(data) > 64<<20 {
			cancel()
			return a.fail(errors.New("binary is larger than 64 MB"))
		}
		if !isELF64X86_64(data) {
			cancel()
			return a.fail(errors.New("run-binary requires an x86_64 ELF64 binary; Windows PE and macOS Mach-O binaries need a different guest lab"))
		}
		run, err = b.RunBinary(ctx, data, workRoot, 60*time.Second)
	}
	cancel()
	if err != nil {
		return a.fail(err)
	}
	caseDir := h.CaseDir(c.ID)
	runs, err := loadLabRuns(caseDir)
	if err != nil {
		return a.fail(err)
	}
	run.ID = fmt.Sprintf("r%d", len(runs)+1)
	runs = append(runs, run)
	if err := saveLabRuns(caseDir, runs); err != nil {
		return a.fail(err)
	}
	result, rep, err := analyzeCase(h, c)
	if err != nil {
		return a.fail(err)
	}
	out := labRunResult{
		CaseID: c.ID, Run: run, Outcome: rep.Assessment.Outcome,
		CapabilityGap: rep.Assessment.CapabilityGap, FindingCount: len(rep.Analysis.Findings),
		ReportMD: result.ReportMD, ReportHTML: result.ReportHTML, ReportJSON: result.ReportJSON,
	}
	if *asJSON {
		if err := a.printJSON(out); err != nil {
			return a.fail(err)
		}
		return 0
	}
	a.printResult(result, rep, false)
	fmt.Fprintf(a.out, "\nLab run %s (%s, %s, %s)\n", run.ID, run.Provider, run.Recipe, run.Status)
	for _, ev := range run.Events {
		fmt.Fprintf(a.out, "  %s +%dms  %-14s %s\n", ev.ID, ev.AtMS, ev.Kind, ev.Summary)
	}
	return 0
}

func (a *app) labRemove(args []string) int {
	if err := requireNoArgs("lab remove", args); err != nil {
		return a.fail(err)
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	lock, err := h.LoadLock()
	if err != nil {
		return a.fail(err)
	}
	if err := os.RemoveAll(filepath.Join(h.Root, "labs")); err != nil {
		return a.fail(err)
	}
	lock.Labs = []string{}
	lock.Mode = "static"
	if err := h.SaveLock(lock); err != nil {
		return a.fail(err)
	}
	userHome, err := agent.UserHome()
	if err != nil {
		return a.fail(err)
	}
	if _, err := syncHome(h, lock, userHome); err != nil {
		return a.fail(err)
	}
	fmt.Fprintln(a.out, "QEMU lab removed. Opal is static-only again.")
	return 0
}

func (a *app) provisionQEMU(h store.Home, lock *store.Lock, userHome string) error {
	guest := locateGuestSource(h)
	if guest == "" {
		return fmt.Errorf("guest observer %s was not found next to the opal binary; use a release archive that includes it", lab.GuestBinaryName)
	}
	fmt.Fprintln(a.out, "lab: preparing QEMU Linux guest (Windows first run downloads about 190 MB for QEMU)...")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	logf := func(format string, args ...any) {
		fmt.Fprintf(a.errOut, "opal: "+format+"\n", args...)
	}
	b, err := lab.InstallQEMU(ctx, h.Root, guest, logf)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out, "lab: running isolation canary...")
	result, err := a.runCanary(h, b)
	if err != nil {
		return err
	}
	a.printCanary(result)
	if exitForChecks(result.Checks) != 0 {
		return errors.New("isolation canary failed")
	}
	lock.Labs = []string{"qemu"}
	lock.Mode = "qemu"
	if err := h.SaveLock(*lock); err != nil {
		return err
	}
	return nil
}

func (a *app) runCanary(h store.Home, b lab.QEMUBackend) (lab.CanaryResult, error) {
	workRoot, err := os.MkdirTemp(filepath.Join(h.Root, "cache"), "canary-*")
	if err != nil {
		return lab.CanaryResult{}, err
	}
	defer os.RemoveAll(workRoot)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	return b.Canary(ctx, workRoot)
}

func (a *app) printCanary(result lab.CanaryResult) {
	for _, c := range result.Checks {
		mark := "[ok]"
		if !c.OK {
			mark = "[!!]"
		}
		fmt.Fprintf(a.out, "%s %-28s %s\n", mark, c.Name, c.Detail)
	}
	fmt.Fprintf(a.out, "guest: %s (%d events, %d ms)\n", result.Run.Note, len(result.Run.Events), result.Run.DurationMS)
}

func exitForChecks(checks []lab.CanaryCheck) int {
	for _, c := range checks {
		if !c.OK {
			return 1
		}
	}
	return 0
}

func locateGuestSource(h store.Home) string {
	if v := os.Getenv("OPAL_GUEST_BINARY"); v != "" {
		if fileExists(v) {
			return v
		}
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, name := range []string{lab.GuestBinaryName, "opal-guest"} {
			p := filepath.Join(dir, name)
			if fileExists(p) {
				return p
			}
		}
	}
	existing := filepath.Join(lab.QEMUDir(h.Root), "assets", "opal-guest")
	if fileExists(existing) {
		return existing
	}
	return ""
}

func isELF64X86_64(data []byte) bool {
	if len(data) < 20 || string(data[:4]) != "\x7fELF" {
		return false
	}
	if data[4] != 2 || data[5] != 1 { // ELFCLASS64, little endian
		return false
	}
	return binary.LittleEndian.Uint16(data[18:20]) == 62 // EM_X86_64
}

func isShellScript(path string) bool {
	if strings.EqualFold(filepath.Ext(path), ".sh") {
		return true
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) < 2 || data[0] != '#' || data[1] != '!' {
		return false
	}
	line := strings.ToLower(strings.SplitN(string(data[:min(len(data), 120)]), "\n", 2)[0])
	return strings.Contains(line, "sh") || strings.Contains(line, "bash") || strings.Contains(line, "ash")
}
