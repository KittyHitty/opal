package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/getopal/opal/installer/internal/analyze"
	"github.com/getopal/opal/installer/internal/av"
	"github.com/getopal/opal/installer/internal/demoassets"
	"github.com/getopal/opal/installer/internal/lab"
	"github.com/getopal/opal/installer/internal/report"
	"github.com/getopal/opal/installer/internal/store"
)

type analysisResult struct {
	CaseID        string `json:"case_id"`
	CaseDir       string `json:"case_dir"`
	Outcome       string `json:"outcome"`
	CapabilityGap string `json:"capability_gap"`
	FindingCount  int    `json:"finding_count"`
	ReportMD      string `json:"report_md"`
	ReportHTML    string `json:"report_html"`
	ReportJSON    string `json:"report_json"`
}

type caseListing struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	CreatedAt string `json:"created_at"`
	CaseDir   string `json:"case_dir"`
}

func (a *app) analyze(args []string) int {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	asJSON := fs.Bool("json", false, "print JSON")
	fs.Usage = func() { fmt.Fprintln(a.errOut, "Usage: opal analyze <path> [--json]") }
	if err := parseBoolFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		return a.fail(errors.New("usage: opal analyze <path> [--json]"))
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	c, err := h.Open(fs.Arg(0))
	if err != nil {
		return a.fail(err)
	}
	result, rep, err := analyzeCase(h, c)
	if err != nil {
		return a.fail(err)
	}
	return a.printResult(result, rep, *asJSON)
}

func (a *app) caseCmd(args []string) int {
	if len(args) == 0 {
		return a.fail(errors.New("usage: opal case <open|analyze|list|show> ..."))
	}
	switch args[0] {
	case "open":
		return a.caseOpen(args[1:])
	case "analyze":
		return a.caseAnalyze(args[1:])
	case "list":
		return a.caseList(args[1:])
	case "show":
		return a.caseShow(args[1:])
	default:
		return a.fail(fmt.Errorf("unknown case subcommand %q", args[0]))
	}
}

func (a *app) caseOpen(args []string) int {
	fs := flag.NewFlagSet("case open", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseBoolFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		return a.fail(errors.New("usage: opal case open <path> [--json]"))
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	c, err := h.Open(fs.Arg(0))
	if err != nil {
		return a.fail(err)
	}
	info := struct {
		store.Case
		CaseDir string `json:"case_dir"`
		Sample  string `json:"sample"`
	}{Case: c, CaseDir: h.CaseDir(c.ID), Sample: h.SamplePath(c)}
	if *asJSON {
		if err := a.printJSON(info); err != nil {
			return a.fail(err)
		}
		return 0
	}
	fmt.Fprintf(a.out, "Opened case %s\n", c.ID)
	fmt.Fprintf(a.out, "sample: %s\n", info.Sample)
	fmt.Fprintf(a.out, "sha256: %s\n", c.SHA256)
	fmt.Fprintf(a.out, "next: opal case analyze %s\n", c.ID)
	return 0
}

func (a *app) caseAnalyze(args []string) int {
	fs := flag.NewFlagSet("case analyze", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseBoolFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		return a.fail(errors.New("usage: opal case analyze <case-id> [--json]"))
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	c, err := loadCase(h, fs.Arg(0))
	if err != nil {
		return a.fail(err)
	}
	result, rep, err := analyzeCase(h, c)
	if err != nil {
		return a.fail(err)
	}
	return a.printResult(result, rep, *asJSON)
}

func (a *app) caseList(args []string) int {
	fs := flag.NewFlagSet("case list", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseBoolFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return a.fail(errors.New("usage: opal case list [--json]"))
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	cases, err := h.ListCases()
	if err != nil {
		return a.fail(err)
	}
	listings := make([]caseListing, 0, len(cases))
	for _, c := range cases {
		listings = append(listings, caseListing{
			ID: c.ID, Name: c.Name, Kind: c.Kind, Size: c.Size,
			SHA256: c.SHA256, CreatedAt: c.CreatedAt, CaseDir: h.CaseDir(c.ID),
		})
	}
	if *asJSON {
		if err := a.printJSON(listings); err != nil {
			return a.fail(err)
		}
		return 0
	}
	if len(listings) == 0 {
		fmt.Fprintln(a.out, "No cases.")
		return 0
	}
	for _, c := range listings {
		fmt.Fprintf(a.out, "%s  %-9s  %-10d  %s\n", c.ID, c.Kind, c.Size, c.Name)
	}
	return 0
}

func (a *app) caseShow(args []string) int {
	fs := flag.NewFlagSet("case show", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseBoolFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		return a.fail(errors.New("usage: opal case show <case-id> [--json]"))
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	c, err := loadCase(h, fs.Arg(0))
	if err != nil {
		return a.fail(err)
	}
	var rep report.Report
	if err := store.ReadJSON(filepath.Join(h.CaseDir(c.ID), "report.json"), &rep); err != nil {
		return a.fail(fmt.Errorf("case %s has no report yet; run `opal case analyze %s`", c.ID, c.ID))
	}
	if *asJSON {
		if err := a.printJSON(rep); err != nil {
			return a.fail(err)
		}
		return 0
	}
	result := analysisResult{
		CaseID: c.ID, CaseDir: h.CaseDir(c.ID),
		Outcome: rep.Assessment.Outcome, CapabilityGap: rep.Assessment.CapabilityGap,
		FindingCount: len(rep.Analysis.Findings),
		ReportMD:     filepath.Join(h.CaseDir(c.ID), "report.md"),
		ReportHTML:   filepath.Join(h.CaseDir(c.ID), "report.html"),
		ReportJSON:   filepath.Join(h.CaseDir(c.ID), "report.json"),
	}
	return a.printResult(result, rep, false)
}

func (a *app) demo(args []string) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseBoolFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return a.fail(errors.New("usage: opal demo [--json]"))
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	if err := h.Ensure(); err != nil {
		return a.fail(err)
	}
	fixtureDir := filepath.Join(h.Root, "cache", "demo-fixture")
	if err := os.RemoveAll(fixtureDir); err != nil {
		return a.fail(err)
	}
	if err := demoassets.Write(fixtureDir); err != nil {
		return a.fail(err)
	}
	c, err := h.Open(fixtureDir)
	if err != nil {
		return a.fail(err)
	}
	caseDir := h.CaseDir(c.ID)
	var runs []lab.Run

	nodeRoot := filepath.Join(h.Root, "cache", "rehearsal-"+c.ID)
	_ = os.RemoveAll(nodeRoot)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	run, runErr := lab.RunRehearsal(ctx, h.SamplePath(c), "postinstall.js", nodeRoot)
	cancel()
	_ = os.RemoveAll(nodeRoot)
	if runErr != nil {
		fmt.Fprintf(a.errOut, "demo: Node rehearsal skipped: %v\n", runErr)
	} else {
		runs = append(runs, run)
	}

	if lock, lockErr := h.LoadLock(); lockErr == nil && contains(lock.Labs, "qemu") {
		if b, labErr := lab.LoadQEMU(h.Root); labErr == nil {
			qemuRoot, tmpErr := os.MkdirTemp(filepath.Join(h.Root, "cache"), "demo-qemu-*")
			if tmpErr != nil {
				return a.fail(tmpErr)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			qrun, qerr := b.RunScript(ctx, []byte(lab.DemoGuestScript), qemuRoot, 60*time.Second)
			cancel()
			_ = os.RemoveAll(qemuRoot)
			if qerr != nil {
				fmt.Fprintf(a.errOut, "demo: QEMU run skipped: %v\n", qerr)
			} else {
				qrun.ID = fmt.Sprintf("r%d", len(runs)+1)
				runs = append(runs, qrun)
			}
		}
	}
	if len(runs) > 0 {
		if err := saveLabRuns(caseDir, runs); err != nil {
			return a.fail(err)
		}
	}
	result, rep, err := analyzeCase(h, c)
	if err != nil {
		return a.fail(err)
	}
	if *asJSON {
		if err := a.printJSON(result); err != nil {
			return a.fail(err)
		}
		return 0
	}
	a.printResult(result, rep, false)
	for _, r := range rep.LabRuns {
		fmt.Fprintf(a.out, "\nLab run %s (%s, %s)\n", r.ID, r.Provider, r.Status)
		fmt.Fprintf(a.out, "note: %s\n", r.Note)
		for _, ev := range r.Events {
			fmt.Fprintf(a.out, "  %s +%dms  %-16s %s\n", ev.ID, ev.AtMS, ev.Kind, ev.Summary)
		}
	}
	return 0
}

func (a *app) toolCmd(args []string) int {
	if len(args) == 0 || args[0] != "list" {
		return a.fail(errors.New("usage: opal tool list [--json]"))
	}
	fs := flag.NewFlagSet("tool list", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseBoolFlags(fs, args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return a.fail(errors.New("usage: opal tool list [--json]"))
	}
	tools := analyze.Tools()
	if *asJSON {
		if err := a.printJSON(tools); err != nil {
			return a.fail(err)
		}
		return 0
	}
	for _, t := range tools {
		fmt.Fprintf(a.out, "%-18s %s\n", t.Name, t.Description)
	}
	return 0
}

func analyzeCase(h store.Home, c store.Case) (analysisResult, report.Report, error) {
	caseDir := h.CaseDir(c.ID)
	sample := h.SamplePath(c)
	var analysis analyze.Analysis
	var err error

	if c.Kind == "directory" {
		analysis, err = analyze.AnalyzePath(sample, true)
	} else {
		unpacked := filepath.Join(caseDir, "unpacked")
		_ = os.RemoveAll(unpacked)
		isArchive, unpackErr := analyze.UnpackArchive(sample, unpacked)
		switch {
		case unpackErr != nil:
			analysis, err = analyze.AnalyzePath(sample, false)
			analysis.Notes = append(analysis.Notes, "archive unpack failed: "+unpackErr.Error())
		case isArchive:
			analysis, err = analyze.AnalyzePath(unpacked, true)
		default:
			analysis, err = analyze.AnalyzePath(sample, false)
		}
	}
	if err != nil {
		return analysisResult{}, report.Report{}, err
	}
	if err := store.WriteJSON(filepath.Join(caseDir, "analysis.json"), analysis); err != nil {
		return analysisResult{}, report.Report{}, err
	}
	runs, err := loadLabRuns(caseDir)
	if err != nil {
		return analysisResult{}, report.Report{}, err
	}
	avResults, err := loadAV(caseDir)
	if err != nil {
		return analysisResult{}, report.Report{}, err
	}
	rep := report.Build(report.Input{
		Case:        c,
		Analysis:    analysis,
		AV:          avResults,
		LabRuns:     runs,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	})
	html, err := rep.HTML()
	if err != nil {
		return analysisResult{}, report.Report{}, err
	}
	paths := map[string]string{
		"report.md":   filepath.Join(caseDir, "report.md"),
		"report.html": filepath.Join(caseDir, "report.html"),
		"report.json": filepath.Join(caseDir, "report.json"),
	}
	if err := os.WriteFile(paths["report.md"], []byte(rep.Markdown()), 0o644); err != nil {
		return analysisResult{}, report.Report{}, err
	}
	if err := os.WriteFile(paths["report.html"], []byte(html), 0o644); err != nil {
		return analysisResult{}, report.Report{}, err
	}
	if err := store.WriteJSON(paths["report.json"], rep); err != nil {
		return analysisResult{}, report.Report{}, err
	}
	h.AppendAudit("analyze", map[string]any{"case": c.ID, "outcome": rep.Assessment.Outcome, "gap": rep.Assessment.CapabilityGap})
	result := analysisResult{
		CaseID:        c.ID,
		CaseDir:       caseDir,
		Outcome:       rep.Assessment.Outcome,
		CapabilityGap: rep.Assessment.CapabilityGap,
		FindingCount:  len(rep.Analysis.Findings),
		ReportMD:      paths["report.md"],
		ReportHTML:    paths["report.html"],
		ReportJSON:    paths["report.json"],
	}
	return result, rep, nil
}

func (a *app) printResult(result analysisResult, rep report.Report, asJSON bool) int {
	if asJSON {
		if err := a.printJSON(result); err != nil {
			return a.fail(err)
		}
		return 0
	}
	fmt.Fprintf(a.out, "Case %s\n", result.CaseID)
	fmt.Fprintf(a.out, "Outcome: %s\n", result.Outcome)
	fmt.Fprintf(a.out, "Capability gap: %s\n", result.CapabilityGap)
	fmt.Fprintf(a.out, "Findings: %d\n", result.FindingCount)
	for _, f := range rep.Analysis.Findings {
		fmt.Fprintf(a.out, "  %s  %-6s  %-14s  %s\n", f.ID, f.Severity, f.Category, f.Title)
	}
	fmt.Fprintf(a.out, "Report: %s\n", result.ReportMD)
	fmt.Fprintf(a.out, "HTML:   %s\n", result.ReportHTML)
	return 0
}

func loadCase(h store.Home, id string) (store.Case, error) {
	if !store.ValidCaseID(id) {
		return store.Case{}, fmt.Errorf("invalid case id %q", id)
	}
	return store.LoadCase(h.CaseDir(id))
}

func loadLabRuns(caseDir string) ([]lab.Run, error) {
	path := filepath.Join(caseDir, "lab.json")
	if !fileExists(path) {
		return nil, nil
	}
	var runs []lab.Run
	if err := store.ReadJSON(path, &runs); err != nil {
		return nil, err
	}
	return runs, nil
}

func saveLabRuns(caseDir string, runs []lab.Run) error {
	return store.WriteJSON(filepath.Join(caseDir, "lab.json"), runs)
}

func loadAV(caseDir string) ([]av.Result, error) {
	path := filepath.Join(caseDir, "av.json")
	if !fileExists(path) {
		return nil, nil
	}
	var results []av.Result
	if err := store.ReadJSON(path, &results); err != nil {
		return nil, err
	}
	return results, nil
}
