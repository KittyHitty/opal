package app

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"time"

	"github.com/getopal/opal/installer/internal/av"
	"github.com/getopal/opal/installer/internal/store"
)

type avScanResult struct {
	CaseID        string    `json:"case_id"`
	AV            av.Result `json:"av"`
	Outcome       string    `json:"outcome"`
	CapabilityGap string    `json:"capability_gap"`
	ReportMD      string    `json:"report_md"`
	ReportHTML    string    `json:"report_html"`
	ReportJSON    string    `json:"report_json"`
}

func (a *app) avCmd(args []string) int {
	if len(args) == 0 || args[0] != "scan" {
		return a.fail(errors.New("usage: opal av scan --case <case-id> [--json]"))
	}
	fs := flag.NewFlagSet("av scan", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	caseID := fs.String("case", "", "case id")
	asJSON := fs.Bool("json", false, "print JSON")
	fs.Usage = func() { fmt.Fprintln(a.errOut, "Usage: opal av scan --case <case-id> [--json]") }
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 || *caseID == "" {
		return a.fail(errors.New("usage: opal av scan --case <case-id> [--json]"))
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
		return a.fail(errors.New("av scan requires a single-file case"))
	}
	if engine := av.Engine(); engine == "" {
		return a.fail(errors.New("no host AV bridge is available (Windows Defender or ClamAV not found)"))
	}
	sample := h.SamplePath(c)
	fmt.Fprintf(a.errOut, "opal: asking host antivirus to scan %s; the sample copy leaves the lab for this scan\n", filepath.Base(sample))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	result, err := av.Scan(ctx, sample)
	cancel()
	if err != nil {
		return a.fail(err)
	}
	caseDir := h.CaseDir(c.ID)
	existing, err := loadAV(caseDir)
	if err != nil {
		return a.fail(err)
	}
	updated := make([]av.Result, 0, len(existing)+1)
	for _, old := range existing {
		if old.Engine != result.Engine {
			updated = append(updated, old)
		}
	}
	updated = append(updated, result)
	if err := store.WriteJSON(filepath.Join(caseDir, "av.json"), updated); err != nil {
		return a.fail(err)
	}
	h.AppendAudit("av-scan", map[string]any{"case": c.ID, "engine": result.Engine, "verdict": result.Verdict})
	summary, rep, err := analyzeCase(h, c)
	if err != nil {
		return a.fail(err)
	}
	out := avScanResult{
		CaseID: c.ID, AV: result,
		Outcome: rep.Assessment.Outcome, CapabilityGap: rep.Assessment.CapabilityGap,
		ReportMD: summary.ReportMD, ReportHTML: summary.ReportHTML, ReportJSON: summary.ReportJSON,
	}
	if *asJSON {
		if err := a.printJSON(out); err != nil {
			return a.fail(err)
		}
		return 0
	}
	fmt.Fprintf(a.out, "AV: %s\n", result.Engine)
	fmt.Fprintf(a.out, "Verdict: %s (exit %d)\n", result.Verdict, result.ExitCode)
	if result.Summary != "" {
		fmt.Fprintf(a.out, "Summary: %s\n", result.Summary)
	}
	fmt.Fprintln(a.out, "AV is one signal, not a verdict.")
	fmt.Fprintf(a.out, "Report: %s\n", summary.ReportMD)
	return 0
}
