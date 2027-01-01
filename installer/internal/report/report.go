package report

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"strings"

	"github.com/getopal/opal/installer/internal/analyze"
	"github.com/getopal/opal/installer/internal/av"
	"github.com/getopal/opal/installer/internal/lab"
	"github.com/getopal/opal/installer/internal/store"
)

//go:embed templates/report.html.tmpl
var htmlTemplates embed.FS

type Assessment struct {
	Outcome       string   `json:"outcome"`
	CapabilityGap string   `json:"capability_gap"`
	Summary       string   `json:"summary"`
	Coverage      []string `json:"coverage"`
	Unknowns      []string `json:"unknowns"`
}

type Report struct {
	Case        store.Case       `json:"case"`
	GeneratedAt string           `json:"generated_at"`
	Assessment  Assessment       `json:"assessment"`
	Analysis    analyze.Analysis `json:"analysis"`
	AV          []av.Result      `json:"av,omitempty"`
	LabRuns     []lab.Run        `json:"lab_runs,omitempty"`
}

type Input struct {
	Case        store.Case
	Analysis    analyze.Analysis
	AV          []av.Result
	LabRuns     []lab.Run
	GeneratedAt string
}

func Build(in Input) Report {
	r := Report{
		Case:        in.Case,
		GeneratedAt: in.GeneratedAt,
		Analysis:    in.Analysis,
		AV:          in.AV,
		LabRuns:     in.LabRuns,
	}
	var high, medium, low, info int
	for _, f := range in.Analysis.Findings {
		switch f.Severity {
		case "high":
			high++
		case "medium":
			medium++
		case "low":
			low++
		default:
			info++
		}
	}

	switch {
	case in.Analysis.FileCount == 0:
		r.Assessment.Outcome = "Inconclusive"
		r.Assessment.CapabilityGap = "none"
		r.Assessment.Summary = "No files were available for inspection."
	case high > 0:
		r.Assessment.Outcome = "Observed capability gap"
		r.Assessment.CapabilityGap = "high"
		r.Assessment.Summary = fmt.Sprintf("Static inspection found %d high-severity indicator(s) across %d file(s). These are visible capabilities, not proof of execution.", high, in.Analysis.FileCount)
	case medium > 0:
		r.Assessment.Outcome = "Indicators found"
		r.Assessment.CapabilityGap = "medium"
		r.Assessment.Summary = fmt.Sprintf("Static inspection found %d medium-severity indicator(s) and no high-severity indicators across %d file(s).", medium, in.Analysis.FileCount)
	case low > 0:
		r.Assessment.Outcome = "Indicators found"
		r.Assessment.CapabilityGap = "low"
		r.Assessment.Summary = fmt.Sprintf("Static inspection found %d low-severity indicator(s) and no high- or medium-severity indicators across %d file(s).", low, in.Analysis.FileCount)
	default:
		r.Assessment.Outcome = "No gap observed within static coverage"
		r.Assessment.CapabilityGap = "none"
		r.Assessment.Summary = fmt.Sprintf("No indicator rules matched across %d file(s). This does not establish that the target is safe.", in.Analysis.FileCount)
	}

	r.Assessment.Coverage = []string{
		"Static inspection of the vault copy only; the original target was never modified.",
		"Source patterns, manifests, PDF markers, and PE/ELF imports are keyword or marker based and can be evaded by obfuscation, encryption, or packing.",
	}
	hasQEMU := false
	for _, run := range in.LabRuns {
		if run.Provider == "qemu" {
			hasQEMU = true
		}
	}
	if hasQEMU {
		r.Assessment.Unknowns = []string{
			"Behavior outside the observed run-script execution in the Linux guest.",
			"Network contacts and callbacks, because the guest has no network device.",
			"Signer identity, reputation, and distribution history.",
		}
	} else {
		r.Assessment.Unknowns = []string{
			"Runtime behavior on a real operating system.",
			"Network contacts, dropped files, and persistence changes during execution.",
			"Signer identity, reputation, and distribution history.",
		}
	}
	for _, result := range in.AV {
		text := fmt.Sprintf("Local antivirus (%s): %s", result.Engine, result.Verdict)
		if result.Detection != "" {
			text += " — " + result.Detection
		}
		text += ". AV is one signal, not a verdict."
		r.Assessment.Coverage = append(r.Assessment.Coverage, text)
	}
	if len(in.LabRuns) == 0 {
		r.Assessment.Coverage = append(r.Assessment.Coverage, "No isolation lab was used; the target was not executed.")
	}
	for _, run := range in.LabRuns {
		switch run.Provider {
		case "node-rehearsal":
			r.Assessment.Coverage = append(r.Assessment.Coverage, "A synthetic rehearsal fixture was executed under Node permission mode; this is not an isolation boundary for untrusted targets.")
		case "qemu":
			r.Assessment.Coverage = append(r.Assessment.Coverage, fmt.Sprintf("Lab run %s executed the target with recipe %s in a disposable QEMU Linux guest; there were no host mounts. Fake DNS/HTTP traffic was logged and direct egress was blocked.", run.ID, run.Recipe))
		default:
			r.Assessment.Coverage = append(r.Assessment.Coverage, fmt.Sprintf("Lab run %s used provider %s (recipe %s).", run.ID, run.Provider, run.Recipe))
		}
	}
	return r
}

func (r Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Opal report: %s\n\n", r.Case.Name)
	fmt.Fprintf(&b, "- Case: `%s`\n", r.Case.ID)
	fmt.Fprintf(&b, "- Target: `%s`\n", r.Case.Target)
	fmt.Fprintf(&b, "- Kind: %s\n", r.Case.Kind)
	fmt.Fprintf(&b, "- SHA-256: `%s`\n", r.Case.SHA256)
	fmt.Fprintf(&b, "- Size: %d bytes\n", r.Case.Size)
	fmt.Fprintf(&b, "- Generated: %s\n\n", r.GeneratedAt)

	b.WriteString("## Assessment\n\n")
	fmt.Fprintf(&b, "**Outcome:** %s\n\n", r.Assessment.Outcome)
	fmt.Fprintf(&b, "**Capability gap:** %s\n\n", r.Assessment.CapabilityGap)
	fmt.Fprintf(&b, "%s\n\n", r.Assessment.Summary)

	b.WriteString("## Claim\n\n")
	if len(r.Analysis.Claims) == 0 {
		b.WriteString("No stated purpose was found in the inspected manifests or documentation.\n\n")
	} else {
		for _, claim := range r.Analysis.Claims {
			fmt.Fprintf(&b, "- %s\n", md(claim))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Findings\n\n")
	if len(r.Analysis.Findings) == 0 {
		b.WriteString("No findings matched the installed rules.\n\n")
	}
	for _, f := range r.Analysis.Findings {
		fmt.Fprintf(&b, "### %s · %s\n\n", f.ID, f.Title)
		fmt.Fprintf(&b, "`%s` · `%s`\n\n", f.Severity, f.Category)
		fmt.Fprintf(&b, "%s\n\n", f.Summary)
		for _, ev := range f.Evidence {
			loc := md(ev.Location())
			text := md(ev.Text())
			if text != "" {
				fmt.Fprintf(&b, "- `%s` — %s\n", loc, text)
			} else {
				fmt.Fprintf(&b, "- `%s`\n", loc)
			}
		}
		if len(f.Evidence) > 0 {
			b.WriteString("\n")
		}
	}

	if len(r.Analysis.Endpoints) > 0 {
		b.WriteString("## Endpoints\n\n")
		for _, u := range r.Analysis.Endpoints {
			fmt.Fprintf(&b, "- `%s`\n", md(u))
		}
		b.WriteString("\n")
	}

	if len(r.AV) > 0 {
		b.WriteString("## Local antivirus\n\n")
		for _, result := range r.AV {
			fmt.Fprintf(&b, "- **%s** — `%s` (exit %d, scanned %s)", result.Engine, result.Verdict, result.ExitCode, result.ScannedAt)
			if result.Detection != "" {
				fmt.Fprintf(&b, ": %s", md(result.Detection))
			}
			b.WriteString("\n")
		}
		b.WriteString("\nAV is one signal, not a verdict. It cannot prove a target is safe.\n\n")
	}

	if len(r.LabRuns) > 0 {
		b.WriteString("## Lab runs\n\n")
		for _, run := range r.LabRuns {
			fmt.Fprintf(&b, "### %s · %s · %s\n\n", run.ID, run.Provider, run.Status)
			if run.Note != "" {
				fmt.Fprintf(&b, "> %s\n\n", run.Note)
			}
			if len(run.Events) == 0 {
				b.WriteString("No events were recorded.\n\n")
			}
			for _, ev := range run.Events {
				fmt.Fprintf(&b, "- `%s` +%d ms · `%s` — %s\n", ev.ID, ev.AtMS, ev.Kind, md(ev.Summary))
			}
			b.WriteString("\n")
		}
	}

	b.WriteString("## Coverage\n\n")
	for _, c := range r.Assessment.Coverage {
		fmt.Fprintf(&b, "- %s\n", c)
	}
	b.WriteString("\n## Unknowns\n\n")
	for _, u := range r.Assessment.Unknowns {
		fmt.Fprintf(&b, "- %s\n", u)
	}
	if len(r.Analysis.Notes) > 0 {
		b.WriteString("\n## Analyzer notes\n\n")
		for _, n := range r.Analysis.Notes {
			fmt.Fprintf(&b, "- %s\n", md(n))
		}
	}
	b.WriteString("\n")
	return b.String()
}

func (r Report) HTML() (string, error) {
	tmpl, err := template.ParseFS(htmlTemplates, "templates/report.html.tmpl")
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, r); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func md(s string) string {
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.Join(strings.Fields(s), " ")
	return s
}
