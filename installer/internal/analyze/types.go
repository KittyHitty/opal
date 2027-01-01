package analyze

import (
	"fmt"
	"sort"
)

type Evidence struct {
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Excerpt string `json:"excerpt,omitempty"`
	Note    string `json:"note,omitempty"`
}

func (e Evidence) Location() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d", e.File, e.Line)
	}
	return e.File
}

func (e Evidence) Text() string {
	switch {
	case e.Excerpt != "" && e.Note != "":
		return e.Excerpt + " (" + e.Note + ")"
	case e.Excerpt != "":
		return e.Excerpt
	default:
		return e.Note
	}
}

type Finding struct {
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	Severity string     `json:"severity"`
	Category string     `json:"category"`
	Summary  string     `json:"summary"`
	Evidence []Evidence `json:"evidence"`
}

type Analysis struct {
	AnalyzedAt string    `json:"analyzed_at"`
	FileCount  int       `json:"file_count"`
	TotalBytes int64     `json:"total_bytes"`
	Claims     []string  `json:"claims"`
	Findings   []Finding `json:"findings"`
	Endpoints  []string  `json:"endpoints,omitempty"`
	Notes      []string  `json:"notes,omitempty"`
}

type Tool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

var tools = []Tool{
	{"archive-unpack", "Safely extract zip and tar archives into a case scratch directory before inspection."},
	{"hash", "Record SHA-256 and byte size for the target."},
	{"filetype", "Classify files by extension, magic bytes, and shebang."},
	{"strings", "Extract embedded URLs and endpoints from code and binaries."},
	{"source-indicators", "Flag execution, network, credential, obfuscation, persistence, and exfiltration patterns in source."},
	{"package-manifest", "Read npm manifests, claims, dependencies, and install lifecycle scripts."},
	{"prompt-injection", "Flag instructions in documentation that are aimed at AI agents."},
	{"binary-imports", "Summarize imported APIs from PE and ELF binaries."},
	{"pdf-indicators", "Detect JavaScript, automatic actions, launch actions, and embedded files in PDFs."},
}

func Tools() []Tool {
	out := make([]Tool, len(tools))
	copy(out, tools)
	return out
}

func ToolNames() []string {
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = t.Name
	}
	return names
}

func severityRank(s string) int {
	switch s {
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	default:
		return 1
	}
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		return findings[i].Title < findings[j].Title
	})
	for i := range findings {
		findings[i].ID = fmt.Sprintf("F-%03d", i+1)
	}
}
