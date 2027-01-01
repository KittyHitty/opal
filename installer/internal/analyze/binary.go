package analyze

import (
	"debug/elf"
	"debug/pe"
	"fmt"
	"sort"
	"strings"
)

type importRule struct {
	category string
	title    string
	severity string
	summary  string
	needles  []string
}

var peRules = []importRule{
	{
		category: "binary-injection",
		title:    "Process injection or hooking imports",
		severity: "high",
		summary:  "The PE import table references APIs commonly used to write into or execute code in another process.",
		needles:  []string{"virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "setwindowshookex", "queueuserapc"},
	},
	{
		category: "binary-network",
		title:    "Network capability imports",
		severity: "medium",
		summary:  "The PE import table references Winsock, WinINet, WinHTTP, or URL download APIs.",
		needles:  []string{"wsastartup", "wsasocket", "internetopen", "internetopenurl", "urldownloadtofile", "winhttpopen", "winhttpconnect", "internetreadfile", "wininet.dll", "winhttp.dll", "ws2_32.dll", "urlmon.dll"},
	},
	{
		category: "binary-execution",
		title:    "Child-process imports",
		severity: "medium",
		summary:  "The PE import table references APIs that create or launch other processes.",
		needles:  []string{"createprocess", "shellexecute", "winexec", "system", "popen"},
	},
	{
		category: "binary-persistence",
		title:    "Registry or service persistence imports",
		severity: "medium",
		summary:  "The PE import table references registry-write or service-management APIs often used for persistence.",
		needles:  []string{"regsetvalue", "regcreatekey", "createservice", "changeserviceconfig"},
	},
}

var elfRules = []importRule{
	{
		category: "binary-network",
		title:    "Network capability imports",
		severity: "medium",
		summary:  "The ELF symbol table references socket or name-resolution functions.",
		needles:  []string{"socket", "connect", "getaddrinfo", "gethostbyname"},
	},
	{
		category: "binary-execution",
		title:    "Child-process imports",
		severity: "medium",
		summary:  "The ELF symbol table references process-spawning or shell functions.",
		needles:  []string{"execve", "execvp", "execl", "system", "popen", "fork", "vfork", "posix_spawn"},
	},
	{
		category: "binary-evasion",
		title:    "Tracing or anti-debug imports",
		severity: "medium",
		summary:  "The ELF symbol table references ptrace or process-control functions.",
		needles:  []string{"ptrace", "prctl"},
	},
}

func importFindings(rel string, imports []string, rules []importRule) []Finding {
	lower := make([]string, len(imports))
	for i, s := range imports {
		lower[i] = strings.ToLower(s)
	}
	var findings []Finding
	for _, rule := range rules {
		seen := map[string]bool{}
		var matched []string
		for _, needle := range rule.needles {
			for i, s := range lower {
				if strings.Contains(s, needle) && !seen[imports[i]] {
					seen[imports[i]] = true
					matched = append(matched, imports[i])
				}
			}
		}
		if len(matched) == 0 {
			continue
		}
		sort.Strings(matched)
		findings = append(findings, Finding{
			Title:    rule.title,
			Severity: rule.severity,
			Category: rule.category,
			Summary:  rule.summary,
			Evidence: []Evidence{{File: rel, Note: "imports: " + strings.Join(matched, ", ")}},
		})
	}
	return findings
}

func (s *scanner) scanPE(rel, path string) {
	f, err := pe.Open(path)
	if err != nil {
		s.analysis.Notes = append(s.analysis.Notes, fmt.Sprintf("%s: PE parse failed (%v)", rel, err))
		return
	}
	defer f.Close()
	symbols, _ := f.ImportedSymbols()
	libs, _ := f.ImportedLibraries()
	s.findings = append(s.findings, importFindings(rel, append(symbols, libs...), peRules)...)
}

func (s *scanner) scanELF(rel, path string) {
	f, err := elf.Open(path)
	if err != nil {
		s.analysis.Notes = append(s.analysis.Notes, fmt.Sprintf("%s: ELF parse failed (%v)", rel, err))
		return
	}
	defer f.Close()
	syms, _ := f.ImportedSymbols()
	names := make([]string, 0, len(syms))
	for _, sym := range syms {
		names = append(names, sym.Name)
	}
	s.findings = append(s.findings, importFindings(rel, names, elfRules)...)
}
