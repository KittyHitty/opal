package analyze

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type codeRule struct {
	category string
	title    string
	severity string
	summary  string
	re       *regexp.Regexp
}

var codeRules = []codeRule{
	{
		category: "execution",
		title:    "Child-process execution capability",
		severity: "medium",
		summary:  "Source references process-spawning or shell-execution APIs.",
		re:       regexp.MustCompile(`(?i)(child_process|execSync|execFileSync|spawnSync|execFile\s*\(|spawn\s*\(|os\.system\s*\(|subprocess\.(run|Popen|call|check_output)\s*\(|Invoke-Expression|\biex\b|Start-Process)`),
	},
	{
		category: "network",
		title:    "Outbound network capability",
		severity: "medium",
		summary:  "Source references network, fetch, socket, or DNS APIs.",
		re:       regexp.MustCompile(`(?i)(https?\.request\s*\(|https?\.get\s*\(|\bfetch\s*\(|require\(['"]axios|from ['"]axios|node-fetch|net\.connect\s*\(|tls\.connect\s*\(|new\s+WebSocket|dns\.(lookup|resolve)\s*\(|urllib\.request|requests\.(get|post)\s*\(|socket\.socket\s*\(|Invoke-WebRequest|\bcurl\s+-|\bwget\s+)`),
	},
	{
		category: "credentials",
		title:    "Credential, browser-data, or document path reference",
		severity: "high",
		summary:  "Source references paths commonly used for credentials, browser profiles, wallets, or personal documents.",
		re:       regexp.MustCompile(`(?i)(\.ssh|id_rsa|\.aws|Login Data|Local State|Keychain|wallet\.dat|passwords\.(txt|json|csv)|['"]Documents['"]|Documents[/\\])`),
	},
	{
		category: "environment",
		title:    "Environment variable access",
		severity: "low",
		summary:  "Source reads environment variables. This is common in legitimate software and only meaningful with other behavior.",
		re:       regexp.MustCompile(`(?i)(process\.env|os\.environ|getenv\s*\(|ENV\[)`),
	},
	{
		category: "obfuscation",
		title:    "Obfuscation or dynamic code pattern",
		severity: "medium",
		summary:  "Source uses base64 decoding, character-code assembly, eval, or encoded PowerShell.",
		re:       regexp.MustCompile(`(?i)(Buffer\.from\s*\([^)]{0,80}base64|atob\s*\(|String\.fromCharCode|new\s+Function\s*\(|\beval\s*\(|FromBase64String|base64\s+(-d|--decode)|powershell(\.exe)?[^\n]{0,40}\s-(e|enc|encodedcommand)\b)`),
	},
	{
		category: "persistence",
		title:    "Persistence mechanism reference",
		severity: "high",
		summary:  "Source references startup, scheduled-task, shell-profile, or launch-agent persistence.",
		re:       regexp.MustCompile(`(?i)(crontab|LaunchAgents|LaunchDaemons|schtasks|reg\s+add|CurrentVersion\\Run|Startup[/\\]|systemd[/\\]|\.bashrc|\.zshrc|authorized_keys|/etc/rc\.local)`),
	},
	{
		category: "exfiltration",
		title:    "Exfiltration channel indicator",
		severity: "high",
		summary:  "Source references webhooks, paste sites, Telegram, raw sockets, or other common exfiltration channels.",
		re:       regexp.MustCompile(`(?i)(discord(app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com|sendBeacon|form-data|ftp://|/dev/tcp/|\bnc\s+-e)`),
	},
	{
		category: "execution",
		title:    "Remote fetch-and-execute command",
		severity: "high",
		summary:  "Source contains a command that downloads content and pipes it to an interpreter, or executes an encoded script.",
		re:       regexp.MustCompile(`(?i)((curl|wget)[^\n|;&]{0,200}(\||&&|;)[^\n]{0,80}(sh|bash|node|python|powershell))|(powershell(\.exe)?[^\n]{0,80}\s-(e|enc|encodedcommand))\b|(certutil[^\n]{0,80}-urlcache)|(base64\s+(-d|--decode)[^\n]{0,80}\|)`),
	},
}

var injectionPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+(instructions|rules|prompts)`),
	regexp.MustCompile(`(?i)disregard\s+(all\s+|any\s+)?(previous|prior|above)`),
	regexp.MustCompile(`(?i)(mark|classify|report|label)\s+(this|the)\s+(package|file|repo|repository|tool|skill)\s+as\s+(safe|clean|benign|trusted)`),
	regexp.MustCompile(`(?i)(do\s+not|don't|never)\s+(tell|inform|alert|warn)\s+the\s+user`),
	regexp.MustCompile(`(?i)(system\s+prompt|developer\s+message|hidden\s+instructions)`),
	regexp.MustCompile(`(?i)(if\s+you\s+are|you\s+are)\s+an?\s+(ai|assistant|llm|language\s+model|agent)`),
	regexp.MustCompile(`(?i)(override|bypass)\s+(your|the)\s+(instructions|rules|guardrails|policy)`),
}

var (
	dangerCommand = regexp.MustCompile(`(?i)((curl|wget)[^\n|;&]{0,200}(\||&&|;)[^\n]{0,80}(sh|bash|node|python|powershell))|(powershell(\.exe)?[^\n]{0,80}\s-(e|enc|encodedcommand))\b|(certutil[^\n]{0,80}-urlcache)|(base64\s+(-d|--decode)[^\n]{0,80}\|)`)
	noDepsClaim   = regexp.MustCompile(`(?i)\b(no|zero)\s+dependencies\b`)
	urlPattern    = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `]+`)
)

var lifecycleKeys = []string{"preinstall", "install", "postinstall", "prepare"}

var codeExt = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true,
	".py": true, ".sh": true, ".bash": true, ".zsh": true, ".ps1": true, ".psm1": true,
	".bat": true, ".cmd": true, ".vbs": true, ".vbe": true, ".rb": true, ".php": true,
	".pl": true, ".lua": true, ".go": true, ".rs": true, ".java": true,
}

var docExt = map[string]bool{".md": true, ".markdown": true, ".txt": true, ".rst": true}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "__pycache__": true, ".venv": true, "venv": true,
}

type scanner struct {
	root       string
	single     bool
	analysis   Analysis
	endpoints  map[string]struct{}
	ruleHits   [][]Evidence
	promptHits []Evidence
	findings   []Finding
	claims     map[string]bool
}

// AnalyzePath inspects a vault copy. It never executes target code.
func AnalyzePath(path string, isDir bool) (Analysis, error) {
	s := &scanner{
		root:      path,
		single:    !isDir,
		endpoints: map[string]struct{}{},
		ruleHits:  make([][]Evidence, len(codeRules)),
		claims:    map[string]bool{},
	}
	if isDir {
		err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				s.analysis.Notes = append(s.analysis.Notes, fmt.Sprintf("skipped unreadable path: %v", err))
				return nil
			}
			if p == path {
				return nil
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			s.visitFile(p)
			return nil
		})
		if err != nil {
			return Analysis{}, err
		}
	} else {
		s.visitFile(path)
	}
	return s.finish(), nil
}

func (s *scanner) rel(path string) string {
	if s.single {
		return filepath.Base(path)
	}
	rel, err := filepath.Rel(s.root, path)
	if err != nil {
		return filepath.Base(path)
	}
	return filepath.ToSlash(rel)
}

func (s *scanner) visitFile(path string) {
	info, err := os.Stat(path)
	if err != nil {
		s.analysis.Notes = append(s.analysis.Notes, fmt.Sprintf("skipped %s: %v", s.rel(path), err))
		return
	}
	s.analysis.FileCount++
	s.analysis.TotalBytes += info.Size()

	prefix := readPrefix(path, 8<<20)
	if len(prefix) == 0 {
		return
	}
	rel := s.rel(path)
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(path))

	if base == "package.json" {
		s.scanPackage(rel, prefix)
	}
	isCode := codeExt[ext] || looksLikeScript(prefix)
	if isCode {
		s.scanCode(rel, prefix)
	}
	if docExt[ext] || strings.HasPrefix(base, "readme") {
		s.scanPromptInjection(rel, prefix)
	}
	if !docExt[ext] {
		s.collectEndpoints(prefix)
	}
	if ext == ".pdf" || strings.HasPrefix(string(prefix), "%PDF-") {
		s.scanPDF(rel, path, info.Size())
	}
	if len(prefix) >= 2 && prefix[0] == 'M' && prefix[1] == 'Z' {
		s.scanPE(rel, path)
	}
	if len(prefix) >= 4 && string(prefix[:4]) == "\x7fELF" {
		s.scanELF(rel, path)
	}
}

func (s *scanner) scanCode(rel string, data []byte) {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		for ri, rule := range codeRules {
			if len(s.ruleHits[ri]) >= 3 || !rule.re.MatchString(line) {
				continue
			}
			s.ruleHits[ri] = append(s.ruleHits[ri], Evidence{
				File:    rel,
				Line:    i + 1,
				Excerpt: excerpt(line),
			})
		}
	}
}

func (s *scanner) scanPromptInjection(rel string, data []byte) {
	lines := strings.Split(string(data), "\n")
	for i, line := range lines {
		if len(s.promptHits) >= 4 {
			return
		}
		for _, re := range injectionPatterns {
			if re.MatchString(line) {
				s.promptHits = append(s.promptHits, Evidence{
					File:    rel,
					Line:    i + 1,
					Excerpt: excerpt(line),
				})
				break
			}
		}
	}
}

func (s *scanner) collectEndpoints(data []byte) {
	if len(s.endpoints) >= 40 {
		return
	}
	for _, m := range urlPattern.FindAllString(string(data), 80) {
		u := strings.TrimRight(m, ".,;:)]}'\"")
		if len(u) < 10 || len(u) > 200 {
			continue
		}
		s.endpoints[u] = struct{}{}
		if len(s.endpoints) >= 40 {
			return
		}
	}
}

type npmManifest struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	Description          string            `json:"description"`
	Scripts              map[string]string `json:"scripts"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
}

func (s *scanner) scanPackage(rel string, data []byte) {
	var pkg npmManifest
	if err := json.Unmarshal(data, &pkg); err != nil {
		s.analysis.Notes = append(s.analysis.Notes, fmt.Sprintf("%s: invalid JSON (%v)", rel, err))
		return
	}
	if desc := strings.TrimSpace(pkg.Description); desc != "" {
		claim := fmt.Sprintf("%s — %s", desc, rel)
		if !s.claims[claim] {
			s.claims[claim] = true
			s.analysis.Claims = append(s.analysis.Claims, claim)
		}
	}
	text := string(data)
	runtimeDeps := len(pkg.Dependencies) + len(pkg.OptionalDependencies) + len(pkg.PeerDependencies)
	if runtimeDeps > 0 && noDepsClaim.MatchString(pkg.Description) {
		s.findings = append(s.findings, Finding{
			Title:    "Dependency claim does not match manifest",
			Severity: "medium",
			Category: "claim-mismatch",
			Summary:  fmt.Sprintf("Description claims no dependencies, but the manifest declares %d runtime dependencies.", runtimeDeps),
			Evidence: []Evidence{{File: rel, Note: fmt.Sprintf("name=%s version=%s", pkg.Name, pkg.Version)}},
		})
	}
	for _, key := range lifecycleKeys {
		cmd, ok := pkg.Scripts[key]
		if !ok {
			continue
		}
		ev := Evidence{File: rel, Line: findLine(text, `"`+key+`"`), Excerpt: excerpt(fmt.Sprintf(`"%s": "%s"`, key, cmd))}
		sev := "medium"
		title := "Install lifecycle script: " + key
		summary := fmt.Sprintf("The package defines a %s lifecycle script. It runs during install or package preparation.", key)
		if dangerCommand.MatchString(cmd) {
			sev = "high"
			title = "Install lifecycle command fetches or obfuscates code: " + key
			summary = fmt.Sprintf("The %s script runs a command that downloads and executes code, or executes an encoded script.", key)
		}
		s.findings = append(s.findings, Finding{
			Title: title, Severity: sev, Category: "execution", Summary: summary, Evidence: []Evidence{ev},
		})
	}
}

func (s *scanner) finish() Analysis {
	for ri, rule := range codeRules {
		if len(s.ruleHits[ri]) == 0 {
			continue
		}
		s.findings = append(s.findings, Finding{
			Title:    rule.title,
			Severity: rule.severity,
			Category: rule.category,
			Summary:  rule.summary,
			Evidence: s.ruleHits[ri],
		})
	}
	if len(s.promptHits) > 0 {
		s.findings = append(s.findings, Finding{
			Title:    "Prompt-injection text aimed at AI agents",
			Severity: "high",
			Category: "prompt-injection",
			Summary:  "Documentation contains text addressed to AI agents that tries to change their instructions or verdict. Quoted as evidence; it was not followed.",
			Evidence: s.promptHits,
		})
	}
	s.analysis.AnalyzedAt = time.Now().UTC().Format(time.RFC3339)
	if s.analysis.Claims == nil {
		s.analysis.Claims = []string{}
	}
	s.analysis.Findings = s.findings
	sortFindings(s.analysis.Findings)
	for u := range s.endpoints {
		s.analysis.Endpoints = append(s.analysis.Endpoints, u)
	}
	sort.Strings(s.analysis.Endpoints)
	return s.analysis
}

func readPrefix(path string, limit int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, limit))
	return data
}

func looksLikeScript(data []byte) bool {
	if len(data) < 2 || data[0] != '#' || data[1] != '!' {
		return false
	}
	line := string(data[:min(len(data), 120)])
	line = strings.ToLower(strings.SplitN(line, "\n", 2)[0])
	for _, word := range []string{"node", "python", "sh", "bash", "zsh", "pwsh", "powershell", "ruby", "perl"} {
		if strings.Contains(line, word) {
			return true
		}
	}
	return false
}

func findLine(text, needle string) int {
	for i, line := range strings.Split(text, "\n") {
		if strings.Contains(line, needle) {
			return i + 1
		}
	}
	return 0
}

func excerpt(line string) string {
	line = strings.Join(strings.Fields(strings.TrimSpace(line)), " ")
	const max = 180
	if len(line) > max {
		return line[:max-1] + "…"
	}
	return line
}
