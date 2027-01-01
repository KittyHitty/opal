package app

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/getopal/opal/installer/internal/agent"
	"github.com/getopal/opal/installer/internal/analyze"
	"github.com/getopal/opal/installer/internal/docs"
	"github.com/getopal/opal/installer/internal/lab"
	"github.com/getopal/opal/installer/internal/store"
)

type Policy struct {
	Version          int      `json:"version"`
	Mode             string   `json:"mode"`
	DynamicExecution bool     `json:"dynamic_execution"`
	AllowedTools     []string `json:"allowed_tools"`
	AllowedCommands  []string `json:"allowed_commands"`
	Labs             []string `json:"labs"`
	LocalAV          bool     `json:"local_av"`
	VaultCopyOnly    bool     `json:"vault_copy_only"`
}

type syncResult struct {
	Adapters  []agent.Adapter
	Playbooks int
	Overlays  int
}

func (a *app) install(args []string) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	yes := fs.Bool("yes", false, "skip the confirmation prompt")
	staticOnly := fs.Bool("static-only", false, "install static analysis only")
	noLab := fs.Bool("no-lab", false, "skip installing the QEMU lab")
	agentsSpec := fs.String("agents", "", "comma-separated agent adapters: opencode,claude,codex,all,none")
	fs.Usage = func() {
		fmt.Fprintln(a.errOut, "Usage: opal install [--yes] [--agents opencode,claude,codex] [--no-lab] [--static-only]")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return a.fail(fmt.Errorf("install takes no positional arguments"))
	}
	h, err := a.home()
	if err != nil {
		return a.fail(err)
	}
	userHome, err := agent.UserHome()
	if err != nil {
		return a.fail(err)
	}
	detected := agent.Detect(userHome)
	agents, err := agent.Parse(*agentsSpec, detected)
	if err != nil {
		return a.fail(err)
	}

	wantLab := !*staticOnly && !*noLab
	mode := "static"
	if !wantLab {
		mode = "static-only"
	}
	fmt.Fprintf(a.out, "Opal %s\n", store.Version)
	fmt.Fprintf(a.out, "home: %s\n", h.Root)
	if wantLab {
		fmt.Fprintln(a.out, "lab: QEMU Linux guest, run-script recipe, isolation canary (downloads about 205 MB on first setup)")
	} else {
		fmt.Fprintln(a.out, "lab: skipped; static analysis only")
	}
	fmt.Fprintf(a.out, "tools: %d built-in static analyzers\n", len(analyze.Tools()))
	if len(agents) == 0 {
		fmt.Fprintln(a.out, "agents: none detected (use --agents opencode,claude,codex,all)")
	} else {
		fmt.Fprintf(a.out, "agents: %s\n", strings.Join(agents, ", "))
	}
	if !*yes {
		fmt.Fprint(a.out, "Proceed? [Y/n] ")
		line, _ := bufio.NewReader(a.in).ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "", "y", "yes":
		default:
			fmt.Fprintln(a.out, "Cancelled.")
			return 0
		}
	}
	if err := h.Ensure(); err != nil {
		return a.fail(err)
	}
	lock := store.Lock{
		Version:     store.Version,
		InstalledAt: time.Now().UTC().Format(time.RFC3339),
		Mode:        mode,
		Agents:      agents,
		Tools:       analyze.ToolNames(),
		Labs:        []string{},
	}
	if err := h.SaveLock(lock); err != nil {
		return a.fail(err)
	}
	if wantLab {
		if err := a.provisionQEMU(h, &lock, userHome); err != nil {
			fmt.Fprintf(a.errOut, "lab: QEMU lab not enabled: %v\n", err)
			lock.Labs = []string{}
			lock.Mode = "static-only"
			_ = h.SaveLock(lock)
		}
	}
	result, err := syncHome(h, lock, userHome)
	if err != nil {
		return a.fail(err)
	}
	h.AppendAudit("install", map[string]any{"version": store.Version, "mode": lock.Mode, "agents": agents})

	fmt.Fprintln(a.out, "\nInstalled.")
	fmt.Fprintf(a.out, "docs: %s, %s, %s\n", h.AgentDoc("AGENTS.md"), h.AgentDoc("INSTRUCTIONS.md"), h.AgentDoc("GUIDE.md"))
	for _, ad := range result.Adapters {
		fmt.Fprintf(a.out, "adapter: %s -> %s\n", ad.Agent, ad.Path)
	}
	fmt.Fprintln(a.out, "next: opal doctor && opal demo")
	return 0
}

func (a *app) sync(args []string) int {
	if err := requireNoArgs("sync", args); err != nil {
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
	result, err := syncHome(h, lock, userHome)
	if err != nil {
		return a.fail(err)
	}
	h.AppendAudit("sync", nil)
	fmt.Fprintf(a.out, "Synced docs, policy, and %d adapter(s); appended %d playbook(s) and %d overlay(s).\n", len(result.Adapters), result.Playbooks, result.Overlays)
	return 0
}

func syncHome(h store.Home, lock store.Lock, userHome string) (syncResult, error) {
	if err := h.Ensure(); err != nil {
		return syncResult{}, err
	}
	playbooks, err := readMarkdownDir(filepath.Join(h.CustomDir(), "playbooks"))
	if err != nil {
		return syncResult{}, err
	}
	overlays, err := readMarkdownDir(filepath.Join(h.CustomDir(), "overlays"))
	if err != nil {
		return syncResult{}, err
	}
	toolCatalog := map[string]analyze.Tool{}
	for _, t := range analyze.Tools() {
		toolCatalog[t.Name] = t
	}
	var selected []analyze.Tool
	for _, name := range lock.Tools {
		if t, ok := toolCatalog[name]; ok {
			selected = append(selected, t)
		}
	}
	data := docs.Data{
		Version:     lock.Version,
		InstalledAt: lock.InstalledAt,
		Mode:        lock.Mode,
		Home:        h.Root,
		Tools:       selected,
		Agents:      lock.Agents,
		Labs:        lock.Labs,
	}
	rendered, err := docs.Render(data, playbooks, overlays)
	if err != nil {
		return syncResult{}, err
	}
	if err := docs.ValidateSkill(rendered["SKILL.md"]); err != nil {
		return syncResult{}, err
	}
	for _, name := range []string{"AGENTS.md", "INSTRUCTIONS.md", "GUIDE.md"} {
		if err := os.WriteFile(h.AgentDoc(name), []byte(rendered[name]), 0o644); err != nil {
			return syncResult{}, err
		}
	}
	if err := os.WriteFile(filepath.Join(h.AgentsDir(), "SKILL.md"), []byte(rendered["SKILL.md"]), 0o644); err != nil {
		return syncResult{}, err
	}
	if err := store.WriteJSON(h.PolicyPath(), policyFor(lock)); err != nil {
		return syncResult{}, err
	}
	adapters, err := agent.Install(userHome, lock.Agents, []byte(rendered["SKILL.md"]))
	if err != nil {
		return syncResult{}, err
	}
	return syncResult{Adapters: adapters, Playbooks: len(playbooks), Overlays: len(overlays)}, nil
}

func policyFor(lock store.Lock) Policy {
	labs := lock.Labs
	if labs == nil {
		labs = []string{}
	}
	tools := lock.Tools
	if tools == nil {
		tools = []string{}
	}
	commands := []string{
		"analyze", "case open", "case analyze", "case list", "case show",
		"context", "sync", "status", "doctor", "tool list", "demo",
		"lab status", "lab install", "lab canary", "lab remove", "av scan",
	}
	if len(labs) > 0 {
		commands = append(commands, "lab run --recipe run-script", "lab run --recipe run-binary")
	}
	return Policy{
		Version:          1,
		Mode:             lock.Mode,
		DynamicExecution: len(labs) > 0,
		AllowedTools:     tools,
		AllowedCommands:  commands,
		Labs:             labs,
		LocalAV:          false,
		VaultCopyOnly:    true,
	}
}

func readMarkdownDir(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext != ".md" && ext != ".markdown" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if text := strings.TrimSpace(string(data)); text != "" {
			out = append(out, text)
		}
	}
	return out, nil
}

func (a *app) status(args []string) int {
	if err := requireNoArgs("status", args); err != nil {
		return a.fail(err)
	}
	h, err := a.home()
	if err != nil {
		return a.fail(err)
	}
	if !h.Installed() {
		fmt.Fprintf(a.out, "Opal is not installed at %s.\n", h.Root)
		return 1
	}
	lock, err := h.LoadLock()
	if err != nil {
		return a.fail(err)
	}
	cases, _ := h.ListCases()
	fmt.Fprintf(a.out, "Opal %s\n", lock.Version)
	fmt.Fprintf(a.out, "home: %s\n", h.Root)
	fmt.Fprintf(a.out, "installed: %s\n", lock.InstalledAt)
	fmt.Fprintf(a.out, "mode: %s\n", lock.Mode)
	fmt.Fprintf(a.out, "tools: %d\n", len(lock.Tools))
	fmt.Fprintf(a.out, "labs: %d\n", len(lock.Labs))
	fmt.Fprintf(a.out, "agents: %s\n", joinOrNone(lock.Agents))
	fmt.Fprintf(a.out, "cases: %d\n", len(cases))
	return 0
}

type contextInfo struct {
	Version string            `json:"version"`
	Home    string            `json:"home"`
	Mode    string            `json:"mode"`
	Docs    map[string]string `json:"docs"`
	Tools   []analyze.Tool    `json:"tools"`
	Labs    []string          `json:"labs"`
	Agents  []string          `json:"agents"`
	Limits  []string          `json:"limits"`
}

func (a *app) context(args []string) int {
	fs := flag.NewFlagSet("context", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseBoolFlags(fs, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return a.fail(fmt.Errorf("context takes no positional arguments"))
	}
	h, err := a.installedHome()
	if err != nil {
		return a.fail(err)
	}
	lock, err := h.LoadLock()
	if err != nil {
		return a.fail(err)
	}
	byName := map[string]analyze.Tool{}
	for _, t := range analyze.Tools() {
		byName[t.Name] = t
	}
	var tools []analyze.Tool
	for _, name := range lock.Tools {
		if t, ok := byName[name]; ok {
			tools = append(tools, t)
		}
	}
	info := contextInfo{
		Version: lock.Version,
		Home:    h.Root,
		Mode:    lock.Mode,
		Docs: map[string]string{
			"agents":       h.AgentDoc("AGENTS.md"),
			"instructions": h.AgentDoc("INSTRUCTIONS.md"),
			"guide":        h.AgentDoc("GUIDE.md"),
			"skill":        filepath.Join(h.AgentsDir(), "SKILL.md"),
		},
		Tools:  tools,
		Labs:   lock.Labs,
		Agents: lock.Agents,
		Limits: []string{
			"Static analysis only. No isolation lab is installed in this build.",
			"Targets are copied to the case vault and are not executed.",
		},
	}
	if *asJSON {
		if err := a.printJSON(info); err != nil {
			return a.fail(err)
		}
		return 0
	}
	fmt.Fprintf(a.out, "home: %s\n", info.Home)
	fmt.Fprintf(a.out, "mode: %s\n", info.Mode)
	for _, name := range []string{"agents", "instructions", "guide", "skill"} {
		fmt.Fprintf(a.out, "%s: %s\n", name, info.Docs[name])
	}
	fmt.Fprintf(a.out, "tools: %d\n", len(info.Tools))
	fmt.Fprintf(a.out, "labs: %d\n", len(info.Labs))
	return 0
}

func (a *app) doctor(args []string) int {
	if err := requireNoArgs("doctor", args); err != nil {
		return a.fail(err)
	}
	h, err := a.home()
	if err != nil {
		return a.fail(err)
	}
	issues := 0
	report := func(ok bool, label, detail string) {
		mark := "[ok]"
		if !ok {
			mark = "[!!]"
			issues++
		}
		fmt.Fprintf(a.out, "%s %-24s %s\n", mark, label, detail)
	}
	if !h.Installed() {
		fmt.Fprintf(a.out, "[!!] %-24s %s\n", "installation", "lock.json not found; run `opal install`")
		return 1
	}
	lock, err := h.LoadLock()
	if err != nil {
		return a.fail(err)
	}
	report(true, "home", h.Root)
	report(true, "version", lock.Version)
	for _, name := range []string{"AGENTS.md", "INSTRUCTIONS.md", "GUIDE.md"} {
		data, err := os.ReadFile(h.AgentDoc(name))
		report(err == nil && len(data) > 0 && !strings.Contains(string(data), "{{"), name, h.AgentDoc(name))
	}
	skill, err := os.ReadFile(filepath.Join(h.AgentsDir(), "SKILL.md"))
	if err == nil {
		err = docs.ValidateSkill(string(skill))
	}
	report(err == nil, "skill", filepath.Join(h.AgentsDir(), "SKILL.md"))
	_, policyErr := os.Stat(h.PolicyPath())
	report(policyErr == nil, "policy", h.PolicyPath())
	userHome, userErr := agent.UserHome()
	if userErr != nil {
		return a.fail(userErr)
	}
	for _, name := range lock.Agents {
		path, pathErr := agent.SkillPath(userHome, name)
		ok := pathErr == nil && fileExists(path)
		report(ok, "adapter:"+name, path)
	}
	if contains(lock.Labs, "qemu") {
		if b, labErr := lab.LoadQEMU(h.Root); labErr == nil {
			report(true, "lab:qemu", "ready ("+b.Version+"); run-script recipe enabled")
		} else {
			report(false, "lab:qemu", labErr.Error())
		}
	} else {
		fmt.Fprintf(a.out, "[--] %-24s %s\n", "isolation lab", "not installed; run `opal lab install`")
	}
	if lab.Available() {
		fmt.Fprintf(a.out, "[ok] %-24s %s\n", "node", "present; `opal demo` can run the Node rehearsal fixture")
	} else {
		fmt.Fprintf(a.out, "[--] %-24s %s\n", "node", "not found; Node rehearsal step is skipped")
	}
	if issues > 0 {
		fmt.Fprintf(a.out, "\n%d issue(s) found. Run `opal install` or `opal sync` to repair generated files.\n", issues)
		return 1
	}
	fmt.Fprintln(a.out, "\nNo blocking issues.")
	return 0
}

func (a *app) uninstall(args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	purge := fs.Bool("purge", false, "also remove cases, custom files, and the Opal home")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		return a.fail(fmt.Errorf("uninstall takes no positional arguments"))
	}
	h, err := a.home()
	if err != nil {
		return a.fail(err)
	}
	if !h.Installed() {
		fmt.Fprintln(a.out, "Opal is not installed.")
		return 0
	}
	lock, err := h.LoadLock()
	if err != nil {
		return a.fail(err)
	}
	userHome, err := agent.UserHome()
	if err != nil {
		return a.fail(err)
	}
	if err := agent.Remove(userHome, lock.Agents); err != nil {
		return a.fail(err)
	}
	if *purge {
		if err := os.RemoveAll(h.Root); err != nil {
			return a.fail(err)
		}
		fmt.Fprintf(a.out, "Removed %s, including cases and custom files.\n", h.Root)
		return 0
	}
	for _, name := range []string{"AGENTS.md", "INSTRUCTIONS.md", "GUIDE.md", "policy.json", "lock.json"} {
		_ = os.Remove(h.AgentDoc(name))
	}
	_ = os.RemoveAll(h.AgentsDir())
	fmt.Fprintf(a.out, "Removed generated docs, policy, and agent adapters. Cases remain in %s.\n", h.CasesDir())
	return 0
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
