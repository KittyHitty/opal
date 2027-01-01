package agent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

var supported = []string{"opencode", "claude", "codex"}

type Adapter struct {
	Agent string `json:"agent"`
	Path  string `json:"path"`
}

func UserHome() (string, error) {
	if v := os.Getenv("OPAL_USER_HOME"); v != "" {
		return v, nil
	}
	return os.UserHomeDir()
}

func Supported() []string {
	return append([]string(nil), supported...)
}

func Detect(home string) []string {
	var found []string
	for _, name := range supported {
		if hasBinary(name) || hasConfig(home, name) {
			found = append(found, name)
		}
	}
	return found
}

func Parse(spec string, detected []string) ([]string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return dedupe(detected), nil
	}
	if spec == "none" {
		return []string{}, nil
	}
	var requested []string
	if spec == "all" {
		requested = supported
	} else {
		requested = strings.Split(spec, ",")
	}
	valid := map[string]bool{}
	for _, name := range supported {
		valid[name] = true
	}
	var out []string
	for _, raw := range requested {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if !valid[name] {
			return nil, fmt.Errorf("unknown agent %q (supported: %s)", name, strings.Join(supported, ", "))
		}
		out = append(out, name)
	}
	return dedupe(out), nil
}

func SkillPath(home, agent string) (string, error) {
	switch agent {
	case "opencode":
		return filepath.Join(home, ".config", "opencode", "skills", "opal", "SKILL.md"), nil
	case "claude":
		return filepath.Join(home, ".claude", "skills", "opal", "SKILL.md"), nil
	case "codex":
		return filepath.Join(home, ".agents", "skills", "opal", "SKILL.md"), nil
	default:
		return "", fmt.Errorf("unknown agent %q", agent)
	}
}

func Install(home string, agents []string, skill []byte) ([]Adapter, error) {
	adapters := make([]Adapter, 0, len(agents))
	for _, name := range dedupe(agents) {
		path, err := SkillPath(home, name)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, skill, 0o644); err != nil {
			return nil, err
		}
		adapters = append(adapters, Adapter{Agent: name, Path: path})
	}
	return adapters, nil
}

func Remove(home string, agents []string) error {
	var errs []error
	for _, name := range dedupe(agents) {
		path, err := SkillPath(home, name)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err)
			continue
		}
		removeIfEmpty(filepath.Dir(path))
		removeIfEmpty(filepath.Dir(filepath.Dir(path)))
	}
	return errors.Join(errs...)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func hasConfig(home, agent string) bool {
	var path string
	switch agent {
	case "opencode":
		path = filepath.Join(home, ".config", "opencode")
	case "claude":
		path = filepath.Join(home, ".claude")
	case "codex":
		path = filepath.Join(home, ".codex")
	}
	_, err := os.Stat(path)
	return err == nil
}

func removeIfEmpty(dir string) {
	_ = os.Remove(dir)
}
