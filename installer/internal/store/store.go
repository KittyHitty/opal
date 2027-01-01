package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const Version = "1.1.0"

type Home struct {
	Root string
}

type Lock struct {
	Version     string   `json:"version"`
	InstalledAt string   `json:"installed_at"`
	Mode        string   `json:"mode"`
	Agents      []string `json:"agents"`
	Tools       []string `json:"tools"`
	Labs        []string `json:"labs"`
}

func ResolveHome() (Home, error) {
	if v := os.Getenv("OPAL_HOME"); v != "" {
		return Home{Root: v}, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Home{}, fmt.Errorf("locate home directory: %w", err)
	}
	return Home{Root: filepath.Join(home, ".opal")}, nil
}

func (h Home) Ensure() error {
	for _, dir := range []string{
		h.Root,
		filepath.Join(h.Root, "cases"),
		filepath.Join(h.Root, "cache"),
		filepath.Join(h.Root, "agent"),
		filepath.Join(h.Root, "custom", "playbooks"),
		filepath.Join(h.Root, "custom", "overlays"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return nil
}

func (h Home) LockPath() string            { return filepath.Join(h.Root, "lock.json") }
func (h Home) PolicyPath() string          { return filepath.Join(h.Root, "policy.json") }
func (h Home) AgentsDir() string           { return filepath.Join(h.Root, "agent") }
func (h Home) CasesDir() string            { return filepath.Join(h.Root, "cases") }
func (h Home) CustomDir() string           { return filepath.Join(h.Root, "custom") }
func (h Home) AgentDoc(name string) string { return filepath.Join(h.Root, name) }

func (h Home) LoadLock() (Lock, error) {
	data, err := os.ReadFile(h.LockPath())
	if err != nil {
		return Lock{}, err
	}
	var lock Lock
	if err := json.Unmarshal(data, &lock); err != nil {
		return Lock{}, fmt.Errorf("read %s: %w", h.LockPath(), err)
	}
	return lock, nil
}

func (h Home) SaveLock(lock Lock) error {
	if lock.InstalledAt == "" {
		lock.InstalledAt = time.Now().UTC().Format(time.RFC3339)
	}
	if lock.Agents == nil {
		lock.Agents = []string{}
	}
	if lock.Tools == nil {
		lock.Tools = []string{}
	}
	if lock.Labs == nil {
		lock.Labs = []string{}
	}
	return writeJSON(h.LockPath(), lock)
}

func (h Home) Installed() bool {
	_, err := os.Stat(h.LockPath())
	return err == nil
}

func (h Home) AppendAudit(event string, detail map[string]any) {
	entry := map[string]any{
		"at":    time.Now().UTC().Format(time.RFC3339),
		"event": event,
	}
	for k, v := range detail {
		entry[k] = v
	}
	if err := os.MkdirAll(h.Root, 0o755); err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(h.Root, "audit.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_, _ = f.Write(append(b, '\n'))
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func ReadJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}

func WriteJSON(path string, v any) error {
	return writeJSON(path, v)
}

var ErrNotInstalled = errors.New("Opal is not installed; run `opal install` first")
