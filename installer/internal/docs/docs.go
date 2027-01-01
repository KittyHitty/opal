package docs

import (
	"bytes"
	"embed"
	"fmt"
	"strings"
	"text/template"

	"github.com/getopal/opal/installer/internal/analyze"
)

//go:embed templates/*.tmpl
var templates embed.FS

type Data struct {
	Version     string
	InstalledAt string
	Mode        string
	Home        string
	Tools       []analyze.Tool
	Agents      []string
	Labs        []string
}

var files = []string{"AGENTS.md", "INSTRUCTIONS.md", "GUIDE.md", "SKILL.md"}

func Render(data Data, playbooks, overlays []string) (map[string]string, error) {
	out := make(map[string]string, len(files))
	for _, name := range files {
		body, err := template.ParseFS(templates, "templates/"+name+".tmpl")
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := body.Execute(&buf, data); err != nil {
			return nil, fmt.Errorf("render %s: %w", name, err)
		}
		out[name] = buf.String()
	}
	if len(playbooks) > 0 {
		var b strings.Builder
		b.WriteString(out["INSTRUCTIONS.md"])
		b.WriteString("\n")
		for _, p := range playbooks {
			b.WriteString("\n---\n\n")
			b.WriteString(strings.TrimSpace(p))
			b.WriteString("\n")
		}
		out["INSTRUCTIONS.md"] = b.String()
	}
	if len(overlays) > 0 {
		var b strings.Builder
		b.WriteString(out["GUIDE.md"])
		b.WriteString("\n## Local notes\n")
		for _, o := range overlays {
			b.WriteString("\n")
			b.WriteString(strings.TrimSpace(o))
			b.WriteString("\n")
		}
		out["GUIDE.md"] = b.String()
	}
	return out, nil
}

// ValidateSkill checks the portable SKILL.md frontmatter rules from the Agent
// Skills specification that Opal can enforce without a YAML dependency.
func ValidateSkill(content string) error {
	if !strings.HasPrefix(content, "---\n") {
		return fmt.Errorf("SKILL.md must start with YAML frontmatter")
	}
	end := strings.Index(content[4:], "\n---\n")
	if end < 0 {
		return fmt.Errorf("SKILL.md frontmatter is not closed")
	}
	front := content[4 : 4+end]
	var name, description string
	for _, line := range strings.Split(front, "\n") {
		switch {
		case strings.HasPrefix(line, "name:"):
			name = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "name:")), `"'`)
		case strings.HasPrefix(line, "description:"):
			description = strings.TrimSpace(strings.TrimPrefix(line, "description:"))
		}
	}
	if name != "opal" {
		return fmt.Errorf("SKILL.md name must be opal, got %q", name)
	}
	if description == "" || len(description) > 1024 {
		return fmt.Errorf("SKILL.md description must be 1..1024 characters")
	}
	if strings.Contains(description, "\n") {
		return fmt.Errorf("SKILL.md description must be one line")
	}
	body := content[4+end+5:]
	if strings.Count(body, "\n") > 500 {
		return fmt.Errorf("SKILL.md body exceeds 500 lines")
	}
	return nil
}
