package docs

import (
	"strings"
	"testing"

	"github.com/getopal/opal/installer/internal/analyze"
)

func TestRenderAndValidateSkill(t *testing.T) {
	data := Data{
		Version:     "1.0.0",
		InstalledAt: "2027-01-01T00:00:00Z",
		Mode:        "static",
		Home:        "/tmp/opal",
		Tools:       analyze.Tools(),
		Agents:      []string{"opencode", "claude"},
	}
	out, err := Render(data, []string{"Always check install hooks first."}, []string{"Team note: report paths are relative."})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSkill(out["SKILL.md"]); err != nil {
		t.Fatalf("generated skill is invalid: %v", err)
	}
	for name, body := range out {
		if strings.Contains(body, "{{") || strings.Contains(body, "}}") {
			t.Errorf("%s contains unrendered template markers", name)
		}
	}
	if !strings.Contains(out["INSTRUCTIONS.md"], "Always check install hooks first.") {
		t.Error("playbook was not appended to INSTRUCTIONS.md")
	}
	if !strings.Contains(out["GUIDE.md"], "## Local notes") || !strings.Contains(out["GUIDE.md"], "Team note") {
		t.Error("overlay was not appended to GUIDE.md")
	}
	if err := ValidateSkill(out["AGENTS.md"]); err == nil {
		t.Error("AGENTS.md should not validate as a skill")
	}
}

func TestValidateSkillRejectsUnknownName(t *testing.T) {
	good := "---\nname: opal\ndescription: Test skill. Use when testing.\n---\n\n# Opal\n"
	if err := ValidateSkill(good); err != nil {
		t.Fatalf("valid skill rejected: %v", err)
	}
	if err := ValidateSkill(strings.Replace(good, "name: opal", "name: other", 1)); err == nil {
		t.Fatal("expected invalid name to be rejected")
	}
}
