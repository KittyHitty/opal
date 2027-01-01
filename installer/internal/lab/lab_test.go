package lab

import (
	"context"
	"os/exec"
	"testing"

	"github.com/getopal/opal/installer/internal/demoassets"
)

func TestRunRehearsal(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	sample := t.TempDir()
	if err := demoassets.Write(sample); err != nil {
		t.Fatal(err)
	}
	run, err := RunRehearsal(context.Background(), sample, "postinstall.js", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if run.Provider != "node-rehearsal" || len(run.Events) < 4 {
		t.Fatalf("unexpected run: %+v", run)
	}
	kinds := map[string]bool{}
	for _, ev := range run.Events {
		kinds[ev.Kind] = true
	}
	for _, want := range []string{"decoy-read", "process-blocked", "network-blocked"} {
		if !kinds[want] {
			t.Errorf("missing %s event in %+v", want, run.Events)
		}
	}
}
