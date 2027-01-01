package av

import "testing"

func TestParseDefenderOutput(t *testing.T) {
	tests := []struct {
		name      string
		exit      int
		output    string
		verdict   string
		detection string
	}{
		{
			name:    "clean",
			exit:    0,
			output:  "Scan starting...\nScan finished.\nScanning C:\\tmp\\a.txt found no threats.\n",
			verdict: "no-threat",
		},
		{
			name:      "threat",
			exit:      2,
			output:    "Scan starting...\nScanning C:\\tmp\\a.txt found Threat.Test.\n",
			verdict:   "threat",
			detection: "Scanning C:\\tmp\\a.txt found Threat.Test.",
		},
		{
			name:    "zero exit without phrase",
			exit:    0,
			output:  "Scan finished.\n",
			verdict: "no-threat",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			verdict, detection, summary := parseDefenderOutput(tc.exit, tc.output)
			if verdict != tc.verdict {
				t.Fatalf("verdict = %q, want %q", verdict, tc.verdict)
			}
			if detection != tc.detection {
				t.Fatalf("detection = %q, want %q", detection, tc.detection)
			}
			if summary == "" {
				t.Fatal("summary is empty")
			}
		})
	}
}
