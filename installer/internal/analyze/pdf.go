package analyze

import (
	"bytes"
	"fmt"
	"os"
)

var (
	pdfJS       = [][]byte{[]byte("/JavaScript"), []byte("/JS")}
	pdfAuto     = [][]byte{[]byte("/OpenAction"), []byte("/AA")}
	pdfLaunch   = [][]byte{[]byte("/Launch"), []byte("/EmbeddedFile"), []byte("/RichMedia")}
	pdfExternal = [][]byte{[]byte("/URI"), []byte("/SubmitForm"), []byte("/GoToR"), []byte("/GoToE")}
)

func countMarkers(data []byte, markers [][]byte) int {
	total := 0
	for _, m := range markers {
		total += bytes.Count(data, m)
	}
	return total
}

func (s *scanner) scanPDF(rel, path string, size int64) {
	const limit = 64 << 20
	if size > limit {
		s.analysis.Notes = append(s.analysis.Notes, fmt.Sprintf("%s: PDF larger than %d MB; marker scan skipped", rel, limit>>20))
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		s.analysis.Notes = append(s.analysis.Notes, fmt.Sprintf("%s: PDF read failed (%v)", rel, err))
		return
	}
	js := countMarkers(data, pdfJS)
	auto := countMarkers(data, pdfAuto)
	launch := countMarkers(data, pdfLaunch)
	external := countMarkers(data, pdfExternal)

	if js > 0 || auto > 0 {
		s.findings = append(s.findings, Finding{
			Title:    "PDF contains JavaScript or an automatic action",
			Severity: "high",
			Category: "pdf-action",
			Summary:  "A PDF viewer may execute script or trigger actions when the document opens. The document was not opened during static analysis.",
			Evidence: []Evidence{{File: rel, Note: fmt.Sprintf("JavaScript markers: %d; automatic-action markers: %d", js, auto)}},
		})
	}
	if launch > 0 {
		s.findings = append(s.findings, Finding{
			Title:    "PDF can launch a program or carry embedded content",
			Severity: "high",
			Category: "pdf-action",
			Summary:  "The document contains launch, embedded-file, or rich-media markers.",
			Evidence: []Evidence{{File: rel, Note: fmt.Sprintf("launch/embedded markers: %d", launch)}},
		})
	}
	if external > 0 {
		s.findings = append(s.findings, Finding{
			Title:    "PDF contains external links or form submission actions",
			Severity: "low",
			Category: "pdf-link",
			Summary:  "The document contains URI, form-submission, or remote-go-to actions.",
			Evidence: []Evidence{{File: rel, Note: fmt.Sprintf("external-action markers: %d", external)}},
		})
	}
}
