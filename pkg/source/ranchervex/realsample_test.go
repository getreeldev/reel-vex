package ranchervex

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestAdapter_RealSample runs the adapter over a trimmed real-feed fixture
// (testdata/rancher-sample.vex.json) carved from the document Rancher publishes
// for harvester. It guards against upstream restructuring: the real shapes —
// a golang product, its subcomponents as relationships, a justification per
// version, and the non-CVE (GHSA) tail we skip — exercise the parser as
// published, not just hand-authored fixtures.
func TestAdapter_RealSample(t *testing.T) {
	payload, err := os.ReadFile("testdata/rancher-sample.vex.json")
	if err != nil {
		t.Fatal(err)
	}
	// Serve the trimmed real-feed fixture as a single per-package file behind a
	// one-entry index in a snapshot — exercises the snapshot path against real
	// shapes.
	server, _ := serveRepo(t, snapEntry{"pkg/sample/scan.vex.json", payload})
	defer server.Close()
	stmts, res, err := syncAll(t, newAdapter(t, server), time.Time{})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if !res.Complete {
		t.Error("the real sample parsed whole; want Complete")
	}

	// Two CVE-named vulnerabilities make three rows: CVE-2019-11881 flags two
	// versions of one module with a justification each. The GHSA one is skipped.
	var got []string
	for _, s := range stmts {
		got = append(got, strings.Join([]string{s.CVE, s.ProductID, strings.Join(s.Versions, ","), s.VersionKind, s.IDType,
			s.Status, s.Justification, s.Scope, s.Updated.Format(time.RFC3339)}, "|"))
	}
	want := []string{
		"CVE-2019-11881|pkg:golang/github.com/rancher/rancher|v0.0.0-20250828140533-07a90f09a491|exact|purl|" +
			"not_affected|vulnerable_code_not_in_execute_path|pkg:golang/github.com/harvester/harvester|2026-12-22T07:24:16Z",
		"CVE-2019-11881|pkg:golang/github.com/rancher/rancher|v0.0.0-20240919204204-3da2ae0cabd1|exact|purl|" +
			"not_affected|vulnerable_code_not_present|pkg:golang/github.com/harvester/harvester|2026-12-22T07:24:16Z",
		"CVE-2026-32283|pkg:golang/stdlib|v1.24.10|exact|purl|" +
			"not_affected|vulnerable_code_not_in_execute_path|pkg:golang/github.com/harvester/harvester|2026-12-22T07:24:16Z",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
