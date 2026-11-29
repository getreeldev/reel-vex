package csafadapter

import (
	"testing"
	"time"

	"github.com/getreeldev/reel-vex/pkg/csaf"
	"github.com/getreeldev/reel-vex/pkg/db"
	"github.com/getreeldev/reel-vex/pkg/source"
)

// A Red Hat not_affected that names a build is a boundary, like fixed: Red Hat
// lists the stream's current vim-minimal as not affected by CVE-2026-28417
// while an older RHEL 9 build is affected, and a scanner given an unversioned
// not_affected hid the finding on that older build.
func TestEmitStatements_VersionedVerdictsAreBoundaries(t *testing.T) {
	in := []csaf.Statement{
		{CVE: "CVE-2026-28417", IDType: "purl", Status: "not_affected", Justification: "vulnerable_code_not_present", Stream: "rhel-9",
			ProductID: "pkg:rpm/redhat/vim-minimal@8.2.2637-23.el9_7.2?arch=x86_64&epoch=2", BaseID: "pkg:rpm/redhat/vim-minimal"},
		{CVE: "CVE-2026-28417", IDType: "purl", Status: "fixed", Stream: "redhat-other",
			ProductID: "pkg:rpm/redhat/vim-minimal@8.2.2637-20.el9_4.2?arch=x86_64&epoch=2", BaseID: "pkg:rpm/redhat/vim-minimal"},
		{CVE: "CVE-2025-20012", IDType: "purl", Status: "not_affected", Justification: "vulnerable_code_not_present", Stream: "rhel-10",
			ProductID: "pkg:rpm/redhat/microcode_ctl", BaseID: "pkg:rpm/redhat/microcode_ctl"},
		{CVE: "CVE-2026-88265", IDType: "purl", Status: "affected", Stream: "rhel-9",
			ProductID: "pkg:rpm/redhat/crun@1.14.3-2.el9", BaseID: "pkg:rpm/redhat/crun"},
	}
	var got []source.Statement
	if err := emitStatements(in, time.Unix(0, 0), func(s source.Statement) error { got = append(got, s); return nil }); err != nil {
		t.Fatal(err)
	}
	want := []struct{ version, kind string }{
		{"2:8.2.2637-23.el9_7.2", db.VersionKindBoundary}, // not_affected for a named build
		{"2:8.2.2637-20.el9_4.2", db.VersionKindBoundary}, // fixed in a named build
		{"", ""}, // not_affected naming no build: every version
		{"", ""}, // affected stays a verdict for every version
	}
	for i, w := range want {
		if got[i].Version != w.version || got[i].VersionKind != w.kind {
			t.Errorf("%s %s: got version %q kind %q, want %q %q", in[i].Status, in[i].ProductID, got[i].Version, got[i].VersionKind, w.version, w.kind)
		}
	}

	// The boundary is the build Red Hat checked: an older build of the stream
	// does not reach it, the same build and a newer one do.
	row := db.Statement{BaseID: got[0].BaseID, VersionKind: got[0].VersionKind, Versions: []string{got[0].Version}}
	for v, reach := range map[string]bool{
		"2:8.2.2637-20.el9_1":   false,
		"2:8.2.2637-23.el9_7.2": true,
		"2:8.2.2637-44.el9_9":   true,
	} {
		if db.BoundaryReaches(row, v) != reach {
			t.Errorf("vim-minimal %s reaches not_affected@-23.el9_7.2 = %v, want %v", v, !reach, reach)
		}
	}
}
