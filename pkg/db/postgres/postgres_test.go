package postgres

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/getreeldev/reel-vex/pkg/db"
	"github.com/getreeldev/reel-vex/pkg/db/dbtest"
	"github.com/getreeldev/reel-vex/pkg/ingest"
	"github.com/getreeldev/reel-vex/pkg/source"
)

// TestPG exercises the Postgres backend against a real server. It is skipped
// unless REEL_VEX_TEST_PG_DSN is set, so the default `go test ./...` (no Docker)
// stays green; under CI=true a missing DSN fails it instead (CI's unit job
// runs `go test -skip TestPG`, its integration job runs it with a database).
// Run locally/CI with:
//
//	REEL_VEX_TEST_PG_DSN='postgres://user:pass@localhost:5432/db?sslmode=disable' \
//	  go test -count=1 -run TestPG ./pkg/db/postgres/
//
// It validates the dialect ports that the dry-run flagged: ANY-array IN lists,
// the IS DISTINCT FROM conditional-upsert skip, the scope gate, the row scan,
// and the migration set (including the covering index).
func TestPG(t *testing.T) {
	dsn := os.Getenv("REEL_VEX_TEST_PG_DSN")
	if dsn == "" {
		if os.Getenv("CI") == "true" {
			t.Fatal("REEL_VEX_TEST_PG_DSN not set under CI=true: TestPG needs a database")
		}
		t.Skip("set REEL_VEX_TEST_PG_DSN to run the Postgres backend test")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer d.Close()

	// Clean slate (Open ran migrations; wipe rows so reruns are deterministic).
	if _, err := d.pool.Exec(t.Context(), `TRUNCATE statements, vendors, product_aliases, adapter_state, adapter_documents`); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	// Vendor + adapter_state watermark round-trips.
	if err := d.UpsertVendor("redhat", "Red Hat"); err != nil {
		t.Fatalf("UpsertVendor: %v", err)
	}
	if err := d.UpsertAdapterState("redhat", "https://example/feed", "2026-06-01T00:00:00Z"); err != nil {
		t.Fatalf("UpsertAdapterState: %v", err)
	}
	if ls, err := d.AdapterLastSynced("redhat"); err != nil || ls != "2026-06-01T00:00:00Z" {
		t.Fatalf("AdapterLastSynced = %q, %v", ls, err)
	}
	if states, err := d.AdapterStates(); err != nil || states["redhat"] != (db.AdapterState{FeedURL: "https://example/feed", Watermark: "2026-06-01T00:00:00Z"}) {
		t.Fatalf("AdapterStates = %+v, %v; want the feed and watermark, and never in sync", states, err)
	}
	if err := d.MarkInSync("redhat"); err != nil {
		t.Fatalf("MarkInSync: %v", err)
	}
	// A later run that does not mark it leaves the mark where it was.
	if err := d.UpsertAdapterState("redhat", "https://example/feed", ""); err != nil {
		t.Fatalf("UpsertAdapterState: %v", err)
	}
	if states, err := d.AdapterStates(); err != nil || states["redhat"].InSyncAt == "" {
		t.Fatalf("AdapterStates after MarkInSync = %+v, %v", states, err)
	}
	if _, err := d.LastIngestAt(); err != nil {
		t.Fatalf("LastIngestAt: %v", err)
	}

	// Document fingerprints: empty before any save, each save replaces the
	// adapter's whole set and no other adapter's, an empty save clears it.
	if fps, err := d.DocumentFingerprints("ubuntu-vex"); err != nil || len(fps) != 0 {
		t.Fatalf("DocumentFingerprints before a save = %v, %v", fps, err)
	}
	first := map[string]string{"CVE-1": "1:aa", "CVE-2": "1:bb"}
	if err := d.SaveDocumentFingerprints("ubuntu-vex", first); err != nil {
		t.Fatalf("SaveDocumentFingerprints: %v", err)
	}
	if err := d.SaveDocumentFingerprints("other", map[string]string{"CVE-1": "1:zz"}); err != nil {
		t.Fatalf("SaveDocumentFingerprints: %v", err)
	}
	second := map[string]string{"CVE-2": "1:cc", "CVE-3": "1:dd"}
	if err := d.SaveDocumentFingerprints("ubuntu-vex", second); err != nil {
		t.Fatalf("SaveDocumentFingerprints: %v", err)
	}
	if fps, err := d.DocumentFingerprints("ubuntu-vex"); err != nil || !maps.Equal(fps, second) {
		t.Fatalf("DocumentFingerprints = %v, %v; want %v", fps, err, second)
	}
	if fps, err := d.DocumentFingerprints("other"); err != nil || fps["CVE-1"] != "1:zz" || len(fps) != 1 {
		t.Fatalf("another adapter's fingerprints = %v, %v", fps, err)
	}
	if err := d.SaveDocumentFingerprints("ubuntu-vex", nil); err != nil {
		t.Fatalf("SaveDocumentFingerprints(nil): %v", err)
	}
	if fps, err := d.DocumentFingerprints("ubuntu-vex"); err != nil || len(fps) != 0 {
		t.Fatalf("DocumentFingerprints after clearing = %v, %v", fps, err)
	}

	// Ping answers on a live pool and fails on a closed one (/healthz's 503).
	if err := d.Ping(t.Context()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	closed, err := Open(dsn)
	if err != nil {
		t.Fatalf("Open (second pool): %v", err)
	}
	closed.Close()
	if err := closed.Ping(t.Context()); err == nil {
		t.Fatal("Ping on a closed pool: want an error, got nil")
	}

	// Statements: one plain, one with no versions or justification (empty
	// list and empty string), one product-scoped (Rancher-style) to exercise the scope gate.
	stmts := []db.Statement{
		{Vendor: "redhat", CVE: "CVE-2024-0001", ProductID: "pkg:rpm/redhat/bash", BaseID: "pkg:rpm/redhat/bash", Versions: []string{"5.1"}, IDType: "purl", Status: "not_affected", Justification: "vulnerable_code_not_present", Updated: "2026-06-01T00:00:00Z", SourceFormat: "csaf"},
		{Vendor: "redhat", CVE: "CVE-2024-0002", ProductID: "pkg:rpm/redhat/curl", BaseID: "pkg:rpm/redhat/curl", IDType: "purl", Status: "fixed", Updated: "2026-06-01T00:00:00Z", SourceFormat: "csaf"},
		{Vendor: "rancher", CVE: "CVE-2024-0001", ProductID: "pkg:rpm/redhat/bash", BaseID: "pkg:rpm/redhat/bash", IDType: "purl", Status: "not_affected", Justification: "inline_mitigations_already_exist", Updated: "2026-06-01T00:00:00Z", SourceFormat: "openvex", Scope: "pkg:oci/rancher/some-image"},
	}
	if err := d.BulkInsert(stmts); err != nil {
		t.Fatalf("BulkInsert: %v", err)
	}

	// CVE query (ANY-array IN list). Unscoped query: the scoped Rancher row must
	// be withheld, so only the redhat CVE-0001 row comes back.
	got, err := d.QueryStatements(db.QueryFilters{CVEs: []string{"CVE-2024-0001"}})
	if err != nil {
		t.Fatalf("QueryStatements cve: %v", err)
	}
	if len(got) != 1 || got[0].Vendor != "redhat" {
		t.Fatalf("scope gate (no scope): want 1 redhat row, got %d: %+v", len(got), got)
	}
	if got[0].Justification != "vulnerable_code_not_present" {
		t.Fatalf("scan: justification = %q", got[0].Justification)
	}

	// Naming the scope reveals the scoped row too (2 rows now).
	got, err = d.QueryStatements(db.QueryFilters{CVEs: []string{"CVE-2024-0001"}, Scopes: []string{"pkg:oci/rancher/some-image"}})
	if err != nil {
		t.Fatalf("QueryStatements scoped: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("scope gate (with scope): want 2 rows, got %d", len(got))
	}

	// Broad mode (base_id, no CVE) + vendor filter.
	got, err = d.QueryStatements(db.QueryFilters{ProductBaseIDs: []string{"pkg:rpm/redhat/bash", "pkg:rpm/redhat/curl"}, Vendors: []string{"redhat"}})
	if err != nil {
		t.Fatalf("QueryStatements broad: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("broad mode: want 2 redhat rows, got %d", len(got))
	}

	// Conditional-upsert skip: re-inserting the SAME verdict with a newer
	// `updated` must NOT rewrite the row (IS DISTINCT FROM => WHERE false), so
	// `updated` stays the original value.
	same := stmts[1]
	same.Updated = "2026-12-31T00:00:00Z"
	if err := d.BulkInsert([]db.Statement{same}); err != nil {
		t.Fatalf("BulkInsert no-op: %v", err)
	}
	got, _ = d.QueryStatements(db.QueryFilters{CVEs: []string{"CVE-2024-0002"}})
	if len(got) != 1 || got[0].Updated != "2026-06-01T00:00:00Z" {
		t.Fatalf("conditional upsert should have skipped; updated = %q", got[0].Updated)
	}

	// A changed version list DOES update, in place.
	changed := stmts[1]
	changed.Versions = []string{"8.0"}
	changed.Updated = "2026-12-31T00:00:00Z"
	if err := d.BulkInsert([]db.Statement{changed}); err != nil {
		t.Fatalf("BulkInsert change: %v", err)
	}
	got, _ = d.QueryStatements(db.QueryFilters{CVEs: []string{"CVE-2024-0002"}})
	if len(got) != 1 || !slices.Equal(got[0].Versions, []string{"8.0"}) || got[0].Updated != "2026-12-31T00:00:00Z" {
		t.Fatalf("version change not applied: %+v", got)
	}

	// Aliases. The bulk load goes through COPY + a set-based upsert (like
	// BulkInsert), so exercise the multi-row path, within-batch duplicate-PK
	// dedup (DISTINCT ON — a single statement can't touch the same conflict
	// target twice), and the re-upsert (ON CONFLICT) path — not just one row.
	if err := d.BulkUpsertAliases([]db.Alias{
		{Vendor: "redhat", SourceNS: "repo", SourceID: "rhel-9", TargetNS: "cpe", TargetID: "cpe:/o:redhat:9", Updated: "2026-06-01T00:00:00Z"},
		{Vendor: "redhat", SourceNS: "repo", SourceID: "rhel-8", TargetNS: "cpe", TargetID: "cpe:/o:redhat:8", Updated: "2026-06-01T00:00:00Z"},
		// Duplicate PK within the same batch (later updated value should win via ctid DESC).
		{Vendor: "redhat", SourceNS: "repo", SourceID: "rhel-9", TargetNS: "cpe", TargetID: "cpe:/o:redhat:9", Updated: "2026-06-02T00:00:00Z"},
	}); err != nil {
		t.Fatalf("BulkUpsertAliases (multi/dup): %v", err)
	}
	if tgts, err := d.LookupAliases("repo", "rhel-9", "cpe"); err != nil || len(tgts) != 1 {
		t.Fatalf("LookupAliases rhel-9 = %v, %v", tgts, err)
	}
	if n, err := d.AliasCount(); err != nil || n != 2 {
		t.Fatalf("AliasCount = %d, %v; want 2 (the within-batch duplicate must collapse)", n, err)
	}

	// Re-upsert an existing PK: row count is unchanged, updated is refreshed.
	if err := d.BulkUpsertAliases([]db.Alias{
		{Vendor: "redhat", SourceNS: "repo", SourceID: "rhel-9", TargetNS: "cpe", TargetID: "cpe:/o:redhat:9", Updated: "2026-07-01T00:00:00Z"},
	}); err != nil {
		t.Fatalf("BulkUpsertAliases (re-upsert): %v", err)
	}
	if n, err := d.AliasCount(); err != nil || n != 2 {
		t.Fatalf("AliasCount after re-upsert = %d, %v; want 2 (no new row on conflict)", n, err)
	}

	// Stats.
	s, err := d.RefreshStats()
	if err != nil {
		t.Fatalf("RefreshStats: %v", err)
	}
	if s.Statements < 2 || s.Vendors < 1 || s.Aliases != 2 {
		t.Fatalf("Stats looks wrong: %+v", s)
	}

	// Covering index is built post-ingest (not in the migration). EnsureCoveringIndex
	// creates it, and is idempotent on a second call.
	if err := d.EnsureCoveringIndex(); err != nil {
		t.Fatalf("EnsureCoveringIndex: %v", err)
	}
	var idxExists bool
	if err := d.pool.QueryRow(t.Context(),
		`SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE indexname = 'idx_statements_broad')`).Scan(&idxExists); err != nil {
		t.Fatalf("index existence check: %v", err)
	}
	if !idxExists {
		t.Fatal("EnsureCoveringIndex did not create idx_statements_broad")
	}
	if err := d.EnsureCoveringIndex(); err != nil {
		t.Fatalf("EnsureCoveringIndex (idempotent): %v", err)
	}

	testSweeps(t, d, dsn)
	testExactLists(t, d)
	testBoundaries(t, d)
}

// exactRow builds an exact-list Ubuntu row for CVE-2024-1234 on 22.04.
func exactRow(cve, name, arch, status, justification string, versions ...string) db.Statement {
	return db.Statement{Vendor: "ubuntu", CVE: cve,
		ProductID: "pkg:deb/ubuntu/" + name + "?arch=" + arch + "&distro=ubuntu-22.04",
		BaseID:    "pkg:deb/ubuntu/" + name + "?distro=ubuntu-22.04", Versions: versions, VersionKind: "exact",
		IDType: "purl", Status: status, Justification: justification, Updated: "2026-06-01T00:00:00Z",
		SourceFormat: "openvex", AdapterID: "ubuntu-vex"}
}

func ubuntuBase(name string) string { return "pkg:deb/ubuntu/" + name + "?distro=ubuntu-22.04" }

// testExactLists covers strict matching of exact-list rows in SQL: the
// canonical example, the passthrough of every other row, honest LIMIT, and a
// plan that stays on the covering index.
func testExactLists(t *testing.T, d *DB) {
	ctx := t.Context()
	if _, err := d.pool.Exec(ctx, `TRUNCATE statements`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	const cve = "CVE-2024-1234"
	rows := []db.Statement{
		exactRow(cve, "openssl", "amd64", "fixed", "", "1.10", "1.11"),
		exactRow(cve, "zlib", "amd64", "not_affected", "vulnerable_code_not_present", "1.2", "1.3"),
		exactRow(cve, "curl", "amd64", "affected", "", "7.81"),
		exactRow(cve, "glibc", "amd64", "affected", "", "2.35-1"),
		exactRow(cve, "glibc", "amd64", "fixed", "", "2.35-2"),
		// The same package on arm64 lists another build; another CVE lists
		// another version; a verdict stated with no version has an empty list.
		exactRow(cve, "openssl", "arm64", "fixed", "", "1.12"),
		exactRow("CVE-2024-9999", "openssl", "amd64", "fixed", "", "1.09"),
		exactRow(cve, "bash", "amd64", "not_affected", "component_not_present"),
		// A kind '' row passes through whatever version is asked.
		{Vendor: "debian", CVE: cve, ProductID: "pkg:deb/ubuntu/openssl?distro=ubuntu-22.04",
			BaseID: ubuntuBase("openssl"), Versions: []string{"0.9"}, IDType: "purl", Status: "fixed",
			Updated: "2026-06-01T00:00:00Z", SourceFormat: "oval"},
	}
	// Filler so the planner faces a table where the covering index matters.
	for i := 0; i < 30000; i++ {
		f := exactRow(fmt.Sprintf("CVE-2023-%d", i%500), fmt.Sprintf("pkg%d", i/500), "amd64", "fixed", "", fmt.Sprintf("1.%d", i%7))
		rows = append(rows, f)
	}
	if err := d.BulkInsert(rows); err != nil {
		t.Fatalf("BulkInsert: %v", err)
	}
	if err := d.EnsureCoveringIndex(); err != nil {
		t.Fatalf("EnsureCoveringIndex: %v", err)
	}
	// VACUUM sets the visibility map, as autovacuum does in production;
	// without it an index-only scan looks no cheaper than a heap scan.
	if _, err := d.pool.Exec(ctx, `VACUUM ANALYZE statements`); err != nil {
		t.Fatalf("vacuum: %v", err)
	}

	pv := func(base, version string) db.BaseVersion { return db.BaseVersion{Base: base, Version: version} }
	render := func(got []db.Statement) []string {
		var out []string
		for _, s := range got {
			out = append(out, fmt.Sprintf("%s %s %s %s %v", s.Vendor, s.CVE, s.ProductID, s.Status, s.Versions))
		}
		return out
	}
	query := func(t *testing.T, f db.QueryFilters, want ...string) {
		t.Helper()
		got, err := d.QueryStatements(f)
		if err != nil {
			t.Fatalf("QueryStatements: %v", err)
		}
		if g := render(got); strings.Join(g, "\n") != strings.Join(want, "\n") {
			t.Errorf("got:\n%s\nwant:\n%s", strings.Join(g, "\n"), strings.Join(want, "\n"))
		}
	}
	amd := func(name string) string { return "pkg:deb/ubuntu/" + name + "?arch=amd64&distro=ubuntu-22.04" }
	arm := func(name string) string { return "pkg:deb/ubuntu/" + name + "?arch=arm64&distro=ubuntu-22.04" }

	t.Run("a versioned query gets only the verdict listing that version, narrowed to it", func(t *testing.T) {
		query(t, db.QueryFilters{CVEs: []string{cve, "CVE-2024-9999"}, ProductBaseIDs: []string{ubuntuBase("openssl")},
			ExactVersions: []db.BaseVersion{pv(ubuntuBase("openssl"), "1.11")}},
			"ubuntu "+cve+" "+amd("openssl")+" fixed [1.11]",
			"debian "+cve+" pkg:deb/ubuntu/openssl?distro=ubuntu-22.04 fixed [0.9]")
	})
	t.Run("an unlisted version matches nothing exact", func(t *testing.T) {
		query(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{ubuntuBase("openssl")},
			ExactVersions: []db.BaseVersion{pv(ubuntuBase("openssl"), "1.09")}},
			"debian "+cve+" pkg:deb/ubuntu/openssl?distro=ubuntu-22.04 fixed [0.9]")
	})
	t.Run("no version keeps every list whole", func(t *testing.T) {
		query(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{ubuntuBase("openssl"), ubuntuBase("glibc")},
			ExactVersions: []db.BaseVersion{pv(ubuntuBase("openssl"), ""), pv(ubuntuBase("glibc"), "")}},
			"ubuntu "+cve+" "+amd("glibc")+" affected [2.35-1]",
			"ubuntu "+cve+" "+amd("glibc")+" fixed [2.35-2]",
			"ubuntu "+cve+" "+amd("openssl")+" fixed [1.10 1.11]",
			"ubuntu "+cve+" "+arm("openssl")+" fixed [1.12]",
			"debian "+cve+" pkg:deb/ubuntu/openssl?distro=ubuntu-22.04 fixed [0.9]")
	})
	t.Run("glibc at one build gets its own verdict only", func(t *testing.T) {
		query(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{ubuntuBase("glibc")},
			ExactVersions: []db.BaseVersion{pv(ubuntuBase("glibc"), "2.35-1")}},
			"ubuntu "+cve+" "+amd("glibc")+" affected [2.35-1]")
	})
	t.Run("a base also named without a version is not narrowed", func(t *testing.T) {
		query(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{ubuntuBase("glibc")},
			ExactVersions: []db.BaseVersion{pv(ubuntuBase("glibc"), "2.35-1"), pv(ubuntuBase("glibc"), "")}},
			"ubuntu "+cve+" "+amd("glibc")+" affected [2.35-1]",
			"ubuntu "+cve+" "+amd("glibc")+" fixed [2.35-2]")
	})
	t.Run("each product is paired with its own version; an empty list matches any", func(t *testing.T) {
		query(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{ubuntuBase("curl"), ubuntuBase("zlib"), ubuntuBase("bash")},
			ExactVersions: []db.BaseVersion{pv(ubuntuBase("curl"), "1.2"), pv(ubuntuBase("zlib"), "1.3"), pv(ubuntuBase("bash"), "5.1")}},
			"ubuntu "+cve+" "+amd("bash")+" not_affected []",
			"ubuntu "+cve+" "+amd("zlib")+" not_affected [1.3]")
	})
	t.Run("an arm64 list never admits an amd64 row", func(t *testing.T) {
		query(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{ubuntuBase("openssl")},
			ExactVersions: []db.BaseVersion{pv(ubuntuBase("openssl"), "1.12")}},
			"ubuntu "+cve+" "+arm("openssl")+" fixed [1.12]",
			"debian "+cve+" pkg:deb/ubuntu/openssl?distro=ubuntu-22.04 fixed [0.9]")
	})
	t.Run("limit counts the rows kept", func(t *testing.T) {
		// Without the filter in SQL, the first row by order (glibc affected)
		// would fill the page and then be dropped.
		query(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{ubuntuBase("glibc")},
			ExactVersions: []db.BaseVersion{pv(ubuntuBase("glibc"), "2.35-2")}, Limit: 1},
			"ubuntu "+cve+" "+amd("glibc")+" fixed [2.35-2]")
	})
	t.Run("a source base admits no exact row", func(t *testing.T) {
		query(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{ubuntuBase("openssl")},
			SourceBases: []string{ubuntuBase("openssl")}},
			"debian "+cve+" pkg:deb/ubuntu/openssl?distro=ubuntu-22.04 fixed [0.9]")
	})
	t.Run("limit counts the rows a source base keeps", func(t *testing.T) {
		// Without the filter in SQL, glibc's exact rows would fill the page.
		query(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{ubuntuBase("glibc"), ubuntuBase("openssl")},
			SourceBases: []string{ubuntuBase("glibc")}, Limit: 1},
			"ubuntu "+cve+" "+amd("openssl")+" fixed [1.10 1.11]")
	})

	t.Run("plan stays on the indexes the query used without it", func(t *testing.T) {
		bases := []string{ubuntuBase("openssl"), ubuntuBase("glibc"), ubuntuBase("pkg3")}
		versions := []db.BaseVersion{pv(bases[0], "1.11"), pv(bases[1], "2.35-1"), pv(bases[2], "1.3")}
		for name, f := range map[string]db.QueryFilters{
			"cve":   {CVEs: []string{cve}, ProductBaseIDs: bases},
			"broad": {ProductBaseIDs: bases, Limit: 50001},
		} {
			q, args, _ := statementsQuery(f)
			without := explain(t, d, q, args...)
			f.ExactVersions = versions
			q, args, _ = statementsQuery(f)
			with := explain(t, d, q, args...)
			t.Logf("%s plan without exact versions:\n%s\n%s plan with:\n%s", name, without, name, with)
			if scanNodes(with) != scanNodes(without) || strings.Contains(with, "Seq Scan") || strings.Contains(with, "SubPlan") {
				t.Errorf("%s: the exact-list filter changed the access path or added a seq scan or SubPlan:\nwithout:\n%s\nwith:\n%s", name, without, with)
			}
			if name == "broad" && !strings.Contains(with, "Index Only Scan using idx_statements_broad") {
				t.Errorf("broad: want an index-only scan of the covering index:\n%s", with)
			}
		}
	})
	t.Run("a boundary read's cursor stays on the indexes the query used without it", func(t *testing.T) {
		bases := []string{ubuntuBase("openssl"), ubuntuBase("glibc"), ubuntuBase("pkg3")}
		for name, f := range map[string]db.QueryFilters{
			"cve":   {CVEs: []string{cve}, ProductBaseIDs: bases},
			"broad": {ProductBaseIDs: bases, Limit: 50001},
		} {
			q, args, _ := statementsQuery(f)
			without := explain(t, d, q, args...)
			f.BoundaryVersions = []db.BaseVersion{pv(bases[0], "1.11")}
			q, args, _ = boundaryCursor(f)
			with := explain(t, d, q, args...)
			t.Logf("%s plan of the query:\n%s\n%s plan of its cursor:\n%s", name, without, name, with)
			if scanNodes(with) != scanNodes(without) || strings.Contains(with, "Seq Scan") {
				t.Errorf("%s: the cursor changed the access path or added a seq scan:\nquery:\n%s\ncursor:\n%s", name, without, with)
			}
			if name == "broad" && !strings.Contains(with, "Index Only Scan using idx_statements_broad") {
				t.Errorf("broad: want an index-only scan of the covering index:\n%s", with)
			}
		}
	})
}

// boundaryRow builds a fixed-in row of kind boundary (an empty kind when
// version is empty, as the adapters emit an open verdict).
func boundaryRow(cve, base, status, version string) db.Statement {
	s := db.Statement{Vendor: "acme", CVE: cve, ProductID: base, BaseID: base, IDType: "purl", Status: status,
		Updated: "2026-06-01T00:00:00Z", SourceFormat: "oval", AdapterID: "acme-oval"}
	if version != "" {
		s.Versions, s.VersionKind = []string{version}, db.VersionKindBoundary
	}
	return s
}

// testBoundaries covers boundary rows: a versioned query gets a fixed-in row
// only at or above its version, in each ecosystem's ordering, with Offset and
// Limit counting only the rows kept — across several cursor batches too.
func testBoundaries(t *testing.T, d *DB) {
	ctx := t.Context()
	if _, err := d.pool.Exec(ctx, `TRUNCATE statements`); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	const (
		cve    = "CVE-2022-37434"
		zlib   = "pkg:deb/debian/zlib?distro=debian-12"
		ds389  = "pkg:deb/debian/389-ds-base?distro=debian-12"
		sudo   = "pkg:rpm/oracle/sudo?distro=oracle-8"
		socat  = "pkg:apk/alpine/socat?distro=alpine-3.22"
		gem    = "pkg:gem/rack"
		paging = "pkg:deb/debian/paging?distro=debian-12"
	)
	rows := []db.Statement{
		boundaryRow(cve, zlib, "fixed", "1:1.2.11.dfsg-4.1"),
		boundaryRow(cve, ds389, "affected", ""),
		boundaryRow(cve, sudo, "fixed", "0:1.9.5p2-1.el8_9"),
		boundaryRow(cve, socat, "fixed", "1.8.1.2-r0"),
		boundaryRow(cve, gem, "fixed", "2.2.0"),
		// A kind '' row passes through whatever version is asked.
		{Vendor: "legacy", CVE: cve, ProductID: zlib, BaseID: zlib, Versions: []string{"9:9"}, IDType: "purl",
			Status: "fixed", Updated: "2026-06-01T00:00:00Z", SourceFormat: "oval"},
	}
	// 600 rows of one base, one per CVE, fixed alternately at 1.0-1 and 3.0-1:
	// a query at 2.0-1 keeps every other one, spread over several FETCHes.
	for i := 0; i < 600; i++ {
		v := "1.0-1"
		if i%2 == 1 {
			v = "3.0-1"
		}
		rows = append(rows, boundaryRow(fmt.Sprintf("CVE-2000-%04d", i), paging, "fixed", v))
	}
	if err := d.BulkInsert(rows); err != nil {
		t.Fatalf("BulkInsert: %v", err)
	}
	pv := func(base, version string) db.BaseVersion { return db.BaseVersion{Base: base, Version: version} }
	kept := func(t *testing.T, f db.QueryFilters) []string {
		t.Helper()
		got, err := d.QueryStatements(f)
		if err != nil {
			t.Fatalf("QueryStatements: %v", err)
		}
		var out []string
		for _, s := range got {
			out = append(out, s.Vendor+" "+s.BaseID+" "+s.CVE)
		}
		return out
	}
	one := func(t *testing.T, base, version string, want ...string) {
		t.Helper()
		got := kept(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{base}, BoundaryVersions: []db.BaseVersion{pv(base, version)}})
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s at %q: got %v, want %v", base, version, got, want)
		}
	}
	acme := func(base string) string { return "acme " + base + " " + cve }

	t.Run("dpkg: below, at, above, and the epoch", func(t *testing.T) {
		legacy := "legacy " + zlib + " " + cve
		one(t, zlib, "1:1.2.11.dfsg-2", legacy)
		one(t, zlib, "1:1.2.11.dfsg-4.1", acme(zlib), legacy)
		one(t, zlib, "1:1.2.13.dfsg-1", acme(zlib), legacy)
		// A missing epoch is 0, below the stated 1:.
		one(t, zlib, "1.2.13.dfsg-1", legacy)
		one(t, zlib, "", acme(zlib), legacy)
	})
	t.Run("a verdict with no version holds for any version", func(t *testing.T) {
		one(t, ds389, "2.3.1+dfsg1-1+deb12u1", acme(ds389))
	})
	t.Run("rpm: the epoch inline and absent are one", func(t *testing.T) {
		one(t, sudo, "1.9.5p2-1.el8_8", nil...)
		one(t, sudo, "1.9.5p2-1.el8_9", acme(sudo))
		one(t, sudo, "0:1.9.5p2-1.el8_9", acme(sudo))
		one(t, sudo, "1.9.15p5-1.el8", acme(sudo))
		one(t, sudo, "x:1.9.15p5-1.el8", nil...)
	})
	t.Run("apk", func(t *testing.T) {
		one(t, socat, "1.8.0.3-r0", nil...)
		one(t, socat, "1.8.1.2-r0", acme(socat))
		one(t, socat, "1.8.1.2-r1", acme(socat))
		one(t, socat, "not a version", nil...)
	})
	t.Run("an ecosystem with no ordering is withheld from a versioned query", func(t *testing.T) {
		one(t, gem, "3.0.0", nil...)
		one(t, gem, "", acme(gem))
	})
	t.Run("a base named once without a version keeps its rows", func(t *testing.T) {
		got := kept(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{socat},
			BoundaryVersions: []db.BaseVersion{pv(socat, "1.8.0.3-r0"), pv(socat, "")}})
		if len(got) != 1 {
			t.Errorf("got %v, want the socat row", got)
		}
	})
	t.Run("one of several versions reaching keeps the row", func(t *testing.T) {
		got := kept(t, db.QueryFilters{CVEs: []string{cve}, ProductBaseIDs: []string{socat},
			BoundaryVersions: []db.BaseVersion{pv(socat, "1.8.0.3-r0"), pv(socat, "1.9-r0")}})
		if len(got) != 1 {
			t.Errorf("got %v, want the socat row", got)
		}
	})

	// The rows of the paging base a query at 2.0-1 keeps: the even CVEs, in
	// the query's order.
	var reach []string
	for i := 0; i < 600; i += 2 {
		reach = append(reach, fmt.Sprintf("acme %s CVE-2000-%04d", paging, i))
	}
	page := func(t *testing.T, offset, limit int, want []string) {
		t.Helper()
		got := kept(t, db.QueryFilters{ProductBaseIDs: []string{paging}, BoundaryVersions: []db.BaseVersion{pv(paging, "2.0-1")},
			Offset: offset, Limit: limit})
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("offset %d limit %d: got %d rows (%v…), want %d", offset, limit, len(got), got[:min(len(got), 3)], len(want))
		}
	}
	t.Run("offset and limit count only the rows kept", func(t *testing.T) {
		page(t, 0, 0, reach)
		page(t, 0, 1, reach[:1])
		page(t, 1, 1, reach[1:2])
		page(t, 10, 250, reach[10:260])
		page(t, 290, 50, reach[290:])
		page(t, 300, 5, nil)
	})
	t.Run("the same paging on the fake", func(t *testing.T) {
		fake := dbtest.New()
		defer fake.Close()
		if err := fake.BulkInsert(rows); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct{ offset, limit int }{{0, 0}, {10, 250}, {290, 50}} {
			want, _ := d.QueryStatements(db.QueryFilters{ProductBaseIDs: []string{paging}, BoundaryVersions: []db.BaseVersion{pv(paging, "2.0-1")}, Offset: c.offset, Limit: c.limit})
			got, _ := fake.QueryStatements(db.QueryFilters{ProductBaseIDs: []string{paging}, BoundaryVersions: []db.BaseVersion{pv(paging, "2.0-1")}, Offset: c.offset, Limit: c.limit})
			if len(got) != len(want) || (len(got) > 0 && (got[0].CVE != want[0].CVE || got[len(got)-1].CVE != want[len(want)-1].CVE)) {
				t.Errorf("offset %d limit %d: fake gives %d rows, Postgres %d", c.offset, c.limit, len(got), len(want))
			}
		}
	})
}

// sweepRow builds a statement owned by adapter (empty = NULL owner). Every row
// shares vendor redhat and source_format csaf, so two adapters' rows differ
// only by owner — the case a sweep must tell apart.
func sweepRow(adapter, cve, product, scope string) db.Statement {
	return db.Statement{Vendor: "redhat", CVE: cve, ProductID: product, BaseID: product, IDType: "purl",
		Status: "not_affected", Updated: "2026-06-01T00:00:00Z", SourceFormat: "csaf", Scope: scope, AdapterID: adapter}
}

// testSweeps runs the removal subtests: sweep, replace (scoped sweep),
// withdraw, the session lifecycle, the owner column and migration v2.
func testSweeps(t *testing.T, d *DB, dsn string) {
	ctx := t.Context()
	reset := func(t *testing.T) {
		t.Helper()
		if _, err := d.pool.Exec(ctx, `TRUNCATE statements`); err != nil {
			t.Fatalf("truncate: %v", err)
		}
		if err := d.ResetSweeps(); err != nil {
			t.Fatalf("ResetSweeps: %v", err)
		}
	}
	insert := func(t *testing.T, rows ...db.Statement) {
		t.Helper()
		if err := d.BulkInsert(rows); err != nil {
			t.Fatalf("BulkInsert: %v", err)
		}
	}
	start := func(t *testing.T, adapter string, keys ...db.StatementKey) {
		t.Helper()
		if err := d.StartSweep(adapter); err != nil {
			t.Fatalf("StartSweep: %v", err)
		}
		if err := d.RecordSeen(adapter, keys); err != nil {
			t.Fatalf("RecordSeen: %v", err)
		}
	}
	// remaining lists every row as "owner|cve|product|scope", owner "-" for NULL.
	remaining := func(t *testing.T) map[string]bool {
		t.Helper()
		rows, err := d.pool.Query(ctx, `SELECT coalesce(adapter_id, '-') || '|' || cve || '|' || product_id || '|' || scope FROM statements`)
		if err != nil {
			t.Fatalf("list rows: %v", err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatalf("list rows: %v", err)
		}
		out := map[string]bool{}
		for _, r := range got {
			out[r] = true
		}
		return out
	}
	wantRows := func(t *testing.T, want ...string) {
		t.Helper()
		got := remaining(t)
		if len(got) != len(want) {
			t.Fatalf("rows = %v, want %v", got, want)
		}
		for _, w := range want {
			if !got[w] {
				t.Fatalf("rows = %v, missing %q", got, w)
			}
		}
	}
	seenExists := func(t *testing.T, adapter string) bool {
		t.Helper()
		var ok bool
		if err := d.pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, pgx.Identifier{seenTable(adapter)}.Sanitize()).Scan(&ok); err != nil {
			t.Fatalf("seen table lookup: %v", err)
		}
		return ok
	}
	owner := func(t *testing.T, cve, product string) *string {
		t.Helper()
		var o *string
		if err := d.pool.QueryRow(ctx, `SELECT adapter_id FROM statements WHERE cve = $1 AND product_id = $2`, cve, product).Scan(&o); err != nil {
			t.Fatalf("owner: %v", err)
		}
		return o
	}
	// key is the seen key of a sweepRow: not_affected, no justification.
	key := func(cve, product, scope string) db.StatementKey {
		return db.StatementKey{CVE: cve, ProductID: product, Scope: scope, Status: "not_affected"}
	}

	// versionsOf reads one row's stored version list and updated.
	versionsOf := func(t *testing.T, cve, product, status string) ([]string, string) {
		t.Helper()
		var vs []string
		var updated string
		if err := d.pool.QueryRow(ctx, `SELECT versions, updated FROM statements WHERE cve = $1 AND product_id = $2 AND status = $3`,
			cve, product, status).Scan(&vs, &updated); err != nil {
			t.Fatalf("versions: %v", err)
		}
		return vs, updated
	}

	t.Run("sweep all deletes only the owner's unseen rows", func(t *testing.T) {
		reset(t)
		insert(t,
			sweepRow("a", "CVE-1", "p1", ""),
			sweepRow("a", "CVE-1", "p1", "img"), // same key but for scope: unseen
			sweepRow("a", "CVE-1", "p2", ""),
			sweepRow("a", "CVE-2", "p1", ""),
			sweepRow("a", "CVE-9", "p9", ""), // unseen
			sweepRow("b", "CVE-3", "p1", ""), // same vendor+source_format, other adapter
			sweepRow("", "CVE-4", "p1", ""),  // NULL owner
		)
		start(t, "a", key("CVE-1", "p1", ""), key("CVE-1", "p2", ""), key("CVE-2", "p1", ""), key("CVE-2", "p1", ""))
		res, err := d.FinishSweep("a", db.SweepScope{All: true}, 0.5)
		if err != nil {
			t.Fatalf("FinishSweep: %v", err)
		}
		if res != (db.SweepResult{Seen: 4, Owned: 5, Deleted: 2}) {
			t.Fatalf("result = %+v", res)
		}
		wantRows(t, "a|CVE-1|p1|", "a|CVE-1|p2|", "a|CVE-2|p1|", "b|CVE-3|p1|", "-|CVE-4|p1|")
		if seenExists(t, "a") {
			t.Fatal("seen table left after finish")
		}
	})

	t.Run("guard refuses, rolls back and keeps rows", func(t *testing.T) {
		reset(t)
		var rows []db.Statement
		var keys []db.StatementKey
		for i := 0; i < 10; i++ {
			p := fmt.Sprintf("p%d", i)
			rows = append(rows, sweepRow("a", "CVE-1", p, ""))
			if i < 5 {
				keys = append(keys, key("CVE-1", p, ""))
			}
		}
		insert(t, rows...)
		start(t, "a", keys...)
		res, err := d.FinishSweep("a", db.SweepScope{All: true}, 0.3)
		if err != nil {
			t.Fatalf("FinishSweep: %v", err)
		}
		if !res.Refused || res.Seen != 5 || res.Owned != 10 || res.Deleted != 5 || res.Reason == "" {
			t.Fatalf("result = %+v, want a refusal of 5 of 10", res)
		}
		if n := len(remaining(t)); n != 10 {
			t.Fatalf("%d rows after a refused sweep, want 10", n)
		}
		if seenExists(t, "a") {
			t.Fatal("seen table left after refusal")
		}
		// At exactly the limit the sweep runs.
		start(t, "a", keys...)
		res, err = d.FinishSweep("a", db.SweepScope{All: true}, 0.5)
		if err != nil || res.Refused || res.Deleted != 5 {
			t.Fatalf("at the limit: %+v, %v", res, err)
		}
		if n := len(remaining(t)); n != 5 {
			t.Fatalf("%d rows after the sweep, want 5", n)
		}
	})

	t.Run("a refused sweep writes nothing to statements", func(t *testing.T) {
		reset(t)
		var rows []db.Statement
		var keys []db.StatementKey
		for i := 0; i < 10; i++ {
			p := fmt.Sprintf("p%d", i)
			rows = append(rows, sweepRow("a", "CVE-1", p, ""))
			if i < 5 {
				keys = append(keys, key("CVE-1", p, ""))
			}
		}
		insert(t, rows...)
		// A deleted tuple keeps its deleter's xid in xmax even after the
		// delete rolls back, so a nonzero xmax is a delete that was performed.
		touched := func(t *testing.T) int {
			t.Helper()
			var n int
			if err := d.pool.QueryRow(ctx, `SELECT count(*) FROM statements WHERE xmax::text <> '0'`).Scan(&n); err != nil {
				t.Fatalf("xmax: %v", err)
			}
			return n
		}
		if n := touched(t); n != 0 {
			t.Fatalf("%d rows carry an xmax before the sweep; the check proves nothing", n)
		}
		start(t, "a", keys...)
		res, err := d.FinishSweep("a", db.SweepScope{All: true}, 0.3)
		if err != nil || !res.Refused || res.Deleted != 5 {
			t.Fatalf("FinishSweep = %+v, %v; want a refusal of 5", res, err)
		}
		if n := touched(t); n != 0 {
			t.Fatalf("a refused sweep deleted %d rows before rolling back", n)
		}
	})

	t.Run("a sweep deletes in batches, completely", func(t *testing.T) {
		reset(t)
		defer func(n int) { sweepBatchRows = n }(sweepBatchRows)
		// One page of the gone set per batch; 1,500 ctids span several pages.
		sweepBatchRows = 1
		var rows []db.Statement
		var keys []db.StatementKey
		want := []string{"b|CVE-0|q|", "-|CVE-0|r|"}
		for i := 0; i < 3000; i++ {
			cve, p := fmt.Sprintf("CVE-%d", i/10), fmt.Sprintf("p%d", i%10)
			rows = append(rows, sweepRow("a", cve, p, ""))
			if i%2 == 0 {
				keys = append(keys, key(cve, p, ""))
				want = append(want, "a|"+cve+"|"+p+"|")
			}
		}
		rows = append(rows, sweepRow("b", "CVE-0", "q", ""), sweepRow("", "CVE-0", "r", ""))
		insert(t, rows...)
		start(t, "a", keys...)
		res, err := d.FinishSweep("a", db.SweepScope{All: true}, 1)
		if err != nil || res != (db.SweepResult{Seen: 1500, Owned: 3000, Deleted: 1500}) {
			t.Fatalf("FinishSweep = %+v, %v", res, err)
		}
		wantRows(t, want...)
	})

	t.Run("a sweep in passes removes what one pass would", func(t *testing.T) {
		defer func(n int64) { sweepPassRows = n }(sweepPassRows)
		sweepPassRows = 200
		seed := func(t *testing.T) []string {
			t.Helper()
			reset(t)
			// Rows below and above every seen CVE belong to the open ends.
			rows := []db.Statement{sweepRow("a", "CVE-0000-1", "p", ""), sweepRow("a", "CVE-9999-1", "p", ""), sweepRow("b", "CVE-2020-1", "q", "")}
			want := []string{"b|CVE-2020-1|q|"}
			var keys []db.StatementKey
			for i := 0; i < 2000; i++ {
				cve, p := fmt.Sprintf("CVE-20%02d-%d", 10+i%15, i/10), fmt.Sprintf("p%d", i%10)
				rows = append(rows, sweepRow("a", cve, p, ""))
				if i%4 != 0 {
					keys = append(keys, key(cve, p, ""))
					want = append(want, "a|"+cve+"|"+p+"|")
				}
			}
			insert(t, rows...)
			start(t, "a", keys...)
			return want
		}

		want := seed(t)
		tx, err := d.pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		passes, err := sweepPasses(ctx, tx, seenTable("a"), 1500)
		tx.Rollback(ctx)
		if err != nil || len(passes) != 8 || passes[0].from != "" || passes[7].to != "" {
			t.Fatalf("sweepPasses = %v, %v; want 8 with open ends", passes, err)
		}
		for i := 1; i < len(passes); i++ {
			if passes[i].from == "" || passes[i].from != passes[i-1].to {
				t.Fatalf("passes %d and %d do not meet: %v", i-1, i, passes)
			}
		}
		res, err := d.FinishSweep("a", db.SweepScope{All: true}, 1)
		if err != nil || res != (db.SweepResult{Seen: 1500, Owned: 2002, Deleted: 502}) {
			t.Fatalf("FinishSweep = %+v, %v", res, err)
		}
		wantRows(t, want...)

		// The guard judges the total: 502 of 2,002 is over a fifth.
		seed(t)
		res, err = d.FinishSweep("a", db.SweepScope{All: true}, 0.2)
		if err != nil || !res.Refused || res.Owned != 2002 || res.Deleted != 502 {
			t.Fatalf("FinishSweep = %+v, %v; want a refusal of 502 of 2002", res, err)
		}
		if n := len(remaining(t)); n != 2003 {
			t.Fatalf("a refused sweep left %d rows, want 2003", n)
		}

		// A scoped sweep keeps to its CVEs: CVE-2010-0 holds p0 alone, unseen.
		seed(t)
		res, err = d.FinishSweep("a", db.SweepScope{CVEs: []string{"CVE-2010-0", "CVE-9999-1"}}, 0.2)
		if err != nil || res.Owned != 2 || res.Deleted != 2 {
			t.Fatalf("scoped FinishSweep = %+v, %v; want 2 of 2", res, err)
		}
	})

	t.Run("nothing seen and disabled refuse", func(t *testing.T) {
		reset(t)
		insert(t, sweepRow("a", "CVE-1", "p1", ""))
		start(t, "a")
		res, err := d.FinishSweep("a", db.SweepScope{All: true}, 1)
		if err != nil || res != (db.SweepResult{Refused: true, Reason: "nothing seen"}) {
			t.Fatalf("nothing seen: %+v, %v", res, err)
		}
		if seenExists(t, "a") {
			t.Fatal("seen table left after nothing-seen refusal")
		}
		for _, mf := range []float64{0, -1, math.NaN()} {
			for _, sc := range []db.SweepScope{{All: true}, {CVEs: []string{"CVE-1"}}} {
				start(t, "a", key("CVE-2", "p1", ""), key("CVE-2", "p1", ""))
				res, err := d.FinishSweep("a", sc, mf)
				if err != nil || res != (db.SweepResult{Seen: 2, Refused: true, Reason: "sweep disabled"}) {
					t.Fatalf("disabled (%v, %+v): %+v, %v", mf, sc, res, err)
				}
				if seenExists(t, "a") {
					t.Fatal("seen table left after disabled refusal")
				}
			}
		}
		wantRows(t, "a|CVE-1|p1|")
	})

	t.Run("session errors and abort", func(t *testing.T) {
		reset(t)
		insert(t, sweepRow("a", "CVE-1", "p1", ""))
		if err := d.StartSweep(""); err == nil {
			t.Error("StartSweep(\"\") succeeded")
		}
		if err := d.RecordSeen("", nil); err == nil {
			t.Error("RecordSeen(\"\") succeeded")
		}
		if _, err := d.FinishSweep("", db.SweepScope{All: true}, 1); err == nil {
			t.Error("FinishSweep(\"\") succeeded")
		}
		if err := d.AbortSweep(""); err == nil {
			t.Error("AbortSweep(\"\") succeeded")
		}
		if _, err := d.Withdraw("", []string{"CVE-1"}, 1); err == nil {
			t.Error("Withdraw(\"\") succeeded")
		}
		if err := d.RecordSeen("a", []db.StatementKey{key("CVE-1", "p1", "")}); err == nil {
			t.Error("RecordSeen with no session succeeded")
		}
		if _, err := d.FinishSweep("a", db.SweepScope{All: true}, 1); err == nil {
			t.Error("FinishSweep with no session succeeded")
		}
		if err := d.AbortSweep("a"); err != nil {
			t.Errorf("AbortSweep with no session: %v", err)
		}
		start(t, "a", key("CVE-1", "p2", ""))
		if !seenExists(t, "a") {
			t.Fatal("StartSweep made no seen table")
		}
		if err := d.AbortSweep("a"); err != nil {
			t.Fatalf("AbortSweep: %v", err)
		}
		if seenExists(t, "a") {
			t.Fatal("seen table left after abort")
		}
		if _, err := d.FinishSweep("a", db.SweepScope{All: true}, 1); err == nil {
			t.Error("FinishSweep after abort succeeded")
		}
		wantRows(t, "a|CVE-1|p1|")
	})

	t.Run("the row belongs to whoever wrote it last", func(t *testing.T) {
		reset(t)
		insert(t, sweepRow("a", "CVE-1", "p1", ""), sweepRow("a", "CVE-2", "p1", ""))
		// b emits the same key (an Alpine package in both main and community):
		// the owner moves and nothing else, not even updated.
		same := sweepRow("b", "CVE-1", "p1", "")
		same.Updated = "2026-12-31T00:00:00Z"
		insert(t, same)
		if o := owner(t, "CVE-1", "p1"); o == nil || *o != "b" {
			t.Fatalf("owner after b's identical write = %v, want b", o)
		}
		if _, updated := versionsOf(t, "CVE-1", "p1", "not_affected"); updated != "2026-06-01T00:00:00Z" {
			t.Fatalf("an owner-only move rewrote updated: %s", updated)
		}
		// a no longer emits it: a's sweep leaves b's row alone.
		start(t, "a", key("CVE-2", "p1", ""))
		res, err := d.FinishSweep("a", db.SweepScope{All: true}, 1)
		if err != nil || res != (db.SweepResult{Seen: 1, Owned: 1}) {
			t.Fatalf("a's sweep = %+v, %v; want nothing deleted", res, err)
		}
		wantRows(t, "b|CVE-1|p1|", "a|CVE-2|p1|")
		// b no longer emits it either: b's sweep deletes it.
		start(t, "b", key("CVE-9", "p1", ""))
		res, err = d.FinishSweep("b", db.SweepScope{All: true}, 1)
		if err != nil || res != (db.SweepResult{Seen: 1, Owned: 1, Deleted: 1}) {
			t.Fatalf("b's sweep = %+v, %v; want its row deleted", res, err)
		}
		wantRows(t, "a|CVE-2|p1|")

		// A changed row moves too, with its content.
		changed := sweepRow("b", "CVE-2", "p1", "")
		changed.Versions = []string{"1.0"}
		insert(t, changed)
		if o := owner(t, "CVE-2", "p1"); o == nil || *o != "b" {
			t.Fatalf("owner after changed re-insert = %v, want b", o)
		}
		// No owner is stored as NULL, and a NULL-owned row is adopted by the
		// adapter that writes it.
		insert(t, sweepRow("", "CVE-3", "p1", ""))
		if o := owner(t, "CVE-3", "p1"); o != nil {
			t.Fatalf("empty AdapterID stored as %q, want NULL", *o)
		}
		insert(t, sweepRow("a", "CVE-3", "p1", ""))
		if o := owner(t, "CVE-3", "p1"); o == nil || *o != "a" {
			t.Fatalf("owner of a NULL-owned row after a's write = %v, want a", o)
		}
	})

	t.Run("scoped sweep replaces only the listed CVEs, with no guard", func(t *testing.T) {
		reset(t)
		insert(t,
			sweepRow("a", "CVE-1", "p1", ""),
			sweepRow("a", "CVE-1", "p2", ""),
			sweepRow("a", "CVE-2", "p1", ""),
			sweepRow("a", "CVE-2", "p2", ""),
			sweepRow("a", "CVE-3", "p1", ""),
			sweepRow("b", "CVE-1", "p3", ""),
			sweepRow("", "CVE-2", "p3", ""),
		)
		start(t, "a", key("CVE-1", "p1", ""))
		// 3 of the 4 rows in scope go: far over 1%, and allowed.
		res, err := d.FinishSweep("a", db.SweepScope{CVEs: []string{"CVE-1", "CVE-2"}}, 0.01)
		if err != nil {
			t.Fatalf("FinishSweep: %v", err)
		}
		if res != (db.SweepResult{Seen: 1, Owned: 4, Deleted: 3}) {
			t.Fatalf("result = %+v", res)
		}
		wantRows(t, "a|CVE-1|p1|", "a|CVE-3|p1|", "b|CVE-1|p3|", "-|CVE-2|p3|")
		if seenExists(t, "a") {
			t.Fatal("seen table left after scoped finish")
		}

		// A refreshed document that emitted nothing: every owned row of its CVE goes.
		start(t, "a")
		res, err = d.FinishSweep("a", db.SweepScope{CVEs: []string{"CVE-3"}}, 0.01)
		if err != nil || res != (db.SweepResult{Owned: 1, Deleted: 1}) {
			t.Fatalf("empty document: %+v, %v", res, err)
		}
		wantRows(t, "a|CVE-1|p1|", "b|CVE-1|p3|", "-|CVE-2|p3|")

		// No refreshed CVEs: nothing to do, not a refusal.
		start(t, "a", key("CVE-9", "p1", ""))
		res, err = d.FinishSweep("a", db.SweepScope{}, 0.5)
		if err != nil || res != (db.SweepResult{Seen: 1}) {
			t.Fatalf("empty CVE list: %+v, %v", res, err)
		}
		if seenExists(t, "a") {
			t.Fatal("seen table left after an empty CVE list")
		}
		wantRows(t, "a|CVE-1|p1|", "b|CVE-1|p3|", "-|CVE-2|p3|")
	})

	t.Run("withdraw deletes only the absent CVEs", func(t *testing.T) {
		reset(t)
		var rows []db.Statement
		for i := 1; i <= 10; i++ {
			rows = append(rows, sweepRow("a", fmt.Sprintf("CVE-%d", i), "p1", ""))
		}
		rows = append(rows,
			sweepRow("a", "CVE-9", "p2", ""),
			sweepRow("b", "CVE-9", "p3", ""),
			sweepRow("", "CVE-10", "p3", ""),
		)
		insert(t, rows...)
		for _, live := range [][]string{nil, {}} {
			res, err := d.Withdraw("a", live, 1)
			if err != nil || !res.Refused || res.Reason != "empty manifest" {
				t.Fatalf("empty manifest: %+v, %v", res, err)
			}
		}
		for _, mf := range []float64{0, math.NaN()} {
			res, err := d.Withdraw("a", []string{"CVE-1"}, mf)
			if err != nil || !res.Refused || res.Reason != "withdraw disabled" {
				t.Fatalf("disabled: %+v, %v", res, err)
			}
		}
		// Nine of ten held CVEs absent: over the fraction, nothing goes.
		res, err := d.Withdraw("a", []string{"CVE-1"}, 0.5)
		if err != nil || !res.Refused || res.HeldCVEs != 10 || res.WithdrawnCVEs != 9 || res.Deleted != 0 {
			t.Fatalf("over the fraction: %+v, %v", res, err)
		}
		if n := len(remaining(t)); n != 13 {
			t.Fatalf("%d rows after a refused withdrawal, want 13", n)
		}

		live := []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "CVE-6", "CVE-7", "CVE-8", "CVE-8", "CVE-1", "CVE-99"}
		res, err = d.Withdraw("a", live, 0.2)
		if err != nil {
			t.Fatalf("Withdraw: %v", err)
		}
		if res != (db.WithdrawResult{Live: 9, HeldCVEs: 10, WithdrawnCVEs: 2, Deleted: 3}) {
			t.Fatalf("result = %+v", res)
		}
		got := remaining(t)
		if len(got) != 10 || got["a|CVE-9|p1|"] || got["a|CVE-9|p2|"] || got["a|CVE-10|p1|"] ||
			!got["b|CVE-9|p3|"] || !got["-|CVE-10|p3|"] || !got["a|CVE-8|p1|"] {
			t.Fatalf("rows after withdrawal = %v", got)
		}
	})

	t.Run("reset drops seen tables and keeps a near miss", func(t *testing.T) {
		reset(t)
		start(t, "a", key("CVE-1", "p1", ""))
		start(t, "b")
		for _, q := range []string{
			`CREATE UNLOGGED TABLE sweep_seen_orphan (cve TEXT)`,
			`CREATE TABLE sweepxseenxkeep (cve TEXT)`,
		} {
			if _, err := d.pool.Exec(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		defer d.pool.Exec(ctx, `DROP TABLE IF EXISTS sweepxseenxkeep`)
		if err := d.ResetSweeps(); err != nil {
			t.Fatalf("ResetSweeps: %v", err)
		}
		var left []string
		rows, err := d.pool.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND tablename LIKE 'sweep%' ORDER BY 1`)
		if err != nil {
			t.Fatalf("list tables: %v", err)
		}
		if left, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			t.Fatalf("list tables: %v", err)
		}
		if len(left) != 1 || left[0] != "sweepxseenxkeep" {
			t.Fatalf("tables after reset = %v, want only sweepxseenxkeep", left)
		}
		if err := d.RecordSeen("a", []db.StatementKey{key("CVE-1", "p1", "")}); err == nil {
			t.Fatal("RecordSeen after reset succeeded: the session should have ended")
		}
	})

	// seedPlan inserts 3,000 rows owned by a (300 CVEs x 10 products) and
	// 27,000 owned by b on the same CVEs, and returns 90% of a's keys. a is the
	// minority owner of shared CVEs, as one adapter is in production, so the
	// adapter index is the cheap way to its rows. Below ~1,000 owned rows the
	// planner scans for the delete instead of a Tid Scan: do not shrink it.
	seedPlan := func(t *testing.T) []db.StatementKey {
		t.Helper()
		var rows []db.Statement
		var keys []db.StatementKey
		for i := 0; i < 3000; i++ {
			cve, p := fmt.Sprintf("CVE-%d", i/10), fmt.Sprintf("p%d", i%10)
			rows = append(rows, sweepRow("a", cve, p, ""))
			if i%10 != 0 {
				keys = append(keys, key(cve, p, ""))
			}
		}
		for i := 0; i < 27000; i++ {
			rows = append(rows, sweepRow("b", fmt.Sprintf("CVE-%d", i/90), fmt.Sprintf("q%d", i%90), ""))
		}
		insert(t, rows...)
		if _, err := d.pool.Exec(ctx, `ANALYZE statements`); err != nil {
			t.Fatalf("analyze: %v", err)
		}
		return keys
	}

	t.Run("sweep plan reads the owned rows once and deletes by ctid", func(t *testing.T) {
		reset(t)
		start(t, "a", seedPlan(t)...)
		if _, err := d.pool.Exec(ctx, `ANALYZE `+pgx.Identifier{seenTable("a")}.Sanitize()); err != nil {
			t.Fatalf("analyze seen: %v", err)
		}
		tx, err := d.pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE _sweep_gone (row_ctid tid NOT NULL) ON COMMIT DROP`); err != nil {
			t.Fatalf("create: %v", err)
		}
		all := explainTx(t, tx, sweepGoneSQL(seenTable("a"), false, sweepPass{}), "a")
		t.Logf("whole-adapter sweep plan:\n%s", all)
		assertSweepPlan(t, all)
		scoped := explainTx(t, tx, sweepGoneSQL(seenTable("a"), true, sweepPass{}), "a", []string{"CVE-1", "CVE-2"})
		t.Logf("scoped sweep plan:\n%s", scoped)
		// Which index serves `cve = ANY` (this one or idx_statements_cve) is a
		// cost coin-flip at test scale, so only the shape is asserted.
		assertSweepPlan(t, scoped)
		pass := explainTx(t, tx, sweepGoneSQL(seenTable("a"), false, sweepPass{"CVE-1", "CVE-2"}), "a", "CVE-1", "CVE-2")
		t.Logf("one pass of a sweep:\n%s", pass)
		assertSweepPlan(t, pass)
		// One batch reads its pages of the gone set, not the whole of it, and
		// deletes by ctid.
		if _, err := tx.Exec(ctx, `INSERT INTO _sweep_gone SELECT ctid FROM statements WHERE adapter_id = 'a' LIMIT 300`); err != nil {
			t.Fatalf("load: %v", err)
		}
		del := explainTx(t, tx, sweepDeleteSQL, "a", pgtype.TID{Valid: true}, pgtype.TID{BlockNumber: 1, Valid: true})
		t.Logf("sweep batch plan:\n%s", del)
		if !strings.Contains(del, "Tid Scan on statements d") || !strings.Contains(del, "Tid Range Scan on _sweep_gone g") ||
			strings.Contains(del, "SubPlan") || strings.Contains(del, "Seq Scan") {
			t.Errorf("sweep batch plan: want a Tid Range Scan of the gone set and a Tid Scan delete:\n%s", del)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatalf("rollback: %v", err)
		}

		res, err := d.FinishSweep("a", db.SweepScope{All: true}, 0.2)
		if err != nil || res != (db.SweepResult{Seen: 2700, Owned: 3000, Deleted: 300}) {
			t.Fatalf("FinishSweep: %+v, %v", res, err)
		}
		if n := len(remaining(t)); n != 29700 {
			t.Fatalf("%d rows after the sweep, want 29,700", n)
		}
	})

	t.Run("withdraw plan reads held CVEs from the index and anti-joins the manifest", func(t *testing.T) {
		reset(t)
		seedPlan(t)
		tx, err := d.pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `CREATE TEMP TABLE _live_cves (cve TEXT NOT NULL) ON COMMIT DROP`); err != nil {
			t.Fatalf("create: %v", err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO _live_cves SELECT 'CVE-' || g FROM generate_series(0, 250) g`); err != nil {
			t.Fatalf("load: %v", err)
		}
		if _, err := tx.Exec(ctx, `ANALYZE _live_cves`); err != nil {
			t.Fatalf("analyze: %v", err)
		}
		plan := explainTx(t, tx, withdrawSQL, "a")
		t.Logf("withdraw plan:\n%s", plan)
		if !strings.Contains(plan, "Anti Join") || strings.Contains(plan, "SubPlan") {
			t.Errorf("withdraw plan: want an anti join and no SubPlan:\n%s", plan)
		}
		if !strings.Contains(plan, "idx_statements_adapter") || strings.Contains(plan, "Seq Scan on statements") {
			t.Errorf("withdraw plan: want held read from idx_statements_adapter, not a seq scan:\n%s", plan)
		}
	})

	t.Run("one row per verdict: two statuses of one key coexist", func(t *testing.T) {
		reset(t)
		affected := sweepRow("a", "CVE-1", "p1", "")
		affected.Status = "affected"
		mitigated := sweepRow("a", "CVE-1", "p1", "")
		mitigated.Justification = "inline_mitigations_already_exist"
		insert(t, sweepRow("a", "CVE-1", "p1", ""), affected, mitigated)
		got, err := d.QueryStatements(db.QueryFilters{CVEs: []string{"CVE-1"}})
		if err != nil || len(got) != 3 {
			t.Fatalf("QueryStatements = %+v, %v; want three verdicts", got, err)
		}
	})

	t.Run("two rows differing only by stream coexist", func(t *testing.T) {
		reset(t)
		rhel9 := sweepRow("a", "CVE-1", "p1", "")
		rhel9.Stream = "rhel-9"
		insert(t, sweepRow("a", "CVE-1", "p1", ""), rhel9)
		var streams []string
		if err := d.pool.QueryRow(ctx, `SELECT array_agg(stream ORDER BY stream) FROM statements WHERE cve = 'CVE-1'`).Scan(&streams); err != nil {
			t.Fatalf("streams: %v", err)
		}
		if !slices.Equal(streams, []string{"", "rhel-9"}) {
			t.Fatalf("streams = %q, want both", streams)
		}
	})

	t.Run("a base named only with streams keeps its streams' rows and unstreamed ones", func(t *testing.T) {
		reset(t)
		row := func(stream string) db.Statement {
			s := sweepRow("a", "CVE-1", "p1", "")
			s.Stream = stream
			return s
		}
		insert(t, row(""), row("rhel-9"), row("rhel-10"), row("redhat-other"))
		// Stream is not returned; count the rows kept.
		kept := func(t *testing.T, pairs ...db.BaseStream) int {
			t.Helper()
			got, err := d.QueryStatements(db.QueryFilters{ProductBaseIDs: []string{"p1"}, Streams: pairs})
			if err != nil {
				t.Fatalf("QueryStatements: %v", err)
			}
			return len(got)
		}
		bs := func(stream string) db.BaseStream { return db.BaseStream{Base: "p1", Stream: stream} }
		for _, c := range []struct {
			name  string
			pairs []db.BaseStream
			want  int
		}{
			{"no streams named", nil, 4},
			{"rhel-9", []db.BaseStream{bs("rhel-9")}, 2},
			{"rhel-9 and rhel-10", []db.BaseStream{bs("rhel-9"), bs("rhel-10")}, 3},
			{"rhel-9 and once without a stream", []db.BaseStream{bs("rhel-9"), bs("")}, 4},
			{"another base's stream", []db.BaseStream{{Base: "p2", Stream: "rhel-9"}}, 4},
		} {
			if got := kept(t, c.pairs...); got != c.want {
				t.Errorf("%s: kept %d rows, want %d", c.name, got, c.want)
			}
		}
	})

	t.Run("version lists are normalised and guarded", func(t *testing.T) {
		reset(t)
		first := sweepRow("a", "CVE-1", "p1", "")
		first.Versions = []string{"2.0", "1.0", "2.0", ""}
		insert(t, first)
		if vs, _ := versionsOf(t, "CVE-1", "p1", "not_affected"); !slices.Equal(vs, []string{"1.0", "2.0"}) {
			t.Fatalf("stored versions = %q, want [1.0 2.0]", vs)
		}
		// The same list in another order with a newer timestamp and another
		// writer: not a change, so only the owner moves.
		same := sweepRow("b", "CVE-1", "p1", "")
		same.Versions = []string{"2.0", "1.0"}
		same.Updated = "2026-12-31T00:00:00Z"
		insert(t, same)
		if _, updated := versionsOf(t, "CVE-1", "p1", "not_affected"); updated != "2026-06-01T00:00:00Z" {
			t.Fatalf("an unchanged list rewrote the row: updated = %s", updated)
		}
		if o := owner(t, "CVE-1", "p1"); o == nil || *o != "b" {
			t.Fatalf("owner after an unchanged list = %v, want b", o)
		}
		// A changed list is written in place: still one row.
		grown := same
		grown.Versions = []string{"3.0", "1.0", "2.0"}
		insert(t, grown)
		vs, updated := versionsOf(t, "CVE-1", "p1", "not_affected")
		if !slices.Equal(vs, []string{"1.0", "2.0", "3.0"}) || updated != "2026-12-31T00:00:00Z" {
			t.Fatalf("changed list not written: %q, %s", vs, updated)
		}
		wantRows(t, "b|CVE-1|p1|")
		// No versions is an empty list, not NULL, and reads back as nil.
		insert(t, sweepRow("a", "CVE-2", "p1", ""))
		if vs, _ := versionsOf(t, "CVE-2", "p1", "not_affected"); vs == nil || len(vs) != 0 {
			t.Fatalf("empty versions stored as %#v, want {}", vs)
		}
		got, err := d.QueryStatements(db.QueryFilters{CVEs: []string{"CVE-2"}})
		if err != nil || len(got) != 1 || got[0].Versions != nil {
			t.Fatalf("QueryStatements = %+v, %v; want nil Versions", got, err)
		}
	})

	t.Run("the seen key includes the verdict", func(t *testing.T) {
		reset(t)
		old := sweepRow("a", "CVE-1", "p1", "")
		old.Status = "affected"
		insert(t, old, sweepRow("a", "CVE-1", "p1", ""))
		other := sweepRow("a", "CVE-1", "p1", "")
		other.Stream = "rhel-9"
		insert(t, other)
		start(t, "a", key("CVE-1", "p1", ""))
		res, err := d.FinishSweep("a", db.SweepScope{All: true}, 1)
		if err != nil || res != (db.SweepResult{Seen: 1, Owned: 3, Deleted: 2}) {
			t.Fatalf("FinishSweep = %+v, %v", res, err)
		}
		var left []string
		if err := d.pool.QueryRow(ctx, `SELECT array_agg(status || '|' || stream) FROM statements`).Scan(&left); err != nil {
			t.Fatalf("rows: %v", err)
		}
		if !slices.Equal(left, []string{"not_affected|"}) {
			t.Fatalf("rows = %q; want only the not_affected successor on no stream", left)
		}
	})

	t.Run("migration v2 applies on top of v1 data", func(t *testing.T) {
		const schema = "reel_vex_v1_test"
		if _, err := d.pool.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE; CREATE SCHEMA `+schema); err != nil {
			t.Fatalf("create schema: %v", err)
		}
		defer d.pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`)
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatalf("parse dsn: %v", err)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatalf("pool: %v", err)
		}
		defer pool.Close()
		v1 := &DB{pool: pool}

		all := migrations
		migrations = all[:1]
		err = v1.migrate(ctx)
		migrations = all
		if err != nil {
			t.Fatalf("migrate to v1: %v", err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO statements (vendor, cve, product_id, base_id, id_type, status, updated)
			VALUES ('redhat', 'CVE-1', 'p1', 'p1', 'purl', 'fixed', '2026-06-01T00:00:00Z')`); err != nil {
			t.Fatalf("insert v1 row: %v", err)
		}
		migrations = all[:2]
		err = v1.migrate(ctx)
		migrations = all
		if err != nil {
			t.Fatalf("migrate to v2: %v", err)
		}
		var version int
		if err := pool.QueryRow(ctx, `SELECT version FROM schema_version`).Scan(&version); err != nil || version != 2 {
			t.Fatalf("schema_version = %d, %v; want 2", version, err)
		}
		var o *string
		if err := pool.QueryRow(ctx, `SELECT adapter_id FROM statements WHERE cve = 'CVE-1'`).Scan(&o); err != nil || o != nil {
			t.Fatalf("v1 row owner = %v, %v; want NULL", o, err)
		}
		var idx bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname = $1 AND indexname = 'idx_statements_adapter')`, schema).Scan(&idx); err != nil || !idx {
			t.Fatalf("idx_statements_adapter exists = %v, %v", idx, err)
		}
		var opts []string
		if err := pool.QueryRow(ctx, `SELECT reloptions FROM pg_class WHERE oid = 'statements'::regclass`).Scan(&opts); err != nil {
			t.Fatalf("reloptions: %v", err)
		}
		if !slices.Contains(opts, "autovacuum_vacuum_scale_factor=0.01") || !slices.Contains(opts, "autovacuum_vacuum_threshold=100000") {
			t.Fatalf("reloptions = %v", opts)
		}
	})

	t.Run("migration v3 applies on top of v2 data", func(t *testing.T) {
		const schema = "reel_vex_v2_test"
		if _, err := d.pool.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE; CREATE SCHEMA `+schema); err != nil {
			t.Fatalf("create schema: %v", err)
		}
		defer d.pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`)
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatalf("parse dsn: %v", err)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatalf("pool: %v", err)
		}
		defer pool.Close()
		v2 := &DB{pool: pool}

		all := migrations
		migrations = all[:2]
		err = v2.migrate(ctx)
		migrations = all
		if err != nil {
			t.Fatalf("migrate to v2: %v", err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO statements (vendor, cve, product_id, base_id, version, id_type, status, justification, updated, adapter_id) VALUES
			('redhat', 'CVE-1', 'p1', 'p1', '5.1', 'purl', 'fixed', NULL, '2026-06-01T00:00:00Z', 'a'),
			('redhat', 'CVE-2', 'p1', 'p1', '', 'purl', 'not_affected', 'component_not_present', '2026-06-01T00:00:00Z', 'a'),
			('redhat', 'CVE-3', 'p1', 'p1', NULL, 'purl', 'affected', NULL, '2026-06-01T00:00:00Z', NULL)`); err != nil {
			t.Fatalf("insert v2 rows: %v", err)
		}
		// The covering index as v2 builds it, INCLUDEing version: v3 must drop it.
		if _, err := pool.Exec(ctx, `CREATE INDEX idx_statements_broad ON statements (base_id, cve, product_id, source_format)
			INCLUDE (vendor, version, id_type, status, justification, updated, scope)`); err != nil {
			t.Fatalf("v2 covering index: %v", err)
		}
		migrations = all[:3]
		err = v2.migrate(ctx)
		migrations = all
		if err != nil {
			t.Fatalf("migrate to v3: %v", err)
		}
		var version int
		if err := pool.QueryRow(ctx, `SELECT version FROM schema_version`).Scan(&version); err != nil || version != 3 {
			t.Fatalf("schema_version = %d, %v; want 3", version, err)
		}
		rows, err := pool.Query(ctx, `SELECT cve || '|' || array_to_string(versions, ',') || '|' || version_kind || '|' || stream || '|' || justification || '|' || coalesce(adapter_id, '-') FROM statements ORDER BY cve`)
		if err != nil {
			t.Fatalf("read v3 rows: %v", err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatalf("read v3 rows: %v", err)
		}
		want := []string{"CVE-1|5.1||||a", "CVE-2||||component_not_present|a", "CVE-3|||||-"}
		if !slices.Equal(got, want) {
			t.Fatalf("v3 rows = %q, want %q", got, want)
		}
		var pk string
		if err := pool.QueryRow(ctx, `SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'statements'::regclass AND contype = 'p'`).Scan(&pk); err != nil {
			t.Fatalf("primary key: %v", err)
		}
		if pk != "PRIMARY KEY (vendor, cve, product_id, source_format, scope, stream, status, justification)" {
			t.Fatalf("primary key = %s", pk)
		}
		var hasVersion, hasBroad bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'statements' AND column_name = 'version')`, schema).Scan(&hasVersion); err != nil || hasVersion {
			t.Fatalf("version column still present = %v, %v", hasVersion, err)
		}
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname = $1 AND indexname = 'idx_statements_broad')`, schema).Scan(&hasBroad); err != nil || hasBroad {
			t.Fatalf("old covering index still present = %v, %v", hasBroad, err)
		}
		// The store writes and reads the new shape, and the index rebuilds.
		if err := v2.BulkInsert([]db.Statement{{Vendor: "redhat", CVE: "CVE-1", ProductID: "p1", IDType: "purl", Status: "affected",
			Updated: "2026-07-01T00:00:00Z", Versions: []string{"5.2"}}}); err != nil {
			t.Fatalf("BulkInsert on v3: %v", err)
		}
		if err := v2.EnsureCoveringIndex(); err != nil {
			t.Fatalf("EnsureCoveringIndex on v3: %v", err)
		}
		v2.queryTimeout = defaultQueryTimeout
		got2, err := v2.QueryStatements(db.QueryFilters{CVEs: []string{"CVE-1"}})
		if err != nil || len(got2) != 2 {
			t.Fatalf("QueryStatements on v3 = %+v, %v; want the fixed and the affected row", got2, err)
		}
	})

	t.Run("migration v7 renames only Rancher's openvex rows", func(t *testing.T) {
		const schema = "reel_vex_v6_test"
		if _, err := d.pool.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE; CREATE SCHEMA `+schema); err != nil {
			t.Fatalf("create schema: %v", err)
		}
		defer d.pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`)
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			t.Fatalf("parse dsn: %v", err)
		}
		cfg.ConnConfig.RuntimeParams["search_path"] = schema
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatalf("pool: %v", err)
		}
		defer pool.Close()
		v6 := &DB{pool: pool}

		all := migrations
		migrations = all[:6]
		err = v6.migrate(ctx)
		migrations = all
		if err != nil {
			t.Fatalf("migrate to v6: %v", err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO statements (vendor, cve, product_id, base_id, id_type, status, updated, source_format) VALUES
			('rancher', 'CVE-1', 'p1', 'p1', 'purl', 'not_affected', '2026-06-01T00:00:00Z', 'openvex'),
			('ubuntu', 'CVE-1', 'p1', 'p1', 'purl', 'not_affected', '2026-06-01T00:00:00Z', 'openvex')`); err != nil {
			t.Fatalf("insert v6 rows: %v", err)
		}
		migrations = all[:7]
		err = v6.migrate(ctx)
		migrations = all
		if err != nil {
			t.Fatalf("migrate to v7: %v", err)
		}
		rows, err := pool.Query(ctx, `SELECT vendor || '|' || source_format || '|' || updated FROM statements ORDER BY vendor`)
		if err != nil {
			t.Fatalf("read v7 rows: %v", err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatalf("read v7 rows: %v", err)
		}
		want := []string{"rancher|csaf|2026-06-01T00:00:00Z", "ubuntu|openvex|2026-06-01T00:00:00Z"}
		if !slices.Equal(got, want) {
			t.Fatalf("v7 rows = %q, want %q", got, want)
		}
	})

	t.Run("one ingest at a time per database", func(t *testing.T) {
		testIngestLock(t, d, dsn)
	})
}

// openInSchema opens a store whose tables live in schema, migrated, as a
// second process on the same database would.
func openInSchema(t *testing.T, dsn, schema string) *DB {
	t.Helper()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	s := &DB{pool: pool, queryTimeout: defaultQueryTimeout}
	t.Cleanup(func() { s.Close() })
	if err := s.migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return s
}

// blockingAdapter emits one statement; when entered is set it first signals
// it and waits for release, holding its Run inside Sync.
type blockingAdapter struct {
	id               string
	entered          chan struct{}
	release          chan struct{}
	discovers, syncs atomic.Int32
}

func (b *blockingAdapter) ID() string           { return b.id }
func (b *blockingAdapter) Vendor() string       { return "acme" }
func (b *blockingAdapter) Name() string         { return "Acme" }
func (b *blockingAdapter) SourceFormat() string { return "oval" }
func (b *blockingAdapter) Discover(context.Context) (*source.FeedInfo, error) {
	b.discovers.Add(1)
	return &source.FeedInfo{FeedURL: "https://example/feed"}, nil
}
func (b *blockingAdapter) Sync(_ context.Context, _ time.Time, emit func(source.Statement) error) (source.SyncResult, error) {
	b.syncs.Add(1)
	if b.entered != nil {
		close(b.entered)
		<-b.release
	}
	err := emit(source.Statement{CVE: "CVE-1", ProductID: "p-" + b.id, BaseID: "p-" + b.id, Status: "fixed",
		Updated: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)})
	return source.SyncResult{Complete: true}, err
}

// testIngestLock: two stores on one database stand for two processes. The
// ingest lock is the database's, so the second cannot take it while the first
// holds it — in the store, and so in ingest.Run, which must not start (no
// ResetSweeps, no adapter) while another Run is inside a sync.
func testIngestLock(t *testing.T, d *DB, dsn string) {
	const schema = "reel_vex_lock_test"
	ctx := t.Context()
	if _, err := d.pool.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE; CREATE SCHEMA `+schema); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	defer d.pool.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`)
	one, two := openInSchema(t, dsn, schema), openInSchema(t, dsn, schema)

	if err := one.TryLockIngest(); err != nil {
		t.Fatalf("TryLockIngest: %v", err)
	}
	if err := two.TryLockIngest(); !errors.Is(err, db.ErrIngestRunning) {
		t.Fatalf("another process's TryLockIngest = %v, want ErrIngestRunning", err)
	}
	if err := one.TryLockIngest(); !errors.Is(err, db.ErrIngestRunning) {
		t.Fatalf("the holder's second TryLockIngest = %v, want ErrIngestRunning", err)
	}
	if err := one.UnlockIngest(); err != nil {
		t.Fatalf("UnlockIngest: %v", err)
	}
	if err := two.TryLockIngest(); err != nil {
		t.Fatalf("TryLockIngest after the holder released it: %v", err)
	}
	// A holder that goes away releases it with its session.
	if err := two.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := one.TryLockIngest(); err != nil {
		t.Fatalf("TryLockIngest after the holder closed: %v", err)
	}
	if err := one.UnlockIngest(); err != nil {
		t.Fatalf("UnlockIngest: %v", err)
	}

	three := openInSchema(t, dsn, schema)
	first := &blockingAdapter{id: "first", entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- ingest.Run(context.Background(), []source.Adapter{first}, nil, one, ingest.Options{SweepMaxFraction: 0.5})
	}()
	select {
	case <-first.entered:
	case err := <-done:
		t.Fatalf("the first Run ended before its sync: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the first Run never reached its sync")
	}
	second := &blockingAdapter{id: "second"}
	err := ingest.Run(context.Background(), []source.Adapter{second}, nil, three, ingest.Options{SweepMaxFraction: 0.5})
	close(first.release)
	if !errors.Is(err, db.ErrIngestRunning) {
		t.Errorf("a Run beside a running one = %v, want ErrIngestRunning", err)
	}
	if n := second.discovers.Load() + second.syncs.Load(); n != 0 {
		t.Errorf("the refused Run called its adapter %d times", n)
	}
	if err := <-done; err != nil {
		t.Fatalf("the first Run: %v", err)
	}
	var n int
	if err := one.pool.QueryRow(ctx, `SELECT count(*) FROM statements WHERE adapter_id = 'first'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the first Run stored %d rows, %v; want 1", n, err)
	}
	// Once the first Run has finished the lock is free again.
	if err := ingest.Run(context.Background(), []source.Adapter{second}, nil, three, ingest.Options{SweepMaxFraction: 0.5}); err != nil {
		t.Fatalf("a Run after the first finished: %v", err)
	}
}

// scanNodes is a plan's access path: its scan nodes, in order, without costs.
func scanNodes(plan string) string {
	var out []string
	for _, l := range strings.Split(plan, "\n") {
		if i := strings.Index(l, "Scan"); i >= 0 {
			l = strings.TrimSpace(l)
			if j := strings.Index(l, "  (cost="); j >= 0 {
				l = l[:j]
			}
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// explain returns the text plan of q run with args on the pool.
func explain(t *testing.T, d *DB, q string, args ...any) string {
	t.Helper()
	rows, err := d.pool.Query(t.Context(), `EXPLAIN `+q, args...)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	return collectPlan(t, rows)
}

// explainTx is explain inside tx, so it sees the transaction's temp tables.
func explainTx(t *testing.T, tx pgx.Tx, q string, args ...any) string {
	t.Helper()
	rows, err := tx.Query(t.Context(), `EXPLAIN `+q, args...)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	return collectPlan(t, rows)
}

func collectPlan(t *testing.T, rows pgx.Rows) string {
	t.Helper()
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	return strings.Join(lines, "\n")
}

// ownedScan matches a scan of the sweep's owned CTE source, `statements s`.
var ownedScan = regexp.MustCompile(`(Seq Scan|Index Scan using \S+|Index Only Scan using \S+|Bitmap Heap Scan) on statements s\b`)

// assertSweepPlan checks the shape sweepGoneSQL was written for: the unseen
// rows found by an anti join (not a SubPlan, which cannot spill), the owned
// rows read once, and their ctids written to the gone set.
func assertSweepPlan(t *testing.T, plan string) {
	t.Helper()
	if !strings.Contains(plan, "Anti Join") {
		t.Errorf("sweep plan has no anti join:\n%s", plan)
	}
	if strings.Contains(plan, "SubPlan") {
		t.Errorf("sweep plan has a SubPlan:\n%s", plan)
	}
	if n := len(ownedScan.FindAllString(plan, -1)); n != 1 {
		t.Errorf("sweep plan scans statements s %d times, want 1:\n%s", n, plan)
	}
	if !strings.Contains(plan, "Insert on _sweep_gone") || strings.Contains(plan, "Delete on") {
		t.Errorf("sweep plan does not only record the gone set:\n%s", plan)
	}
}

// TestSeenTable pins the seen-table naming: folded ids stay distinct, and the
// name stays inside Postgres' 63-byte identifier limit.
func TestSeenTable(t *testing.T) {
	a, b := seenTable("redhat-csaf"), seenTable("redhat.csaf")
	if a == b {
		t.Fatalf("distinct ids share a seen table: %s", a)
	}
	if !strings.HasPrefix(a, "sweep_seen_redhat_csaf_") {
		t.Fatalf("seenTable(redhat-csaf) = %s", a)
	}
	long := seenTable(strings.Repeat("Ä", 100))
	if len(long) > 63 || !regexp.MustCompile(`^sweep_seen_[a-z0-9_]{1,32}_[0-9a-f]{8}$`).MatchString(long) {
		t.Fatalf("seenTable(long) = %s (%d bytes)", long, len(long))
	}
}
