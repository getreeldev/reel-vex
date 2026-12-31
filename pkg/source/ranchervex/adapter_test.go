package ranchervex

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getreeldev/reel-vex/pkg/source"
)

// snapshotPath is where the test server serves the repository snapshot — the
// same path GitHub's archive URL has.
const snapshotPath = "/rancher/vexhub/archive/refs/heads/main.tar.gz"

// snapEntry is one file in a test snapshot, at its repo-relative path.
type snapEntry struct {
	name string
	body []byte
}

// indexJSON builds an index.json listing the given locations.
func indexJSON(t *testing.T, locs ...string) []byte {
	t.Helper()
	type pkg struct {
		ID       string `json:"id"`
		Location string `json:"location"`
	}
	idx := struct {
		Version  int   `json:"version"`
		Packages []pkg `json:"packages"`
	}{Version: 1, Packages: []pkg{}}
	for _, loc := range locs {
		idx.Packages = append(idx.Packages, pkg{ID: "pkg:test/" + loc, Location: loc})
	}
	b, err := json.Marshal(idx)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// buildSnapshot packs entries, in order, into a gzipped tar laid out like a
// GitHub archive: a pax global header carrying the commit, then everything
// under one top-level vexhub-main/ directory.
func buildSnapshot(t *testing.T, entries ...snapEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header",
		PAXRecords: map[string]string{"comment": "0123456789abcdef"}}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "vexhub-main/", Mode: 0o755}); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "vexhub-main/" + e.name, Mode: 0o644, Size: int64(len(e.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// serveSnapshot serves the tarball at snapshotPath. The returned counter
// tracks GETs of it.
func serveSnapshot(t *testing.T, tarball []byte) (*httptest.Server, *int) {
	t.Helper()
	gets := 0
	mux := http.NewServeMux()
	mux.HandleFunc(snapshotPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			gets++
		}
		w.Write(tarball)
	})
	return httptest.NewServer(mux), &gets
}

// serveRepo serves a snapshot whose index.json lists every file, followed by
// the files themselves.
func serveRepo(t *testing.T, files ...snapEntry) (*httptest.Server, *int) {
	t.Helper()
	locs := make([]string, 0, len(files))
	for _, f := range files {
		locs = append(locs, f.name)
	}
	entries := append([]snapEntry{{"index.json", indexJSON(t, locs...)}}, files...)
	return serveSnapshot(t, buildSnapshot(t, entries...))
}

func newAdapter(t *testing.T, server *httptest.Server) *Adapter {
	t.Helper()
	a, err := New(source.AdapterConfig{Type: Type, ID: "rancher-vex", URL: server.URL + snapshotPath})
	if err != nil {
		t.Fatal(err)
	}
	return a.(*Adapter)
}

// syncAll runs Sync with an emit that collects every statement.
func syncAll(t *testing.T, a *Adapter, since time.Time) ([]source.Statement, source.SyncResult, error) {
	t.Helper()
	var stmts []source.Statement
	res, err := a.Sync(context.Background(), since, func(s source.Statement) error {
		stmts = append(stmts, s)
		return nil
	})
	return stmts, res, err
}

// verdict is one status of a test document: sub inside scope. An empty sub
// states it about the scope itself, with no relationship.
type verdict struct{ cve, status, justification, scope, sub string }

func notAffected(cve, justification, scope, sub string) verdict {
	return verdict{cve, "known_not_affected", justification, scope, sub}
}

// csafDoc builds a per-package document in Rancher's shape: a flat product
// tree, a default_component_of relationship per (scope, sub), and one
// vulnerability per verdict. A name that is no CVE goes in ids, as published.
func csafDoc(t *testing.T, released string, verdicts ...verdict) []byte {
	t.Helper()
	type obj = map[string]any
	products := map[string]string{}
	var branches, relationships, vulns []obj
	product := func(ident string) string {
		if id, ok := products[ident]; ok {
			return id
		}
		id := fmt.Sprintf("product-%d", len(products))
		products[ident] = id
		branches = append(branches, obj{"category": "product_name", "name": ident, "product": obj{
			"name": ident, "product_id": id, "product_identification_helper": obj{"purl": ident}}})
		return id
	}
	for i, v := range verdicts {
		id := product(v.scope)
		if v.sub != "" {
			composed := fmt.Sprintf("composed-%d", i)
			relationships = append(relationships, obj{"category": "default_component_of", "full_product_name": obj{"name": composed, "product_id": composed},
				"product_reference": product(v.sub), "relates_to_product_reference": id})
			id = composed
		}
		vuln := obj{"product_status": obj{v.status: []string{id}}}
		if strings.HasPrefix(v.cve, "CVE-") {
			vuln["cve"] = v.cve
		} else {
			vuln["ids"] = []obj{{"system_name": "SUSE", "text": v.cve}}
		}
		if v.justification != "" {
			vuln["flags"] = []obj{{"label": v.justification, "product_ids": []string{id}}}
		}
		vulns = append(vulns, vuln)
	}
	document := obj{"category": "csaf_vex", "csaf_version": "2.0", "tracking": obj{}}
	if released != "" {
		document["tracking"] = obj{"current_release_date": released}
	}
	b, err := json.Marshal(obj{"document": document, "vulnerabilities": vulns,
		"product_tree": obj{"branches": branches, "relationships": relationships}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// oneStatementDoc is a valid per-package document with a single emitted row.
func oneStatementDoc(t *testing.T, cve string) []byte {
	return csafDoc(t, "", notAffected(cve, "vulnerable_code_not_present", "pkg:golang/github.com/x/y", "pkg:golang/z@v1.0.0"))
}

func TestNew(t *testing.T) {
	t.Run("requires id", func(t *testing.T) {
		if _, err := New(source.AdapterConfig{Type: Type, URL: "https://x/main.tar.gz"}); err == nil {
			t.Fatal("expected error for empty id")
		}
	})
	t.Run("requires url", func(t *testing.T) {
		if _, err := New(source.AdapterConfig{Type: Type, ID: "rancher-vex"}); err == nil {
			t.Fatal("expected error for empty url")
		}
	})
	t.Run("default name", func(t *testing.T) {
		a, err := New(source.AdapterConfig{Type: Type, ID: "rancher-vex", URL: "https://x/main.tar.gz"})
		if err != nil {
			t.Fatal(err)
		}
		if a.Name() != "SUSE Rancher" {
			t.Errorf("default Name(): got %q", a.Name())
		}
	})
}

func TestAdapter_Identity(t *testing.T) {
	a, err := New(source.AdapterConfig{Type: Type, ID: "rancher-vex", URL: "https://x/main.tar.gz"})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID() != "rancher-vex" {
		t.Errorf("ID: got %q, want rancher-vex", a.ID())
	}
	if a.Vendor() != "rancher" {
		t.Errorf("Vendor: got %q, want rancher", a.Vendor())
	}
	if a.SourceFormat() != "csaf" {
		t.Errorf("SourceFormat: got %q, want csaf", a.SourceFormat())
	}
	if Type != "rancher-vex" {
		t.Errorf("Type constant: got %q, want rancher-vex", Type)
	}
}

// TestAdapter_Sync covers a full ingest from the snapshot: read index.json,
// parse every listed per-package file, and emit one row per (product-scope ×
// subcomponent) for the CVE-named, subcomponent-bearing statements only. A
// file index.json does not list is not read.
func TestAdapter_Sync(t *testing.T) {
	const ociID = "pkg:oci/longhorn-engine?repository_url=registry.suse.com/rancher/longhorn-engine"
	ociDoc := csafDoc(t, "",
		// emitted: CVE-named, OCI product, one Go-module subcomponent.
		notAffected("CVE-2024-1", "vulnerable_code_not_present", ociID, "pkg:golang/golang.org/x/net@v0.17.0"),
		// skipped: non-CVE (SUSE advisory).
		notAffected("SUSE-SU-2026:1432-1", "vulnerable_code_not_in_execute_path", ociID, "pkg:rpm/suse/libcap2"),
		// skipped: product with no subcomponent (would be a global claim).
		notAffected("CVE-2024-2", "", ociID, ""),
		// skipped: the generator's own error text in place of an identifier.
		notAffected("CVE-2024-5", "vulnerable_code_not_present", ociID, "[ERROR] CVE type  not mapped"),
	)
	golangDoc := csafDoc(t, "",
		// emitted: golang-module product, stdlib subcomponent.
		notAffected("CVE-2024-3", "vulnerable_code_not_present", "pkg:golang/github.com/harvester/harvester", "pkg:golang/stdlib@v1.24.6"),
		// skipped: product carries no identifier — no unscoped (global) row.
		notAffected("CVE-2024-4", "vulnerable_code_not_present", "", "pkg:golang/x@v1.0.0"),
	)
	server, gets := serveSnapshot(t, buildSnapshot(t,
		snapEntry{"index.json", indexJSON(t, "pkg/oci/longhorn-engine/scan.vex.json", "pkg/golang/harvester/scan.vex.json")},
		snapEntry{"pkg/oci/longhorn-engine/scan.vex.json", ociDoc},
		snapEntry{"pkg/golang/harvester/scan.vex.json", golangDoc},
		snapEntry{"pkg/golang/unlisted/scan.vex.json", oneStatementDoc(t, "CVE-2024-8")},
	))
	defer server.Close()
	a := newAdapter(t, server)

	feed, err := a.Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if feed.FeedURL == "" {
		t.Error("expected FeedURL set")
	}

	stmts, res, err := syncAll(t, a, time.Time{})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	// Skips by design (non-CVE, no or bad subcomponent) leave the run complete.
	if !res.Complete {
		t.Error("a snapshot whose every listed file parsed must report Complete")
	}
	if *gets != 1 {
		t.Errorf("snapshot GETs: got %d, want 1", *gets)
	}

	// Only the two CVE-named, subcomponent-bearing statements emit.
	if len(stmts) != 2 {
		t.Fatalf("emitted %d rows, want 2: %+v", len(stmts), stmts)
	}

	var got *source.Statement
	for i := range stmts {
		if stmts[i].CVE == "CVE-2024-1" {
			got = &stmts[i]
		}
	}
	if got == nil {
		t.Fatal("CVE-2024-1 row not emitted")
	}
	if got.ProductID != "pkg:golang/golang.org/x/net" {
		t.Errorf("ProductID (subcomponent without its version): got %q", got.ProductID)
	}
	if got.BaseID != "pkg:golang/golang.org/x/net" {
		t.Errorf("BaseID: got %q", got.BaseID)
	}
	if strings.Join(got.Versions, ",") != "v0.17.0" || got.VersionKind != "exact" || got.Version != "" {
		t.Errorf("Versions/VersionKind/Version: got %v / %q / %q, want [v0.17.0] / exact / empty", got.Versions, got.VersionKind, got.Version)
	}
	if got.Scope != ociID {
		t.Errorf("Scope (the product related to): got %q, want %q", got.Scope, ociID)
	}
	if got.Status != "not_affected" || got.Justification != "vulnerable_code_not_present" {
		t.Errorf("status/justification: got %q / %q", got.Status, got.Justification)
	}
	if got.IDType != "purl" {
		t.Errorf("IDType: got %q, want purl", got.IDType)
	}
	if got.Updated.IsZero() {
		t.Error("Updated should fall back to now(), got zero")
	}

	for _, s := range stmts {
		if s.CVE == "SUSE-SU-2026:1432-1" || s.CVE == "CVE-2024-2" || s.CVE == "CVE-2024-4" || s.CVE == "CVE-2024-5" || s.CVE == "CVE-2024-8" {
			t.Errorf("a skipped statement leaked: %q", s.CVE)
		}
	}
}

// TestAdapter_EncodedGoModule: a module written both plainly and with encoded
// slashes is one row holding the versions of both; other types keep theirs.
func TestAdapter_EncodedGoModule(t *testing.T) {
	const scope, why = "pkg:golang/github.com/x/y", "vulnerable_code_not_present"
	server, _ := serveRepo(t, snapEntry{"pkg/golang/y/scan.vex.json", csafDoc(t, "",
		notAffected("CVE-2024-1", why, scope, "pkg:golang/golang.org%2Fx%2Fnet@v0.2.0"),
		notAffected("CVE-2024-1", why, scope, "pkg:golang/golang.org/x/net@v0.1.0"),
		notAffected("CVE-2024-1", why, scope, "pkg:golang/golang.org%2fx%2fnet@v0.1.0"),
		notAffected("CVE-2024-2", why, scope, "pkg:golang/github.com%2Fa%2Fb@v1.0.0?type=a%2Fb#c%2Fd"),
		notAffected("CVE-2024-3", why, scope, "pkg:npm/%40a%2Fb@1.0.0"),
	)})
	defer server.Close()
	stmts, _, err := syncAll(t, newAdapter(t, server), time.Time{})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	var got []string
	for _, s := range stmts {
		got = append(got, strings.Join([]string{s.CVE, s.ProductID, s.BaseID, strings.Join(s.Versions, ",")}, "|"))
	}
	want := []string{
		"CVE-2024-1|pkg:golang/golang.org/x/net|pkg:golang/golang.org/x/net|v0.1.0,v0.2.0",
		"CVE-2024-2|pkg:golang/github.com/a/b?type=a%2Fb#c%2Fd|pkg:golang/github.com/a/b|v1.0.0",
		"CVE-2024-3|pkg:npm/%40a%2Fb|pkg:npm/%40a%2Fb|1.0.0",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestAdapter_Statuses: every CSAF status is published as the vendor stated it
// (Rancher uses known_not_affected alone today), a justification belongs to
// not_affected only, and the scope loses its version.
func TestAdapter_Statuses(t *testing.T) {
	const scope, sub = "pkg:golang/github.com/x/y@v2.0.0", "pkg:golang/z@v1.0.0"
	server, _ := serveRepo(t, snapEntry{"pkg/a/scan.vex.json", csafDoc(t, "",
		verdict{"CVE-2024-1", "known_not_affected", "component_not_present", scope, sub},
		verdict{"CVE-2024-2", "fixed", "component_not_present", scope, sub},
		verdict{"CVE-2024-3", "first_fixed", "", scope, sub},
		verdict{"CVE-2024-4", "recommended", "", scope, sub},
		verdict{"CVE-2024-5", "known_affected", "", scope, sub},
		verdict{"CVE-2024-6", "under_investigation", "", scope, sub})})
	defer server.Close()
	stmts, _, err := syncAll(t, newAdapter(t, server), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range stmts {
		got = append(got, s.CVE+" "+s.Status+" "+s.Justification+" "+s.Scope)
	}
	want := []string{
		"CVE-2024-1 not_affected component_not_present pkg:golang/github.com/x/y",
		"CVE-2024-2 fixed  pkg:golang/github.com/x/y",
		"CVE-2024-3 fixed  pkg:golang/github.com/x/y",
		"CVE-2024-4 fixed  pkg:golang/github.com/x/y",
		"CVE-2024-5 affected  pkg:golang/github.com/x/y",
		"CVE-2024-6 under_investigation  pkg:golang/github.com/x/y",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestAdapter_AmbiguousProductID: a product_id defined twice for different
// products cannot say which one a verdict is about, so the file is refused.
func TestAdapter_AmbiguousProductID(t *testing.T) {
	good := oneStatementDoc(t, "CVE-2024-9")
	for name, bad := range map[string]string{
		"product": `{"document":{"category":"csaf_vex"},"product_tree":{"branches":[
			{"product":{"product_id":"a","product_identification_helper":{"purl":"pkg:golang/x@v1"}}},
			{"product":{"product_id":"a","product_identification_helper":{"purl":"pkg:golang/x@v2"}}}]}}`,
		"composed product": `{"document":{"category":"csaf_vex"},"product_tree":{"branches":[
			{"product":{"product_id":"a","product_identification_helper":{"purl":"pkg:golang/x@v1"}}},
			{"product":{"product_id":"b","product_identification_helper":{"purl":"pkg:golang/y"}}}],
			"relationships":[
			{"full_product_name":{"product_id":"c"},"product_reference":"a","relates_to_product_reference":"b"},
			{"full_product_name":{"product_id":"c"},"product_reference":"b","relates_to_product_reference":"a"}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := serveRepo(t, snapEntry{"pkg/bad/scan.vex.json", []byte(bad)}, snapEntry{"pkg/good/scan.vex.json", good})
			defer server.Close()
			stmts, res, err := syncAll(t, newAdapter(t, server), time.Time{})
			if err != nil || res.Complete || len(stmts) != 1 {
				t.Errorf("got %d rows, complete=%v, %v; want the good file's 1, incomplete", len(stmts), res.Complete, err)
			}
		})
	}
}

// TestAdapter_DocTimestamp: vulnerabilities carry no date of their own, so the
// emitted row must inherit the document's release date (vendor assertion time),
// not fall back to ingest-time now().
func TestAdapter_DocTimestamp(t *testing.T) {
	doc := csafDoc(t, "2026-05-12T09:52:44Z",
		notAffected("CVE-2024-7", "vulnerable_code_not_present", "pkg:golang/github.com/x/y", "pkg:golang/z@v1.0.0"))
	server, _ := serveRepo(t, snapEntry{"pkg/golang/x/scan.vex.json", doc})
	defer server.Close()

	stmts, _, err := syncAll(t, newAdapter(t, server), time.Time{})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(stmts) != 1 {
		t.Fatalf("emitted %d rows, want 1", len(stmts))
	}
	want, _ := time.Parse(time.RFC3339, "2026-05-12T09:52:44Z")
	if !stmts[0].Updated.Equal(want) {
		t.Errorf("Updated: got %v, want the release date %v", stmts[0].Updated, want)
	}
}

// TestAdapter_IgnoresSince: every sync reads the whole snapshot, so a
// watermark changes nothing — the same rows, one GET, Complete.
func TestAdapter_IgnoresSince(t *testing.T) {
	server, gets := serveRepo(t, snapEntry{"pkg/golang/github.com/x/y/scan.vex.json", oneStatementDoc(t, "CVE-2024-9")})
	defer server.Close()
	stmts, res, err := syncAll(t, newAdapter(t, server), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(stmts) != 1 || !res.Complete || *gets != 1 {
		t.Errorf("got %d rows, complete=%v, %d GETs; want 1, true, 1", len(stmts), res.Complete, *gets)
	}
}

// TestAdapter_TarOrder: files are emitted in the order the snapshot holds
// them, not the order index.json lists them; a file's rows are emitted once
// it has parsed whole, in key order, and two justifications of one key are two
// rows rather than the later one winning.
func TestAdapter_TarOrder(t *testing.T) {
	first := csafDoc(t, "",
		notAffected("CVE-2024-1", "vulnerable_code_not_present", "pkg:golang/github.com/a/a", "pkg:golang/z@v1.0.0"),
		notAffected("CVE-2024-1", "inline_mitigations_already_exist", "pkg:golang/github.com/a/a", "pkg:golang/z@v1.0.0"))
	server, _ := serveSnapshot(t, buildSnapshot(t,
		snapEntry{"index.json", indexJSON(t, "pkg/b/scan.vex.json", "pkg/a/scan.vex.json")},
		snapEntry{"pkg/a/scan.vex.json", first},
		snapEntry{"pkg/b/scan.vex.json", oneStatementDoc(t, "CVE-2024-2")},
	))
	defer server.Close()
	stmts, _, err := syncAll(t, newAdapter(t, server), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range stmts {
		got = append(got, s.CVE+"/"+s.Justification)
	}
	want := []string{
		"CVE-2024-1/inline_mitigations_already_exist",
		"CVE-2024-1/vulnerable_code_not_present",
		"CVE-2024-2/vulnerable_code_not_present",
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("emit order: got %v, want %v", got, want)
	}
}

// TestAdapter_Incomplete: a listed file the snapshot lacks, or one that does
// not parse, is skipped and makes the run incomplete; the rest still emit.
func TestAdapter_Incomplete(t *testing.T) {
	good := oneStatementDoc(t, "CVE-2024-9")
	for name, entries := range map[string][]snapEntry{
		"listed file missing": {
			{"index.json", indexJSON(t, "pkg/good/scan.vex.json", "pkg/gone/scan.vex.json")},
			{"pkg/good/scan.vex.json", good},
		},
		"listed file unparseable": {
			{"index.json", indexJSON(t, "pkg/good/scan.vex.json", "pkg/bad/scan.vex.json")},
			{"pkg/good/scan.vex.json", good},
			{"pkg/bad/scan.vex.json", []byte(`{"document": {not json`)},
		},
		"listed file in another format": {
			{"index.json", indexJSON(t, "pkg/good/scan.vex.json", "pkg/bad/scan.vex.json")},
			{"pkg/good/scan.vex.json", good},
			{"pkg/bad/scan.vex.json", []byte(`{"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}`)},
		},
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := serveSnapshot(t, buildSnapshot(t, entries...))
			defer server.Close()
			stmts, res, err := syncAll(t, newAdapter(t, server), time.Time{})
			if err != nil {
				t.Fatalf("Sync: %v", err)
			}
			if res.Complete {
				t.Error("want Complete=false")
			}
			if len(stmts) != 1 {
				t.Errorf("emitted %d rows, want the good file's 1", len(stmts))
			}
		})
	}
}

// TestAdapter_SnapshotErrors: a snapshot that cannot say what Rancher
// publishes is an error, never an empty Complete run — that would read as the
// vendor withdrawing every statement.
func TestAdapter_SnapshotErrors(t *testing.T) {
	doc := oneStatementDoc(t, "CVE-2024-9")
	for name, tc := range map[string]struct {
		entries []snapEntry
		want    string
	}{
		"no index.json": {[]snapEntry{{"pkg/a/scan.vex.json", doc}}, "no index.json"},
		"LFS pointer index.json": {[]snapEntry{
			{"index.json", []byte("version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 123\n")},
		}, "Git LFS pointer"},
		"index lists no packages": {[]snapEntry{{"index.json", indexJSON(t)}, {"pkg/a/scan.vex.json", doc}}, "lists no packages"},
		"no listed file parses": {[]snapEntry{
			{"index.json", indexJSON(t, "pkg/a/scan.vex.json", "pkg/b/scan.vex.json")},
			{"pkg/a/scan.vex.json", []byte("not json")},
		}, "none of the 2 files"},
		"no usable statement": {[]snapEntry{
			{"index.json", indexJSON(t, "pkg/a/scan.vex.json")},
			{"pkg/a/scan.vex.json", csafDoc(t, "", notAffected("CVE-2024-1", "", "pkg:golang/x", ""))},
		}, "no usable statement"},
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := serveSnapshot(t, buildSnapshot(t, tc.entries...))
			defer server.Close()
			_, res, err := syncAll(t, newAdapter(t, server), time.Time{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error containing %q, got %v", tc.want, err)
			}
			if res.Complete {
				t.Error("a failed Sync must not report Complete")
			}
		})
	}
}

// TestAdapter_EmitErrorStops: an error from emit is the orchestrator's and
// stops the sync; it is not one more unparseable file.
func TestAdapter_EmitErrorStops(t *testing.T) {
	server, _ := serveRepo(t,
		snapEntry{"pkg/a/scan.vex.json", oneStatementDoc(t, "CVE-2024-9")},
		snapEntry{"pkg/b/scan.vex.json", oneStatementDoc(t, "CVE-2024-10")})
	defer server.Close()
	sentinel := errors.New("disk full")
	calls := 0
	_, err := newAdapter(t, server).Sync(context.Background(), time.Time{}, func(source.Statement) error {
		calls++
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("want the emit error, got %v", err)
	}
	if calls != 1 {
		t.Errorf("emit called %d times, want 1 (the sync must stop at the first error)", calls)
	}
}
