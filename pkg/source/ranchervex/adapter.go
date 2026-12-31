// Package ranchervex implements source.Adapter for SUSE's Rancher VEX Hub
// (https://github.com/rancher/vexhub), contributed via reel-vex issue #1.
//
// The hub is a VEX Repository (per the VEX Repository Specification): its
// vex-repository.json names one snapshot of the whole repository, the GitHub
// archive tarball of the main branch (~39 MB gzipped, one commit). The adapter
// downloads that tarball on every sync, reads the repository's index.json
// manifest from it, and parses each per-package CSAF 2.0 VEX document the
// manifest lists (1,779 on 2026-12-29, ~506K verdicts) covering SUSE cloud-native
// product *images* (Rancher, RKE2, K3s, Harvester, Longhorn) and Go modules.
// Every verdict is `known_not_affected`: the hub is a pure suppression feed.
// Until 2026-10-20 the per-package documents were OpenVEX.
//
// Every verdict is about a package inside a product, which CSAF states as a
// relationship that the vulnerability then names:
//
//	"relationships": [ { "category": "default_component_of",
//	    "full_product_name": { "product_id": "x-net-in-longhorn-engine" },
//	    "product_reference": "x-net",
//	    "relates_to_product_reference": "longhorn-engine" } ]
//	"vulnerabilities": [ { "cve": "CVE-2024-1234",
//	    "flags": [ { "label": "vulnerable_code_not_present", "product_ids": [ "x-net-in-longhorn-engine" ] } ],
//	    "product_status": { "known_not_affected": [ "x-net-in-longhorn-engine" ] } } ]
//
// pkg/csaf.Extract does not fit: it gives such a product the identifiers of
// both sides, which here would state the verdict about the whole image too.
//
// The product related to is the image/module the verdict is *about* — stored as
// the statement's scope. The referenced product, the subcomponent, is the
// package a scanner matches against an SBOM component — stored as
// product_id/base_id. The query layer only surfaces a scoped row when the caller names a matching scope, so a verdict
// scoped to one image never suppresses the same package in an unrelated image
// (see pkg/csaf.NormalizeScope and pkg/db.QueryFilters.Scopes).
//
// Version lists: within each per-package file, rows are grouped by (CVE,
// subcomponent without its @version, scope, status, justification), and each
// group is ONE row (version_kind 'exact') carrying every subcomponent version
// stated for that verdict; a subcomponent without a version (every deb, rpm
// and apk one today) or a CPE gives an empty list, which matches any queried
// version. A file's rows are emitted only once the whole file has parsed, so
// a file that fails part-way emits nothing rather than partial lists. Keys
// that repeat inside a file with conflicting justifications are separate rows,
// since the verdict is part of the key. The store replaces a list on upsert rather than merging it, so a key
// must be emitted once per sync with its complete list: every sync reads the
// whole snapshot, and no key spans two files (none in the 2026-12-29
// snapshot) — if one ever did, the two files' lists would overwrite each
// other.
//
// Three classes of statement are skipped, by design:
//   - Not CVE-named (a third of the vulnerabilities: GHSA, SUSE-SU and the
//     like). They carry no CVE, and reel-vex keys and serves by CVE, so they
//     would be dead rows. Deferred to a future advisory→CVE resolution pass.
//   - No subcomponent: a verdict on a product no relationship composes. We
//     refuse to emit a product-level (unscoped) row from this feed: it would
//     assert a global not_affected and risk over-suppression. Every verdict
//     names a relationship today, so this is a defensive guard, not a live path.
//   - A subcomponent that is neither a PURL nor a CPE. Rancher's generator has
//     written its own error text as the identifier when it failed to map a
//     package ("[ERROR] CVE type  not mapped"); storing that as a product
//     identifier makes a row nothing can ever match.
package ranchervex

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/getreeldev/reel-vex/pkg/csaf"
	"github.com/getreeldev/reel-vex/pkg/db"
	"github.com/getreeldev/reel-vex/pkg/source"
	"github.com/getreeldev/reel-vex/pkg/source/httpretry"
)

// Type is the adapter-type string used in config.yaml.
const Type = "rancher-vex"

// New constructs a Rancher VEX adapter from its config entry.
func New(cfg source.AdapterConfig) (source.Adapter, error) {
	if cfg.ID == "" {
		return nil, fmt.Errorf("rancher-vex adapter: id required")
	}
	if cfg.URL == "" {
		return nil, fmt.Errorf("rancher-vex adapter %q: url required (point at the repository snapshot .tar.gz)", cfg.ID)
	}
	name := cfg.Name
	if name == "" {
		name = "SUSE Rancher"
	}
	return &Adapter{
		id:   cfg.ID,
		name: name,
		url:  cfg.URL,
		http: &http.Client{Timeout: 15 * time.Minute, Transport: httpretry.New(nil)}, // one ~39 MB download; allow slow links
	}, nil
}

// Adapter streams statements from a Rancher VEX Hub repository snapshot.
type Adapter struct {
	id   string
	name string
	url  string

	http *http.Client
}

func (a *Adapter) ID() string { return a.id }

// Vendor returns "rancher" — a distinct vendor from SUSE's CSAF feed ("suse").
// These are product-level suppressions for the Rancher/SUSE cloud-native image
// line, semantically separate from SUSE Linux OS-package CSAF, and a separate
// /v1/stats line keeps that visible.
func (a *Adapter) Vendor() string       { return "rancher" }
func (a *Adapter) Name() string         { return a.name }
func (a *Adapter) SourceFormat() string { return "csaf" }

// Discover confirms the configured URL is reachable. GitHub answers the
// archive URL with a redirect to codeload.github.com, which the client follows.
func (a *Adapter) Discover(ctx context.Context) (*source.FeedInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, a.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("HEAD %s: %w", a.url, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HEAD %s: HTTP %d", a.url, resp.StatusCode)
	}
	return &source.FeedInfo{FeedURL: a.url}, nil
}

// Sync downloads the repository snapshot and emits every statement in every
// per-package document its index.json lists, in tar order. `since` is
// ignored: the snapshot is one request and one consistent commit, so every
// sync reads the whole current set and the conditional upsert makes the
// unchanged rows cheap.
//
// The result is Complete when index.json was found and every file it lists
// was present in the snapshot and parsed. An index.json that is missing, a
// Git LFS pointer, or lists no packages is an error, and so is a snapshot in
// which no listed file parses or none states a usable verdict: an empty
// Complete run would claim the vendor withdrew every Rancher statement.
func (a *Adapter) Sync(ctx context.Context, _ time.Time, emit func(source.Statement) error) (source.SyncResult, error) {
	body, err := a.download(ctx)
	if err != nil {
		return source.SyncResult{}, err
	}

	idx, commit, err := readIndex(body)
	if err != nil {
		return source.SyncResult{}, err
	}
	listed := idx.locations()
	if len(listed) == 0 {
		return source.SyncResult{}, errors.New("index.json lists no packages")
	}
	slog.Info("rancher-vex snapshot", "adapter", a.id, "commit", commit,
		"compressed_bytes", len(body), "packages", len(listed))

	pending := make(map[string]bool, len(listed))
	for _, loc := range listed {
		pending[loc] = true
	}
	var (
		counts      syncCounts
		parsed      int
		filesFailed int
		emitErr     error
	)
	// emit's own error is recorded so a failure from the orchestrator stops
	// the sync instead of reading as one unparseable file.
	emitRecorded := func(s source.Statement) error {
		if err := emit(s); err != nil {
			emitErr = err
			return err
		}
		return nil
	}
	err = walkSnapshot(body, func(name string, r io.Reader) (bool, error) {
		if !pending[name] {
			return true, nil
		}
		delete(pending, name)
		if err := ctx.Err(); err != nil {
			return false, err
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return false, fmt.Errorf("read %s: %w", name, err)
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		c, err := a.parseFile(b, emitRecorded)
		counts.emitted += c.emitted
		counts.skippedNonCVE += c.skippedNonCVE
		counts.skippedNoSub += c.skippedNoSub
		counts.skippedBadSub += c.skippedBadSub
		if err != nil {
			if emitErr != nil {
				return false, emitErr
			}
			filesFailed++
			slog.Warn("rancher-vex: per-package file failed; skipping", "adapter", a.id, "file", name, "error", err)
			return true, nil
		}
		parsed++
		return true, nil
	})
	if err != nil {
		return source.SyncResult{}, err
	}
	for loc := range pending {
		slog.Warn("rancher-vex: index.json lists a file the snapshot lacks", "adapter", a.id, "file", loc)
	}
	if parsed == 0 {
		return source.SyncResult{}, fmt.Errorf("none of the %d files index.json lists parsed (%d failed, %d missing)",
			len(listed), filesFailed, len(pending))
	}
	if counts.emitted == 0 {
		return source.SyncResult{}, fmt.Errorf("the %d files parsed hold no usable statement (skipped: %d not CVE-named, %d without a subcomponent, %d with a bad one); the feed's format may have changed",
			parsed, counts.skippedNonCVE, counts.skippedNoSub, counts.skippedBadSub)
	}

	slog.Info("rancher-vex sync complete", "adapter", a.id,
		"statements", counts.emitted, "skipped_non_cve", counts.skippedNonCVE,
		"skipped_no_subcomponent", counts.skippedNoSub, "skipped_bad_subcomponent", counts.skippedBadSub,
		"files_failed", filesFailed, "files_missing", len(pending))
	return source.SyncResult{Complete: filesFailed == 0 && len(pending) == 0}, nil
}

// download GETs the snapshot tarball whole. Buffering keeps the two local
// walks below off the HTTP connection.
func (a *Adapter) download(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", a.url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", a.url, resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", a.url, err)
	}
	return b, nil
}

// walkSnapshot calls fn for each regular file in the gzipped tarball, in tar
// order, with its path relative to the archive's single top-level directory
// (GitHub names it <repo>-<ref>/). fn returns false to stop the walk early.
func walkSnapshot(body []byte, fn func(name string, r io.Reader) (bool, error)) error {
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("gzip reader: %w", err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tar walk: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		_, rel, ok := strings.Cut(hdr.Name, "/")
		if !ok || rel == "" {
			continue
		}
		more, err := fn(rel, tr)
		if err != nil {
			return err
		}
		if !more {
			return nil
		}
	}
}

// readIndex finds index.json in the snapshot and decodes it. It also returns
// the commit GitHub records in the archive's global header, for the log.
func readIndex(body []byte) (indexManifest, string, error) {
	var (
		idx    indexManifest
		raw    []byte
		found  bool
		commit string
	)
	// GitHub writes the commit as the "comment" record of a leading pax
	// global header, which tar.Reader returns as the first entry.
	if zr, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
		if hdr, err := tar.NewReader(zr).Next(); err == nil {
			commit = hdr.PAXRecords["comment"]
		}
		zr.Close()
	}
	err := walkSnapshot(body, func(name string, r io.Reader) (bool, error) {
		if name != "index.json" {
			return true, nil
		}
		b, err := io.ReadAll(r)
		if err != nil {
			return false, fmt.Errorf("read index.json: %w", err)
		}
		raw, found = b, true
		return false, nil
	})
	if err != nil {
		return idx, "", err
	}
	if !found {
		return idx, "", errors.New("snapshot has no index.json")
	}
	if bytes.HasPrefix(raw, lfsPointerPrefix) {
		return idx, "", errors.New("index.json in the snapshot is a Git LFS pointer, not the manifest")
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		return idx, "", fmt.Errorf("decode index.json: %w", err)
	}
	return idx, commit, nil
}

// lfsPointerPrefix opens a Git LFS pointer file, which an archive carries in
// place of an LFS-tracked file's content.
var lfsPointerPrefix = []byte("version https://git-lfs.github.com/spec")

// indexManifest is the top-level index.json: each package points at its
// per-package CSAF document (a repo-relative path).
type indexManifest struct {
	Packages []struct {
		ID       string `json:"id"`
		Location string `json:"location"`
	} `json:"packages"`
}

func (m indexManifest) locations() []string {
	locs := make([]string, 0, len(m.Packages))
	for _, p := range m.Packages {
		if p.Location != "" {
			locs = append(locs, p.Location)
		}
	}
	return locs
}

// document is the part of a CSAF 2.0 VEX document the adapter reads.
type document struct {
	Document struct {
		Category string `json:"category"`
		Tracking struct {
			CurrentReleaseDate time.Time `json:"current_release_date"`
		} `json:"tracking"`
	} `json:"document"`
	ProductTree struct {
		Branches      []branch `json:"branches"`
		Relationships []struct {
			FullProductName struct {
				ProductID string `json:"product_id"`
			} `json:"full_product_name"`
			ProductReference          string `json:"product_reference"`
			RelatesToProductReference string `json:"relates_to_product_reference"`
		} `json:"relationships"`
	} `json:"product_tree"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
}

type branch struct {
	Branches []branch `json:"branches"`
	Product  *struct {
		ProductID string `json:"product_id"`
		Helper    struct {
			PURL string `json:"purl"`
			CPE  string `json:"cpe"`
		} `json:"product_identification_helper"`
	} `json:"product"`
}

type vulnerability struct {
	CVE   string `json:"cve"`
	Flags []struct {
		Label      string   `json:"label"`
		ProductIDs []string `json:"product_ids"`
	} `json:"flags"`
	ProductStatus struct {
		KnownNotAffected   []string `json:"known_not_affected"`
		Fixed              []string `json:"fixed"`
		FirstFixed         []string `json:"first_fixed"`
		Recommended        []string `json:"recommended"`
		KnownAffected      []string `json:"known_affected"`
		UnderInvestigation []string `json:"under_investigation"`
	} `json:"product_status"`
}

// component is a package inside a product: what a relationship composes.
type component struct{ sub, scope string }

// parseFile parses one per-package document, groups its verdicts and emits one
// row per group. A file that fails to parse emits nothing.
func (a *Adapter) parseFile(b []byte, emit func(source.Statement) error) (syncCounts, error) {
	var counts syncCounts
	if bytes.HasPrefix(b, lfsPointerPrefix) {
		return counts, errors.New("file is a Git LFS pointer, not the document")
	}
	var doc document
	if err := json.Unmarshal(b, &doc); err != nil {
		return counts, fmt.Errorf("decode: %w", err)
	}
	if doc.Document.Category != "csaf_vex" {
		return counts, fmt.Errorf("not a CSAF VEX document (document.category %q)", doc.Document.Category)
	}
	components, err := doc.components()
	if err != nil {
		return counts, err
	}
	// No vulnerability carries a date of its own, so rows take the document's:
	// the vendor's assertion time (provenance + ?since= filtering), not ingest
	// time.
	updated := doc.Document.Tracking.CurrentReleaseDate.UTC()
	if updated.IsZero() {
		updated = time.Now().UTC()
	}
	groups := make(fileGroups)
	for _, v := range doc.Vulnerabilities {
		v.collect(components, updated, groups, &counts)
	}
	n, err := groups.emit(emit)
	counts.emitted += n
	return counts, err
}

// components maps each product_id a relationship defines to its two sides'
// identifiers. Rancher derives a product_id from the identifier with the
// punctuation flattened, so two could collide; a verdict on such an id could
// be about either product, and the file is refused.
func (d *document) components() (map[string]component, error) {
	idents := map[string]string{}
	var walk func([]branch) error
	walk = func(bs []branch) error {
		for _, b := range bs {
			if p := b.Product; p != nil {
				ident := cmp.Or(p.Helper.PURL, p.Helper.CPE)
				if prev, ok := idents[p.ProductID]; ok && prev != ident {
					return fmt.Errorf("product_id %q names both %q and %q", p.ProductID, prev, ident)
				}
				idents[p.ProductID] = ident
			}
			if err := walk(b.Branches); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(d.ProductTree.Branches); err != nil {
		return nil, err
	}
	out := make(map[string]component, len(d.ProductTree.Relationships))
	for _, r := range d.ProductTree.Relationships {
		c := component{sub: idents[r.ProductReference], scope: csaf.NormalizeScope(idents[r.RelatesToProductReference])}
		id := r.FullProductName.ProductID
		if prev, ok := out[id]; ok && prev != c {
			return nil, fmt.Errorf("product_id %q names both %v and %v", id, prev, c)
		}
		out[id] = c
	}
	return out, nil
}

type syncCounts struct {
	emitted       int
	skippedNonCVE int
	skippedNoSub  int
	skippedBadSub int
}

// groupKey is one exact-list row of a per-package file: a subcomponent
// without its @version, under one scope, with one verdict.
type groupKey struct{ cve, product, scope, status, justification string }

type versionGroup struct {
	versions []string
	updated  time.Time
}

// fileGroups collects one per-package file's rows by verdict.
type fileGroups map[groupKey]*versionGroup

func (g fileGroups) add(k groupKey, version string, ts time.Time) {
	vg := g[k]
	if vg == nil {
		vg = &versionGroup{}
		g[k] = vg
	}
	if version != "" {
		// Stored percent-decoded, as a caller's version is compared.
		vg.versions = append(vg.versions, csaf.UnescapeVersion(version))
	}
	if ts.After(vg.updated) {
		vg.updated = ts
	}
}

// emit sends one statement per group, in key order so a file always emits the
// same sequence whatever the order of its statements, and returns how many it
// sent.
func (g fileGroups) emit(emit func(source.Statement) error) (int, error) {
	keys := make([]groupKey, 0, len(g))
	for k := range g {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b groupKey) int {
		return cmp.Or(cmp.Compare(a.cve, b.cve), cmp.Compare(a.product, b.product), cmp.Compare(a.scope, b.scope),
			cmp.Compare(a.status, b.status), cmp.Compare(a.justification, b.justification))
	})
	n := 0
	for _, k := range keys {
		vg := g[k]
		slices.Sort(vg.versions)
		idType := "purl"
		if strings.HasPrefix(k.product, "cpe:") {
			idType = "cpe"
		}
		base, _ := csaf.SplitPURL(k.product)
		if err := emit(source.Statement{
			CVE:           k.cve,
			ProductID:     k.product,
			BaseID:        base,
			Versions:      slices.Compact(vg.versions),
			VersionKind:   db.VersionKindExact,
			IDType:        idType,
			Status:        k.status,
			Justification: k.justification,
			Scope:         k.scope,
			Updated:       vg.updated,
		}); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// plainGoModule writes a Go module's slashes plainly. Rancher spells one module
// both golang.org/x/net and golang.org%2Fx%2Fnet, often in one file with
// different versions, and scanners write only the first. Other PURL types are
// left alone: their encoding is what a scanner writes too (npm's %40scope).
func plainGoModule(id string) string {
	if !strings.HasPrefix(id, "pkg:golang/") {
		return id
	}
	path, rest := id, ""
	if i := strings.IndexAny(id, "?#"); i >= 0 {
		path, rest = id[:i], id[i:]
	}
	return strings.NewReplacer("%2F", "/", "%2f", "/").Replace(path) + rest
}

// collect adds one vulnerability's verdicts to the file's groups and updates
// the skip counters. CVE-named, subcomponent-bearing verdicts are kept;
// everything else is skipped.
func (v *vulnerability) collect(components map[string]component, updated time.Time, groups fileGroups, counts *syncCounts) {
	if !strings.HasPrefix(v.CVE, "CVE-") {
		counts.skippedNonCVE++
		return
	}
	justifications := map[string]string{}
	for _, f := range v.Flags {
		for _, id := range f.ProductIDs {
			justifications[id] = f.Label
		}
	}
	add := func(ids []string, status string) {
		for _, id := range ids {
			c, ok := components[id]
			if !ok || c.scope == "" {
				counts.skippedNoSub++
				continue
			}
			if !strings.HasPrefix(c.sub, "pkg:") && !strings.HasPrefix(c.sub, "cpe:") {
				counts.skippedBadSub++
				continue
			}
			justification := ""
			if status == "not_affected" {
				justification = justifications[id]
			}
			versionless, version := csaf.StripPURLVersion(plainGoModule(c.sub))
			groups.add(groupKey{v.CVE, versionless, c.scope, status, justification}, version, updated)
		}
	}
	ps := v.ProductStatus
	add(ps.KnownNotAffected, "not_affected")
	add(ps.Fixed, "fixed")
	add(ps.FirstFixed, "fixed")
	add(ps.Recommended, "fixed")
	add(ps.KnownAffected, "affected")
	add(ps.UnderInvestigation, "under_investigation")
}
