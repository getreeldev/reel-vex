package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/getreeldev/reel-vex/pkg/csaf"
	"github.com/getreeldev/reel-vex/pkg/db"
	"github.com/getreeldev/reel-vex/pkg/openvex"
	"github.com/getreeldev/reel-vex/pkg/resolver"
	"github.com/getreeldev/reel-vex/pkg/uservex"
)

// Cache-Control values for GET endpoints.
//
// VEX data only changes when the daily ingest runs, so stale-while-revalidate
// is set aggressively: browsers can serve a slightly stale answer for up to
// 24h while refreshing in the background. Stats are re-checked every minute
// because the counters tick up during ingest.
const (
	cacheStats = "public, max-age=60, stale-while-revalidate=86400"
	cacheNone  = "no-cache"
)

// setCacheControl is a one-line helper to keep handlers readable and to make
// the TTL constants easy to grep / tune from a single place.
func setCacheControl(w http.ResponseWriter, value string) {
	w.Header().Set("Cache-Control", value)
}

// Server is the HTTP API server.
type Server struct {
	db       db.Store
	resolver *resolver.Resolver
	mux      *http.ServeMux
	// handler is the mux wrapped with the request-log middleware. All non-
	// CORS-preflight requests flow through it so every handled request
	// produces one structured "api_request" slog line.
	handler http.Handler
	ingest  *IngestRunner
	// sbomMaxBytes caps body size on SBOM-accepting endpoints
	// (/v1/analyze, /v1/statements). Default 10MB; override with
	// SetSBOMMaxBytes (wired from the -sbom-max-mb server flag).
	sbomMaxBytes int64
	// statementsMax caps the number of statements /v1/statements returns.
	// It mainly bounds broad mode (product-scoped, no CVE filter), which can
	// match tens of thousands of rows. When the cap is hit the response is
	// truncated and flagged (HTTP 200 + X-Reel-Truncated). Default 50000; 0
	// means unlimited. Wired from the -statements-max server flag.
	statementsMax int
	// version is the server build version, surfaced in /v1/stats. Set via
	// SetVersion (wired from a build-time -ldflags var); empty in dev/CI.
	version string
	// sources are the configured feeds, listed by /v1/sources. Set via SetSources.
	sources []Source
	// analyzeMaxCVEs caps the distinct CVEs a /v1/analyze request may query
	// before a 400 — a cheap up-front reject so a pathological input can't tie up
	// a pooled connection for the whole query timeout. The CVE-mode query is
	// served by the covering index (base_id, cve), and base_id is always
	// constrained on this path, so cost tracks matched rows, not raw CVE count;
	// -query-timeout is the hard backstop. Default 10000, aligned with
	// -max-sbom-vulns so an SBOM we accept at the door is one we'll analyze.
	// Wired from the -analyze-max-cves flag.
	analyzeMaxCVEs int
	// maxSBOMComponents / maxSBOMVulns cap how large an inbound SBOM may be on
	// the SBOM-accepting endpoints. maxStatementsItems caps the cves/products
	// arrays on /v1/statements. maxUserVEXStatements caps the flattened user-VEX
	// statement fan-out per /v1/analyze request. All wired from server flags;
	// a self-hoster on dedicated hardware can raise them freely.
	maxSBOMComponents    int
	maxSBOMVulns         int
	maxStatementsItems   int
	maxUserVEXStatements int
}

// NewServer creates a new API server.
// ingest may be nil if running without ingest support.
func NewServer(database db.Store, ingest *IngestRunner) *Server {
	s := &Server{
		db:                   database,
		resolver:             resolver.New(database),
		mux:                  http.NewServeMux(),
		ingest:               ingest,
		sbomMaxBytes:         10 << 20,                   // 10MB default
		statementsMax:        50000,                      // broad-mode safety ceiling; -statements-max overrides
		analyzeMaxCVEs:       10000,                      // analyze CVE-query ceiling (aligned with maxSBOMVulns); -analyze-max-cves overrides
		maxSBOMComponents:    50000,                      // -max-sbom-components overrides
		maxSBOMVulns:         10000,                      // -max-sbom-vulns overrides
		maxStatementsItems:   10000,                      // -max-statements-items overrides
		maxUserVEXStatements: uservex.MaxStatementsTotal, // -max-user-vex-statements overrides
	}
	s.mux.HandleFunc("POST /v1/statements", s.handleStatements)
	s.mux.HandleFunc("GET /v1/stats", s.handleStats)
	s.mux.HandleFunc("GET /v1/sources", s.handleSources)
	s.mux.HandleFunc("POST /v1/analyze", s.handleAnalyze)
	s.mux.HandleFunc("GET /v1/ingest", s.handleIngestStatus)
	s.mux.HandleFunc("POST /v1/ingest", s.handleIngestTrigger)
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	// gzip is innermost (closest to the mux) so the request-log records the
	// uncompressed payload size — a metric that stays consistent regardless of
	// the client's Accept-Encoding.
	s.handler = gzipResponse(logRequest(s.mux))
	return s
}

// SetSBOMMaxBytes overrides the default 10MB body cap for SBOM-accepting
// endpoints (/v1/analyze, /v1/statements). Production wires this from the
// -sbom-max-mb server flag. n <= 0 is ignored, preserving the default.
func (s *Server) SetSBOMMaxBytes(n int64) {
	if n > 0 {
		s.sbomMaxBytes = n
	}
}

// SetStatementsMax overrides the default 50000 cap on the number of statements
// /v1/statements returns. Production wires this from the -statements-max server
// flag. n == 0 means unlimited; negative is ignored, preserving the default.
func (s *Server) SetStatementsMax(n int) {
	if n >= 0 {
		s.statementsMax = n
	}
}

// SetAnalyzeMaxCVEs overrides the default 10000 cap on distinct CVEs a
// /v1/analyze request may query. Production wires this from -analyze-max-cves.
// n <= 0 is ignored, preserving the default.
func (s *Server) SetAnalyzeMaxCVEs(n int) {
	if n > 0 {
		s.analyzeMaxCVEs = n
	}
}

// SetMaxSBOMComponents / SetMaxSBOMVulns / SetMaxStatementsItems /
// SetMaxUserVEXStatements override the corresponding inbound-size ceilings.
// Production wires each from a server flag. n <= 0 is ignored, preserving the
// default.
func (s *Server) SetMaxSBOMComponents(n int) {
	if n > 0 {
		s.maxSBOMComponents = n
	}
}

func (s *Server) SetMaxSBOMVulns(n int) {
	if n > 0 {
		s.maxSBOMVulns = n
	}
}

func (s *Server) SetMaxStatementsItems(n int) {
	if n > 0 {
		s.maxStatementsItems = n
	}
}

func (s *Server) SetMaxUserVEXStatements(n int) {
	if n > 0 {
		s.maxUserVEXStatements = n
	}
}

// SetVersion records the server build version, surfaced in /v1/stats. Wired
// from a build-time -ldflags var; empty (omitted) when unset, e.g. dev/CI.
func (s *Server) SetVersion(v string) { s.version = v }

// ServeHTTP implements http.Handler. CORS preflight is short-circuited
// before the logged handler chain so preflight noise doesn't pollute the
// request log.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
	// Custom response headers aren't readable by cross-origin JS (e.g. the
	// vex.getreel.dev playground) unless explicitly exposed — only the CORS
	// safelist is. The truncation signal is useless to a browser otherwise.
	// Retry-After rides the 503 that /v1/stats returns while its cache warms.
	// It is not a CORS-safelisted response header, so a browser client (the
	// vex.getreel.dev playground) cannot read it without this — and would have
	// to guess how long to wait before asking again.
	w.Header().Set("Access-Control-Expose-Headers", "X-Reel-Truncated, X-Reel-Next-Offset, X-Reel-Converted, X-Reel-Grouped, X-Reel-Arch, Retry-After")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	s.handler.ServeHTTP(w, r)
}

// statementsRequest is the unified VEX statement query body.
//
// One of CVEs or SBOM is required. Every other field is an optional filter;
// an empty slice (or empty Since) means "no filter on this dimension."
// Filter semantics: AND across populated dimensions, IN within each.
//
// Products, when present, runs through the resolver — alias expansion +
// CPE-prefix matching — and the OpenVEX encoder echoes the user's input
// PURLs into products[] so Trivy can match them. Without Products the
// encoder falls back to each statement's stored product_id, which may be
// a CPE — chiefly Red Hat CSAF's, which keys many statements by CPE alone. Exact-list rows (Ubuntu OpenVEX, Rancher)
// are the exception either way: a product's version selects the verdict
// stated for it, and each row is rendered per listed version (see
// db.QueryFilters.ExactVersions and pkg/openvex). So are boundary rows (the
// fixed-in versions of the OVAL feeds, Alpine and Amazon) for a product that
// names a version: the row answers only at or above the fixed-in version, and
// under the product as sent (db.QueryFilters.BoundaryVersions).
//
// SBOM, when present, is a CycloneDX 1.4+ document inlined as JSON. The
// CVE list is derived from .vulnerabilities[].id, the product list from
// .components[].purl / .components[].cpe, plus the source package a Debian
// component names in Trivy's SrcName property (see expandProducts).
// SBOM-derived sets are merged (union) with any explicit CVEs/Products the
// caller also passed.
type statementsRequest struct {
	CVEs           []string        `json:"cves,omitempty"`
	Products       []string        `json:"products,omitempty"`
	SBOM           json.RawMessage `json:"sbom,omitempty"`
	Vendors        []string        `json:"vendors,omitempty"`
	SourceFormats  []string        `json:"source_formats,omitempty"`
	Statuses       []string        `json:"statuses,omitempty"`
	Justifications []string        `json:"justifications,omitempty"`
	// Scopes opts product-scoped statements (Rancher VEX) into the result by
	// naming the product(s)/image(s) being scanned. Without it — and without an
	// SBOM whose root component supplies the scope — scoped statements are
	// withheld so a verdict scoped to one image can't suppress the same package
	// elsewhere. When an SBOM is supplied, its metadata.component scope is added
	// automatically.
	Scopes []string `json:"scopes,omitempty"`
	Since  string   `json:"since,omitempty"`
	// StrictArch narrows matching to the architectures named by the caller's
	// products. Off by default: matching is arch-blind because the feeds
	// disagree about whether to qualify at all, so exact matching would produce
	// false negatives across most of the corpus. With it on, a row is returned
	// only if it carries no arch qualifier, an architecture-independent one, or
	// one the caller asked for. A no-op when no product names an architecture.
	StrictArch bool `json:"strict_arch,omitempty"`
	// Limit / Offset paginate the result. Limit is clamped to the server's
	// configured ceiling (-statements-max); Offset skips that many rows. Both
	// mainly matter in broad mode, where the result set can be large.
	Limit  int `json:"limit,omitempty"`
	Offset int `json:"offset,omitempty"`
}

func (s *Server) handleStatements(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength > s.sbomMaxBytes {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body too large (max %dMB)", s.sbomMaxBytes>>20))
		return
	}

	var req statementsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, s.sbomMaxBytes)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	// rootScopes holds the scope identifiers derived from an SBOM's root
	// subject (metadata.component), and sources its components' source
	// packages; both populated in the SBOM block below.
	var rootScopes []string
	var sources map[string]string

	// SBOM input — derive CVEs and products from CycloneDX, union with any
	// explicit fields the caller also passed.
	if len(req.SBOM) > 0 && string(req.SBOM) != "null" {
		var sbom map[string]any
		if err := json.Unmarshal(req.SBOM, &sbom); err != nil {
			writeError(w, http.StatusBadRequest, "invalid sbom JSON")
			return
		}
		components := extractComponents(sbom)
		vulns := extractVulnerabilities(sbom)
		if len(components) > s.maxSBOMComponents {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("too many components (max %d)", s.maxSBOMComponents))
			return
		}
		if len(vulns) > s.maxSBOMVulns {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("too many vulnerabilities (max %d)", s.maxSBOMVulns))
			return
		}
		cveSet := make(map[string]bool, len(req.CVEs)+len(vulns))
		for _, c := range req.CVEs {
			cveSet[c] = true
		}
		for _, c := range vulns {
			cveSet[c] = true
		}
		purlSet := make(map[string]bool, len(req.Products)+len(components)*2)
		for _, p := range req.Products {
			purlSet[p] = true
		}
		for _, ids := range components {
			for _, id := range ids {
				purlSet[id] = true
			}
		}
		req.CVEs = req.CVEs[:0]
		for c := range cveSet {
			req.CVEs = append(req.CVEs, c)
		}
		req.Products = req.Products[:0]
		for p := range purlSet {
			req.Products = append(req.Products, p)
		}

		// Scope context from the SBOM's root subject (the scanned image/module)
		// — authorises product-scoped statements for this product.
		rootScopes = extractRootScopes(sbom)
		sources = extractSourcePackages(sbom)
	}

	// Broad mode: no CVEs but products/components present → return every vendor
	// statement touching the matched products, with no CVE filter. This is the
	// fetch-once-attach-to-every-scan path: trivy --vex does its own CVE
	// matching against the returned doc, so pre-filtering by CVE is unnecessary
	// and would break caching. CVE-scoped behaviour is unchanged when CVEs are
	// present. Only both-empty is an error.
	broadMode := len(req.CVEs) == 0 && len(req.Products) > 0
	if len(req.CVEs) == 0 && len(req.Products) == 0 {
		writeError(w, http.StatusBadRequest, "one of cves, products, or sbom (with components or vulnerabilities) is required")
		return
	}
	if len(req.CVEs) > s.maxStatementsItems || len(req.Products) > s.maxStatementsItems {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("too many items (max %d per array)", s.maxStatementsItems))
		return
	}

	// Resolve user-supplied products into candidate base IDs only when the
	// caller provided a Products filter. With no Products, the query runs
	// without a base_id constraint and the encoder falls back to each
	// statement's own ProductID for the response's products[] field.
	var x expansion
	var bases []string
	if len(req.Products) > 0 {
		x = s.expandProducts(req.Products, sources)
		bases = make([]string, 0, len(x.reasons))
		for b := range x.reasons {
			bases = append(bases, b)
		}
	}

	offset := req.Offset
	if offset < 0 {
		offset = 0
	}
	// Scope set: SBOM-derived root scope(s) plus any the caller named
	// explicitly (normalised so they match the form stored at ingest).
	scopes := rootScopes
	for _, sc := range req.Scopes {
		if n := csaf.NormalizeScope(sc); n != "" {
			scopes = append(scopes, n)
		}
	}

	// Architecture narrowing, opt-in. archAllow drives the backend's superset
	// predicate so LIMIT applies to rows the caller keeps; arches drives the
	// exact re-parse below.
	var arches []string
	if req.StrictArch {
		arches = requestArches(req.Products)
	}

	filters := db.QueryFilters{
		ProductBaseIDs:   bases,
		ArchAllow:        archAllowList(arches),
		ExactVersions:    x.exact,
		BoundaryVersions: x.boundary,
		Streams:          x.streams,
		SourceBases:      x.sourceBases,
		Vendors:          req.Vendors,
		SourceFormats:    req.SourceFormats,
		Statuses:         req.Statuses,
		Justifications:   req.Justifications,
		Scopes:           scopes,
		Since:            req.Since,
		Offset:           offset,
	}
	// CVE filter only when not in broad mode.
	if !broadMode {
		filters.CVEs = req.CVEs
	}

	// Effective row limit: the configured ceiling, optionally lowered by an
	// explicit request limit. We fetch one extra row so we can tell whether the
	// result was truncated without a second COUNT query.
	limit := s.statementsMax
	if req.Limit > 0 && (limit == 0 || req.Limit < limit) {
		limit = req.Limit
	}
	if limit > 0 {
		filters.Limit = limit
		if limit < math.MaxInt {
			filters.Limit = limit + 1 // probe row; guard against limit+1 overflow
		}
	}

	stmts, err := s.db.QueryStatements(filters)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			writeError(w, http.StatusServiceUnavailable, "query timed out — input too broad or server busy; narrow the CVEs or products, or page with a smaller limit")
			return
		}
		slog.Error("statements query failed", "error", err)
		writeError(w, http.StatusInternalServerError, "query failed")
		return
	}

	truncated := false
	if limit > 0 && len(stmts) > limit {
		stmts = stmts[:limit]
		truncated = true
	}
	// Exact arch check. Runs after the page trim so truncation keeps describing
	// the query's own page, not a post-filtered slice of it.
	stmts = filterByArch(stmts, arches)

	// Telemetry: query mode + result size ride response headers so the
	// fronting proxy's access log (the PostHog pipeline's source) can see
	// them — the proxy can't inspect request bodies, and the served VEX
	// body stays untouched. Set on both the 200 and 204 paths.
	mode := "cve"
	if broadMode {
		mode = "broad"
	}
	w.Header().Set("X-Reel-Mode", mode)
	w.Header().Set("X-Reel-Statements", strconv.Itoa(len(stmts)))
	// Single-CVE lookups echo the queried CVE so the telemetry pipeline can see
	// what was asked (the CVE rides the request body, invisible to the proxy).
	// Only when exactly one CVE is queried — multi-CVE/SBOM queries would be
	// high-cardinality noise.
	if !broadMode && len(req.CVEs) == 1 {
		w.Header().Set("X-Reel-CVE", req.CVEs[0])
	}
	// Narrowing is never silent: a caller that asked for strict_arch and got
	// fewer statements should be able to see which architectures were kept. A
	// count of what was dropped would need the un-narrowed query to compute, so
	// we report the set applied instead of a number we would have to invent.
	if h := archHeader(arches); h != "" {
		w.Header().Set("X-Reel-Arch", h)
	}

	// Truncation is signalled out-of-band via headers (not in the OpenVEX body,
	// which must stay schema-valid). Status stays 200: an unsolicited 206 with
	// no Content-Range violates RFC 7233 and can trip strict consumers/proxies
	// (incl. trivy --vex). A dropped statement is a CVE the consumer won't
	// suppress, so X-Reel-Truncated flags incompleteness and X-Reel-Next-Offset
	// lets the caller page the remainder. Set before the 204 below: strict_arch
	// can empty a truncated page, and that page must still name the next one.
	if truncated {
		w.Header().Set("X-Reel-Truncated", "true")
		w.Header().Set("X-Reel-Next-Offset", strconv.Itoa(offset+limit))
	}
	// OpenVEX 0.2.0 schema requires statements: minItems 1. 204 on empty
	// keeps the response schema-valid.
	if len(stmts) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	doc := openvex.EncodeVersioned(stmts, x.inputs, x.echoes, x.reasons)
	// X-Reel-Statements counts DB rows; this counts the statements they grouped
	// into. Both are useful and neither substitutes for the other.
	w.Header().Set("X-Reel-Grouped", strconv.Itoa(len(doc.Statements)))
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(doc); err != nil {
		slog.Error("openvex encode failed", "error", err)
	}
}

// statsResponse is the /v1/stats body: the cached DB counts plus the server
// build version. Embedding promotes Stats' fields, so the shape is unchanged
// except for the added (optional) version.
type statsResponse struct {
	db.Stats
	Version string `json:"version,omitempty"`
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.db.Stats()
	if errors.Is(err, db.ErrStatsWarming) {
		// Cold cache with a computation already in flight (startup warm-up, or
		// the first request after a restart). Answer immediately rather than
		// holding the connection for the minutes the scans take — a caller that
		// waits just gets a proxy timeout, and a client polling this endpoint
		// can retry. Not an error condition: nothing is broken, the number
		// isn't ready.
		setCacheControl(w, cacheNone)
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusServiceUnavailable, "stats warming up; retry shortly")
		return
	}
	if err != nil {
		slog.Error("stats failed", "error", err)
		writeError(w, http.StatusInternalServerError, "stats failed")
		return
	}

	setCacheControl(w, cacheStats)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(statsResponse{Stats: stats, Version: s.version})
}

// healthPingTimeout bounds the database ping behind /healthz, so a hung
// connection fails the probe instead of holding it open.
const healthPingTimeout = 2 * time.Second

// handleHealth answers 200 only when the database answers a ping: the other
// endpoints can keep answering from cache while the database is down, so a
// health check that never touched it reported healthy through an outage.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	setCacheControl(w, cacheNone)
	ctx, cancel := context.WithTimeout(r.Context(), healthPingTimeout)
	defer cancel()
	if err := s.db.Ping(ctx); err != nil {
		slog.Error("health check: database ping failed", "error", err)
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("database unreachable"))
		return
	}
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))
}

func (s *Server) handleIngestStatus(w http.ResponseWriter, r *http.Request) {
	if s.ingest == nil {
		writeError(w, http.StatusNotFound, "ingest not configured")
		return
	}
	setCacheControl(w, cacheNone)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.ingest.Status())
}

func (s *Server) handleIngestTrigger(w http.ResponseWriter, r *http.Request) {
	if s.ingest == nil {
		writeError(w, http.StatusNotFound, "ingest not configured")
		return
	}

	if s.ingest.adminToken != "" {
		auth := r.Header.Get("Authorization")
		// Constant-time compare so the admin token can't be recovered byte-by-byte
		// from response-timing differences. ConstantTimeCompare leaks only the
		// length (returns 0 immediately on a length mismatch), which is not secret.
		if subtle.ConstantTimeCompare([]byte(auth), []byte("Bearer "+s.ingest.adminToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	}

	if !s.ingest.TriggerIngest() {
		writeError(w, http.StatusConflict, "ingest already running")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(map[string]string{"status": "started"})
}

// expansion is what expandProducts derives from the caller's products, keyed
// by candidate base identifier:
//
//   - reasons: match_reason that would apply if a statement's base_id matches
//     that candidate. When several products reach one candidate, the strongest
//     rule wins (reasonRank), whatever the order of the products.
//   - inputs: the set of user inputs (in base form — stripped of PURL
//     qualifiers and version, see echoBase) that expanded to this candidate.
//     Used by the OpenVEX emitter to echo the user's PURLs into products[] so
//     Trivy can match statements keyed by a different identifier (typically
//     CPE).
//   - echoes: the same inputs as a boundary row is rendered for them (see
//     openvex.Echo): an input naming a version is echoed as sent, beside the
//     version compared with the row's fixed-in version, so a boundary row
//     only ever names the versions it was checked against.
//   - exact: each candidate paired with the version its input named
//     (csaf.MatchVersion; empty for none), for db.QueryFilters.ExactVersions,
//     so an exact-list row is matched against the caller's own version.
//   - boundary: exact's pairs plus each source candidate paired with its
//     source package's version, for db.QueryFilters.BoundaryVersions.
//   - streams: each candidate paired with the product stream its input names
//     (csaf.RHELStream), for db.QueryFilters.Streams, so a Red Hat verdict is
//     only matched to a package of the RHEL release it was stated for.
//   - sourceBases: see expandProducts.
type expansion struct {
	reasons     map[string]string
	inputs      map[string][]string
	echoes      map[string][]openvex.Echo
	exact       []db.BaseVersion
	boundary    []db.BaseVersion
	streams     []db.BaseStream
	sourceBases []string
}

// expandProducts expands the user-supplied product list (see expansion).
// Delegates expansion to resolver.Resolver so alias lookups and CPE prefix
// expansion run alongside the direct base.
//
// sources maps a product (an SBOM component's purl) to the purl of the source
// package it was built from (extractSourcePackages). The source purl is
// expanded too, after every product, so a base the products reach themselves
// keeps their reason: a base reached only this way gets match_reason
// via_source_package and is returned in sourceBases, for
// db.QueryFilters.SourceBases, so it admits no exact-list row. Either way the
// product's own identifier is echoed for it, so a row keyed by the source
// package is answered under the binary the caller sent. A source candidate
// pairs no version for exact lists; for boundary rows it pairs the source
// package's version, which is what the vendor's fixed-in version is stated
// for, and the binary is echoed beside it.
func (s *Server) expandProducts(products []string, sources map[string]string) expansion {
	x := expansion{
		reasons: make(map[string]string, len(products)),
		inputs:  make(map[string][]string, len(products)),
		echoes:  make(map[string][]openvex.Echo, len(products)),
	}
	seenInput := make(map[string]map[string]bool)
	seenEcho := make(map[string]map[openvex.Echo]bool)
	echo := func(base, input string, e openvex.Echo) {
		if seenInput[base] == nil {
			seenInput[base] = make(map[string]bool)
			seenEcho[base] = make(map[openvex.Echo]bool)
		}
		if !seenInput[base][input] {
			seenInput[base][input] = true
			x.inputs[base] = append(x.inputs[base], input)
		}
		if !seenEcho[base][e] {
			seenEcho[base][e] = true
			x.echoes[base] = append(x.echoes[base], e)
		}
	}

	for _, p := range products {
		inputBase := echoBase(p)
		version := csaf.MatchVersion(p)
		e := versionedEcho(p, inputBase, version)
		stream := csaf.RHELStream(p)
		for _, cand := range s.resolver.Expand(p) {
			x.streams = append(x.streams, db.BaseStream{Base: cand.ID, Stream: stream})
			x.exact = append(x.exact, db.BaseVersion{Base: cand.ID, Version: version})
			x.boundary = append(x.boundary, db.BaseVersion{Base: cand.ID, Version: version})
			if r, exists := x.reasons[cand.ID]; !exists || reasonRank[cand.MatchReason] < reasonRank[r] {
				x.reasons[cand.ID] = cand.MatchReason
			}
			echo(cand.ID, inputBase, e)
		}
	}
	for _, p := range products {
		src := sources[p]
		if src == "" {
			continue
		}
		inputBase := echoBase(p)
		version := csaf.MatchVersion(src)
		e := versionedEcho(p, inputBase, version)
		stream := csaf.RHELStream(src)
		for _, cand := range s.resolver.Expand(src) {
			x.streams = append(x.streams, db.BaseStream{Base: cand.ID, Stream: stream})
			if _, exists := x.reasons[cand.ID]; !exists {
				x.reasons[cand.ID] = matchViaSourcePackage
				x.sourceBases = append(x.sourceBases, cand.ID)
			}
			x.boundary = append(x.boundary, db.BaseVersion{Base: cand.ID, Version: version})
			echo(cand.ID, inputBase, e)
		}
	}
	return x
}

// versionedEcho is how a boundary row is rendered for one input: the
// identifier as the caller sent it (without a subpath, which a base never
// carries) when version — the version compared — is set, else the input's
// base form, as every other row echoes it.
func versionedEcho(id, inputBase, version string) openvex.Echo {
	if version == "" {
		return openvex.Echo{ID: inputBase}
	}
	if i := strings.IndexByte(id, '#'); i >= 0 {
		id = id[:i]
	}
	return openvex.Echo{ID: id, Version: version}
}

// matchViaSourcePackage is the match_reason of a row reached through the
// source package an SBOM component was built from.
const matchViaSourcePackage = "via_source_package"

// reasonRank orders the match reasons a product's expansion can give, strongest
// first (lowest), as docs/api.md documents them. from_user_vex is not here: it
// is set over these on /v1/analyze, never ranked against them.
var reasonRank = map[string]int{"direct": 1, "via_alias": 2, "via_cpe_prefix": 3, matchViaSourcePackage: 4}

// echoBase is the caller's identifier in the base form csaf.SplitPURL gives,
// with the distro qualifier as the caller wrote it: SplitPURL decodes it for
// matching (Trivy's distro=amazon-2%20%28Karoo%29 becomes "amazon-2 (Karoo)"),
// and the decoded form echoed back is not a valid PURL. Like the base, it
// carries no subpath.
func echoBase(id string) string {
	base, _ := csaf.SplitPURL(id)
	d := strings.Index(base, "?distro=")
	if d < 0 {
		return base
	}
	if raw := purlQualifier(id, "distro"); raw != "" {
		return base[:d] + "?distro=" + raw
	}
	return base
}

type errorResponse struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(errorResponse{Error: msg})
}
