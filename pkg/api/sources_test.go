package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/getreeldev/reel-vex/pkg/db/dbtest"
)

func getSources(t *testing.T, srv *Server) []Source {
	t.Helper()
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest("GET", "/v1/sources", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if hdr := w.Header().Get("Cache-Control"); hdr != cacheStats {
		t.Errorf("Cache-Control: got %q, want %q", hdr, cacheStats)
	}
	var resp sourcesResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Sources == nil {
		t.Fatal("sources is null, want a list")
	}
	return resp.Sources
}

// The list is the configured feeds, in order, each with its own dates. State
// left by a feed no longer configured is not listed, and a feed that has never
// synced is, without dates.
func TestHandleSources(t *testing.T) {
	database := dbtest.New()
	for _, st := range [][3]string{
		{"redhat", "https://redhat.example/vex/", "2026-12-29T14:38:00Z"},
		{"gone", "https://gone.example/", "2026-01-01T00:00:00Z"},
	} {
		if err := database.UpsertAdapterState(st[0], st[1], st[2]); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.MarkInSync("redhat"); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(database, nil)
	srv.SetSources([]Source{
		{ID: "ubuntu-vex", Vendor: "ubuntu", Name: "Ubuntu", Format: "openvex"},
		{ID: "redhat", Vendor: "redhat", Name: "Red Hat", Format: "csaf"},
	})

	got := getSources(t, srv)
	if len(got) != 2 {
		t.Fatalf("got %d sources, want 2: %+v", len(got), got)
	}
	if want := (Source{ID: "ubuntu-vex", Vendor: "ubuntu", Name: "Ubuntu", Format: "openvex"}); got[0] != want {
		t.Errorf("never synced: got %+v, want %+v", got[0], want)
	}
	if got[1].LastSynced == "" {
		t.Error("redhat has no last_synced")
	}
	got[1].LastSynced = ""
	want := Source{ID: "redhat", Vendor: "redhat", Name: "Red Hat", Format: "csaf",
		URL: "https://redhat.example/vex/", LastUpdated: "2026-12-29T14:38:00Z"}
	if got[1] != want {
		t.Errorf("synced: got %+v, want %+v", got[1], want)
	}
}

func TestHandleSources_NoneConfigured(t *testing.T) {
	if got := getSources(t, NewServer(dbtest.New(), nil)); len(got) != 0 {
		t.Errorf("got %+v, want none", got)
	}
}
