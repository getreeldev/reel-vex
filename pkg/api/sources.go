package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
)

// Source is one feed the hub reads, as /v1/sources lists it. The config gives
// what the feed is; the database gives its URL and dates, which are absent
// until its first sync.
type Source struct {
	ID     string `json:"id"`
	Vendor string `json:"vendor"`
	Name   string `json:"name"`
	Format string `json:"format"`
	URL    string `json:"url,omitempty"`
	// LastUpdated is how recent the vendor's data is.
	LastUpdated string `json:"last_updated,omitempty"`
	// LastSynced is when the hub last held everything the feed had.
	LastSynced string `json:"last_synced,omitempty"`
}

type sourcesResponse struct {
	Sources []Source `json:"sources"`
}

// SetSources sets the feeds /v1/sources lists, in that order.
func (s *Server) SetSources(sources []Source) {
	s.sources = sources
}

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	states, err := s.db.AdapterStates()
	if err != nil {
		slog.Error("sources failed", "error", err)
		writeError(w, http.StatusInternalServerError, "sources failed")
		return
	}
	// The list is the config's, so a feed taken out of it is not listed on the
	// strength of the state it left behind.
	resp := sourcesResponse{Sources: make([]Source, 0, len(s.sources))}
	for _, src := range s.sources {
		st := states[src.ID]
		src.URL, src.LastUpdated, src.LastSynced = st.FeedURL, st.Watermark, st.InSyncAt
		resp.Sources = append(resp.Sources, src)
	}
	setCacheControl(w, cacheStats)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}
