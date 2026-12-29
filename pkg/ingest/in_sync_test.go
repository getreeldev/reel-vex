package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/getreeldev/reel-vex/pkg/db"
	"github.com/getreeldev/reel-vex/pkg/db/dbtest"
	"github.com/getreeldev/reel-vex/pkg/source"
)

// TestRunAdapter_InSync: a run marks its feed in sync only when nothing was
// left unread or undeleted.
func TestRunAdapter_InSync(t *testing.T) {
	working := func() db.Store { return dbtest.New() }
	failing := func() db.Store { s := newFaultStore(); s.failFinish = true; return s }
	one := emitting(st("CVE-1", 1))
	on := Options{SweepMaxFraction: 0.2}
	for _, c := range []struct {
		name  string
		store func() db.Store
		seed  int
		res   source.SyncResult
		emit  func(func(source.Statement) error) error
		opts  Options
		want  bool
	}{
		{"whole feed", working, 0, source.SyncResult{Complete: true}, one, on, true},
		{"changed documents", working, 0, source.SyncResult{RefreshedCVEs: []string{"CVE-1"}}, one, on, true},
		{"nothing changed", working, 0, source.SyncResult{}, emitting(), on, true},
		{"removal disabled", working, 0, source.SyncResult{Complete: true}, one, Options{}, true},
		{"part of the feed skipped", working, 0, source.SyncResult{}, one, on, false},
		{"part skipped, removal disabled", working, 0, source.SyncResult{}, one, Options{}, false},
		{"a document failed", working, 0, source.SyncResult{RefreshedCVEs: []string{"CVE-1"}, RetryFrom: time.Now()}, one, on, false},
		{"sweep failed", failing, 0, source.SyncResult{Complete: true}, one, on, false},
		{"sweep refused", working, 5, source.SyncResult{Complete: true}, one, on, false},
		{"withdrawal refused", working, 0, source.SyncResult{LiveCVEs: []string{}}, emitting(), on, false},
		{"cut short", working, 0, source.SyncResult{Complete: true}, emitting(st("CVE-1", 1), st("CVE-1", 2)), Options{SweepMaxFraction: 0.2, Limit: 1}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := c.store()
			for i := range c.seed {
				seed(t, s, "fake", "CVE-1", i+1)
			}
			if err := runAdapter(context.Background(), fake("fake", c.res, c.emit), s, c.opts); err != nil {
				t.Fatal(err)
			}
			states, err := s.AdapterStates()
			if err != nil {
				t.Fatal(err)
			}
			if got := states["fake"].InSyncAt != ""; got != c.want {
				t.Errorf("in sync = %v, want %v", got, c.want)
			}
		})
	}
}
