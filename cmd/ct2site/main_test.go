package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ct2shell/internal/publish"
)

func TestNewestFirst(t *testing.T) {
	t0 := time.Now()
	var recs []publish.Record // oldest first, as ReadMatches returns them
	for i, d := range []string{"a", "b", "c", "d"} {
		recs = append(recs, publish.Record{Domain: d, FirstSeen: t0.Add(time.Duration(i) * time.Minute)})
	}
	got := newestFirst(recs, 3)
	if len(got) != 3 || got[0].Domain != "d" || got[1].Domain != "c" || got[2].Domain != "b" {
		t.Fatalf("got %v", got)
	}
	if got := newestFirst(recs[:1], 3); len(got) != 1 || got[0].Domain != "a" {
		t.Fatalf("short input: %v", got)
	}
	if got := newestFirst(nil, 3); len(got) != 0 {
		t.Fatalf("empty input: %v", got)
	}
}

func TestRenderHealth(t *testing.T) {
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	ok := &publish.Data{GeneratedAt: now, Monitor: publish.Monitor{LastLogUpdate: now.Add(-5 * time.Second)}}
	down := &publish.Data{GeneratedAt: now, Monitor: publish.Monitor{LastLogUpdate: now.Add(-3 * time.Hour)}}
	for _, c := range []struct {
		d    *publish.Data
		want bool
	}{{ok, true}, {down, false}, {&publish.Data{GeneratedAt: now}, false}} {
		if got := healthy(c.d); got != c.want {
			t.Errorf("healthy(%v) = %v, want %v", c.d.Monitor.LastLogUpdate, got, c.want)
		}
	}
}

// The long tables are paginated by site/app.js, which finds them by
// data-paginate and the All table by id (for the filter). Keep the template
// and the script in step.
func TestPaginatedTables(t *testing.T) {
	tmpl, err := os.ReadFile(filepath.Join("..", "..", "site", "templates", "index.html.tmpl"))
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile(filepath.Join("..", "..", "site", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"fresh-table", "all-table"} {
		if !strings.Contains(string(tmpl), `<table id="`+id+`" data-paginate>`) {
			t.Errorf("template: table %s is not marked data-paginate", id)
		}
	}
	if !strings.Contains(string(js), `"all-table"`) || !strings.Contains(string(js), "table[data-paginate]") {
		t.Error("app.js no longer looks up the paginated tables")
	}
}
