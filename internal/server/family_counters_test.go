//go:build !strictonly

package server

import (
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/puzzle"
	"github.com/Serraniel/SweetCaptcha/internal/stats"
)

// Each task family counts tasks shown, solved and failed, so that a family
// whose solve rate climbs can be spotted on the admin page.
func TestPuzzleFamilyCounters(t *testing.T) {
	s, ts := newTest(t, stdSite)
	ch, _ := stdChallenge(t, ts)
	r := submit(t, ts, ch, nil, browserHeaders...)
	ref := r["p"].(string)
	var pr puzzleRef
	if err := s.puzBox.Open(ref, &pr); err != nil {
		t.Fatal(err)
	}
	raw, _, _ := s.store.Get(t.Context(), "pz:"+pr.ID)
	first, err := puzzle.DecodeAnswer(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, next := postJSON(t, ts.URL+"/v1/answer", map[string]any{"p": ref, "values": wrongAnswer(puzzleFor(t, s, ref)), "trace": humanTrace})
	ref = next["p"].(string)
	if err := s.puzBox.Open(ref, &pr); err != nil {
		t.Fatal(err)
	}
	raw, _, _ = s.store.Get(t.Context(), "pz:"+pr.ID)
	second, _ := puzzle.DecodeAnswer(raw)
	if _, done := postJSON(t, ts.URL+"/v1/answer", map[string]any{"p": ref, "values": puzzleFor(t, s, ref), "trace": humanTrace}); done["status"] != "pass" {
		t.Fatalf("right answer: %v", done)
	}

	site := s.sites[pr.SiteKey]
	sum, err := s.stats.Summarise(t.Context(), site.Name, familyCounterNames(site), 1, 0.02)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{}
	for _, a := range []puzzle.Answer{first, second} {
		shown, _, _ := stats.FamilyCounters(a.Family)
		want[shown]++
	}
	_, _, failed := stats.FamilyCounters(first.Family)
	_, solved, _ := stats.FamilyCounters(second.Family)
	want[failed]++
	want[solved]++
	for k, v := range want {
		if sum.Counters[k] != v {
			t.Errorf("%s = %d, want %d (all: %v)", k, sum.Counters[k], v, sum.Counters)
		}
	}
}
