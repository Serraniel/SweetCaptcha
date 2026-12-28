//go:build !strictonly

package server

import (
	"testing"
	"time"
)

func advance(s *Server, d time.Duration) {
	prev := s.now
	s.now = func() time.Time { return prev().Add(d) }
}

// A visitor who needs longer than the task lifetime can ask for more time and
// keep the same task; the old reference expires as before, the task still takes
// one answer, and extensions are capped.
func TestPuzzleExtend(t *testing.T) {
	s, ts := newTest(t, stdSite)
	ch, _ := stdChallenge(t, ts)
	r := submit(t, ts, ch, nil, browserHeaders...)
	if r["status"] != "puzzle" {
		t.Fatalf("%v", r)
	}
	old := r["p"].(string)
	right := puzzleFor(t, s, old)

	advance(s, 4*time.Minute)
	_, ext := postJSON(t, ts.URL+"/v1/extend", map[string]any{"p": old})
	if ext["status"] != "ok" || ext["p"] == "" {
		t.Fatalf("extend: %v", ext)
	}
	ref := ext["p"].(string)

	// Past the original lifetime, only the new reference works.
	advance(s, 3*time.Minute)
	if _, a := postJSON(t, ts.URL+"/v1/answer", map[string]any{"p": old, "values": right, "trace": humanTrace}); a["status"] != "retry" {
		t.Errorf("expired reference accepted: %v", a)
	}
	_, done := postJSON(t, ts.URL+"/v1/answer", map[string]any{"p": ref, "values": right, "trace": humanTrace})
	if done["status"] != "pass" {
		t.Fatalf("answer after extend: %v", done)
	}
	if _, again := postJSON(t, ts.URL+"/v1/extend", map[string]any{"p": ref}); again["status"] != "retry" {
		t.Errorf("answered task extended: %v", again)
	}
	if _, again := postJSON(t, ts.URL+"/v1/answer", map[string]any{"p": ref, "values": right, "trace": humanTrace}); again["status"] != "retry" {
		t.Errorf("task answered twice: %v", again)
	}
}

func TestPuzzleExtendIsCapped(t *testing.T) {
	_, ts := newTest(t, stdSite)
	ch, _ := stdChallenge(t, ts)
	r := submit(t, ts, ch, nil, browserHeaders...)
	ref := r["p"].(string)
	for i := 0; i < maxExtensions; i++ {
		_, ext := postJSON(t, ts.URL+"/v1/extend", map[string]any{"p": ref})
		if ext["status"] != "ok" {
			t.Fatalf("extension %d: %v", i+1, ext)
		}
		ref = ext["p"].(string)
	}
	if _, ext := postJSON(t, ts.URL+"/v1/extend", map[string]any{"p": ref}); ext["status"] != "retry" {
		t.Errorf("extension past the cap: %v", ext)
	}
	if _, ext := postJSON(t, ts.URL+"/v1/extend", map[string]any{"p": "forged"}); ext["status"] != "retry" {
		t.Errorf("forged reference: %v", ext)
	}
}
