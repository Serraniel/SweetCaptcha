//go:build !strictonly

package server

import "testing"

// humanTrace is what a person with a mouse produces: several moves before each
// click, off-centre clicks, a few hundred milliseconds apart.
var humanTrace = []traceStep{
	{T: 1400, Kind: "mouse", Trusted: true, Moves: 23},
	{T: 2210, Kind: "mouse", Trusted: true, Moves: 9, Centred: true},
	{T: 3050, Kind: "mouse", Trusted: true, Moves: 14},
}

func TestTraceProblem(t *testing.T) {
	key := []traceStep{{T: 2000, Kind: "key", Trusted: true}, {T: 2600, Kind: "key", Trusted: true}, {T: 3100, Kind: "key", Trusted: true}, {T: 3900, Kind: "key", Trusted: true}}
	slider := []traceStep{{T: 1800, Kind: "slider", Trusted: true, Moves: 40}, {T: 2900, Kind: "mouse", Trusted: true, Moves: 12}}
	touch := []traceStep{{T: 1500, Kind: "touch", Trusted: true}, {T: 2300, Kind: "touch", Trusted: true}, {T: 3000, Kind: "touch", Trusted: true}}
	mixed := []traceStep{{T: 1500, Kind: "mouse", Trusted: true, Moves: 1}, {T: 2300, Kind: "mouse", Trusted: true, Moves: 8}}
	cases := []struct {
		name  string
		steps []traceStep
		want  string
	}{
		{"person with a mouse", humanTrace, ""},
		{"keyboard only", key, ""},
		{"slider then submit", slider, ""},
		{"touch taps without moves", touch, ""},
		{"one direct click among normal ones", mixed, ""},
		{"no trace", nil, "trace_missing"},
		{"too long", make([]traceStep, 65), "trace_missing"},
		{"script click", []traceStep{{T: 2000, Kind: "mouse", Trusted: false, Moves: 5}}, "trace_untrusted"},
		{"every click teleports", []traceStep{{T: 1500, Kind: "mouse", Trusted: true, Moves: 1}, {T: 2600, Kind: "mouse", Trusted: true}}, "trace_teleport"},
		{"every click centred", []traceStep{{T: 1500, Kind: "mouse", Trusted: true, Moves: 5, Centred: true}, {T: 2600, Kind: "touch", Trusted: true, Centred: true}, {T: 3600, Kind: "mouse", Trusted: true, Moves: 7, Centred: true}}, "trace_centred"},
		{"machine pace", []traceStep{{T: 1300, Kind: "key", Trusted: true}, {T: 1320, Kind: "key", Trusted: true}, {T: 1350, Kind: "key", Trusted: true}, {T: 1370, Kind: "key", Trusted: true}}, "trace_rapid"},
	}
	for _, c := range cases {
		if got := traceProblem(c.steps); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestRightAnswerWithImplausibleInputFails(t *testing.T) {
	s, ts := newTest(t, stdSite)
	for _, trace := range []any{nil, []traceStep{{T: 1500, Kind: "mouse", Trusted: true}, {T: 2500, Kind: "mouse", Trusted: true, Moves: 1}}} {
		ch, _ := stdChallenge(t, ts)
		r := submit(t, ts, ch, nil, browserHeaders...)
		if r["status"] != "puzzle" {
			t.Fatalf("%v", r)
		}
		ref := r["p"].(string)
		_, out := postJSON(t, ts.URL+"/v1/answer", map[string]any{"p": ref, "values": puzzleFor(t, s, ref), "trace": trace})
		if out["status"] == "pass" {
			t.Errorf("trace %v: right answer passed", trace)
		}
	}
}
