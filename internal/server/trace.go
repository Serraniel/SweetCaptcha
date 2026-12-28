//go:build !strictonly

package server

import "sort"

// traceStep is one activation inside a task, as the standard collector records
// it: when (ms since the task opened, rounded), how (mouse, touch, pen, key or
// slider), whether the browser marked the event as trusted, how many pointer
// moves came before it, and whether a click hit the target's exact centre.
type traceStep struct {
	T       int64  `json:"t"`
	Kind    string `json:"k"`
	Trusted bool   `json:"ok"`
	Moves   int    `json:"m"`
	Centred bool   `json:"c"`
}

// taskCounters are the reasons a right answer was not accepted, as counted.
var taskCounters = []string{"answer_too_fast", "puzzle_extended", "trace_missing", "trace_untrusted", "trace_teleport", "trace_centred", "trace_rapid"}

// maxTraceSteps bounds the work per answer; the collector sends at most 64.
const maxTraceSteps = 64

// Machine pace: activations this close together, on average, are not a person
// reading a task. Keyboard users who tab between choices are far slower.
const rapidMedianMs = 80

// traceProblem names why the input behind an answer is implausible, or returns
// "". Such answers count as wrong, like answers that come too fast. Keyboard
// and screen-reader activation never fails for lacking pointer data.
func traceProblem(steps []traceStep) string {
	if len(steps) == 0 || len(steps) > maxTraceSteps {
		return "trace_missing"
	}
	var mouse, teleports, pointed, centred int
	for _, s := range steps {
		if !s.Trusted {
			return "trace_untrusted"
		}
		switch s.Kind {
		case "mouse":
			mouse++
			if s.Moves <= 1 {
				teleports++
			}
			fallthrough
		case "touch", "pen":
			pointed++
			if s.Centred {
				centred++
			}
		}
	}
	// A mouse travels to each target over several moves. A driver that clicks
	// coordinates sends at most one.
	if mouse >= 2 && teleports == mouse {
		return "trace_teleport"
	}
	// People do not hit the exact centre of every target.
	if pointed >= 3 && centred == pointed {
		return "trace_centred"
	}
	if len(steps) >= 4 {
		gaps := make([]int64, 0, len(steps)-1)
		for i := 1; i < len(steps); i++ {
			gaps = append(gaps, steps[i].T-steps[i-1].T)
		}
		sort.Slice(gaps, func(i, j int) bool { return gaps[i] < gaps[j] })
		if gaps[len(gaps)/2] < rapidMedianMs {
			return "trace_rapid"
		}
	}
	return ""
}
