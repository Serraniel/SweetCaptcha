//go:build !strictonly

package server

import (
	"encoding/json"
	"testing"
)

// Answer traces come from the client. Any JSON must give a verdict, not a panic.
func FuzzTraceProblem(f *testing.F) {
	f.Add(`[{"t":0,"k":"mouse","ok":true,"m":12,"c":false},{"t":900,"k":"mouse","ok":true,"m":30,"c":false}]`)
	f.Add(`[{"t":-1,"k":"touch","ok":true}]`)
	f.Add(`[]`)
	f.Fuzz(func(t *testing.T, raw string) {
		var steps []traceStep
		if json.Unmarshal([]byte(raw), &steps) != nil {
			return
		}
		_ = traceProblem(steps)
	})
}
