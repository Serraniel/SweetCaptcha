//go:build !strictonly

package risk

import (
	"encoding/json"
	"math"
	"net/http"
	"testing"
)

// The signal document and headers come from the client. Any of them must give
// a finite score and known rule IDs, never a panic.
func FuzzEvaluate(f *testing.F) {
	f.Add(`{"v":1,"secure":true,"uach":{"brand":"chrome","cm":150,"mobile":false,"platform":"Linux"},"device":{"gpu":"software","langs":2},"beh":{"clicks":3}}`, chromeUA, `"Chromium";v="150"`, int64(800))
	f.Add(`{"v":1,"engine":{"family":"spidermonkey"},"worker":{},"iframe":{}}`, "Mozilla/5.0 (Windows NT 10.0) Gecko/20100101 Firefox/140.0", "", int64(0))
	f.Add(`{}`, "", "", int64(-1))
	known := map[string]bool{}
	for _, r := range Rules {
		known[r.ID] = true
	}
	f.Fuzz(func(t *testing.T, doc, ua, chua string, elapsed int64) {
		var s Signals
		var sp *Signals
		if json.Unmarshal([]byte(doc), &s) == nil {
			sp = &s
		}
		h := http.Header{}
		h.Set("User-Agent", ua)
		h.Set("Sec-CH-UA", chua)
		res := Evaluate(Input{Signals: sp, Nonce: "n", Header: h, ElapsedMS: elapsed, ExpectedHash: 1e6, BrowserScript: true})
		if math.IsNaN(res.LogOdds) || math.IsInf(res.LogOdds, 0) {
			t.Fatalf("score %v", res.LogOdds)
		}
		for _, id := range res.Hits {
			if !known[id] {
				t.Fatalf("unknown rule %q", id)
			}
		}
	})
}
