//go:build !strictonly

package server

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/stats"
)

// Every counter the server records under a literal name must be listed on the
// admin page, or it is collected and never shown.
func TestRecordedCountersAreListed(t *testing.T) {
	listed := slices.Concat(stats.Base, (&standard{}).counterNames(&config.Config{}))
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	literal := regexp.MustCompile(`stats\.Add\([^,]+, [^,]+, "([a-z_]+)"\)|return "(trace_[a-z_]+)"`)
	found := 0
	for _, f := range files {
		if filepath.Ext(f) != ".go" || regexp.MustCompile(`_test\.go$`).MatchString(f) {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range literal.FindAllStringSubmatch(string(src), -1) {
			name := m[1] + m[2]
			found++
			if !slices.Contains(listed, name) {
				t.Errorf("%s records %q, which the admin page does not list", f, name)
			}
		}
	}
	if found == 0 {
		t.Fatal("no recorded counters found; the pattern is out of date")
	}
}
