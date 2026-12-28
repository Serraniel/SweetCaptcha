package server

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The help and gate pages speak every widget language, and the help page quotes
// the widget's own label for the wait path.
func TestPageTextsCoverWidgetLanguages(t *testing.T) {
	src, err := os.ReadFile("../../web/src/frame/i18n.ts")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?m)^  '?([a-zA-Z-]+)'?: \{([\s\S]*?)^  \},`)
	wait := regexp.MustCompile(`waitOffer: (?:'((?:\\.|[^'])*)'|"((?:\\.|[^"])*)")`)
	seen := 0
	for _, m := range block.FindAllStringSubmatch(string(src), -1) {
		lang := m[1]
		w := wait.FindStringSubmatch(m[2])
		if w == nil {
			continue
		}
		seen++
		label := strings.ReplaceAll(w[1]+w[2], `\'`, "'")
		h, ok := helpText[lang]
		if !ok {
			t.Errorf("help page has no %s text", lang)
		} else if !strings.Contains(strings.Join(h.tips, " "), label) {
			t.Errorf("help page in %s does not quote the widget's %q", lang, label)
		}
		g, ok := gateText[lang]
		if !ok {
			t.Errorf("gate page has no %s text", lang)
		} else if g.title == "" || g.intro == "" || g.noscript == "" || g.cont == "" || g.failed == "" || g.rate == "" || g.language == "" || g.apply == "" {
			t.Errorf("gate page in %s is incomplete", lang)
		}
		if len(h.tips) != len(helpText["en"].tips) {
			t.Errorf("help page in %s has %d tips", lang, len(h.tips))
		}
	}
	if seen != len(SupportedLanguages) {
		t.Errorf("found %d widget languages, %d supported", seen, len(SupportedLanguages))
	}
}
