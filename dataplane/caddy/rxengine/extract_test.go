//go:build crsextract

package rxengine

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// TestExtractCRSPatterns writes testdata/crs-rx-patterns.txt: every @rx argument of CRS exactly as
// Coraza's parser hands it to the operator. Run with -tags crsextract and CRS_DIR set:
//
//	CRS_DIR=/crs go test -tags crsextract -run TestExtractCRSPatterns .
func TestExtractCRSPatterns(t *testing.T) {
	dir := os.Getenv("CRS_DIR")
	if dir == "" {
		t.Skip("CRS_DIR not set")
	}
	var mu sync.Mutex
	seen := map[string]bool{}
	plugins.RegisterOperator("rx", func(o plugintypes.OperatorOptions) (plugintypes.Operator, error) {
		mu.Lock()
		seen[o.Arguments] = true
		mu.Unlock()
		return newRE2RX(o)
	})
	conf := "Include " + filepath.Join(dir, "crs-setup.conf.example") + "\nInclude " + filepath.Join(dir, "rules", "*.conf") + "\n"
	if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(conf)); err != nil {
		t.Fatal(err)
	}
	var list []string
	for p := range seen {
		if strings.ContainsAny(p, "\n") {
			t.Fatalf("pattern with a newline: %q", p)
		}
		list = append(list, p)
	}
	sort.Strings(list)
	head := "# @rx patterns of OWASP CRS " + os.Getenv("CRS_VERSION") + " (Apache-2.0, https://github.com/coreruleset/coreruleset),\n" +
		"# as Coraza's parser passes them to the operator. Test data for prefilter_test.go; regenerate with extract_test.go.\n"
	if err := os.WriteFile("testdata/crs-rx-patterns.txt", []byte(head+strings.Join(list, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d patterns", len(list))
}
