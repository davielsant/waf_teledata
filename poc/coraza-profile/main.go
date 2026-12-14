// Phase 0 profiling harness: runs Coraza + CRS in-process with the PoC configuration and the
// same request shapes as poc/coraza-caddy/k6/baseline.js, to find where inspection time goes.
// NOT production code. Rules are only removed inside this measurement (ablation), never in the PoC.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"time"

	wasilibs "github.com/corazawaf/coraza-wasilibs"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

type shape struct {
	name   string
	method string
	uri    string
	ctype  string
	body   []byte
}

// buildShape mirrors baseline.js: "get" or "items:pad" for the JSON POST.
func buildShape(spec string) (shape, error) {
	if spec == "get" {
		return shape{name: spec, method: "GET", uri: "/products?page=2&sort=price&category=shoes"}, nil
	}
	parts := strings.SplitN(spec, ":", 2)
	if len(parts) != 2 {
		return shape{}, fmt.Errorf("shape %q: want get or items:pad", spec)
	}
	items, err := strconv.Atoi(parts[0])
	if err != nil {
		return shape{}, fmt.Errorf("shape %q: %w", spec, err)
	}
	pad, err := strconv.Atoi(parts[1])
	if err != nil {
		return shape{}, fmt.Errorf("shape %q: %w", spec, err)
	}
	type item struct {
		Sku   string  `json:"sku"`
		Qty   int     `json:"qty"`
		Price float64 `json:"price"`
	}
	list := make([]item, items)
	for i := range list {
		list[i] = item{Sku: fmt.Sprintf("SKU-%d", 1000+i), Qty: i + 1, Price: 9.99}
	}
	note := "Please deliver after 5pm"
	if pad > 0 {
		filler := strings.Repeat(" leave it with the neighbour", (pad+27)/28)
		note += filler[:pad]
	}
	// Field order matches JSON.stringify in baseline.js (customer, items, note).
	body, err := json.Marshal(struct {
		Customer struct {
			ID    int    `json:"id"`
			Name  string `json:"name"`
			Email string `json:"email"`
		} `json:"customer"`
		Items []item `json:"items"`
		Note  string `json:"note"`
	}{
		Customer: struct {
			ID    int    `json:"id"`
			Name  string `json:"name"`
			Email string `json:"email"`
		}{4821, "Ana Perez", "ana@example.org"},
		Items: list,
		Note:  note,
	})
	if err != nil {
		return shape{}, fmt.Errorf("shape %q: %w", spec, err)
	}
	return shape{name: spec, method: "POST", uri: "/api/orders", ctype: "application/json", body: body}, nil
}

// directives reproduces the block.test site of poc/coraza-caddy/Caddyfile, with CRS rule files
// listed explicitly so single files can be left out for ablation.
func directives(confDir, crsDir string, pl int, engine string, excludeFiles map[string]bool, removeIDs []string, extra string) (string, error) {
	files, err := filepath.Glob(filepath.Join(crsDir, "rules", "*.conf"))
	if err != nil {
		return "", fmt.Errorf("glob rules: %w", err)
	}
	sort.Strings(files)
	var b strings.Builder
	fmt.Fprintf(&b, "Include %s\n", filepath.Join(confDir, "coraza.conf-recommended"))
	fmt.Fprintf(&b, "SecRuleEngine %s\nSecResponseBodyAccess Off\nSecAuditEngine Off\n", engine)
	fmt.Fprintf(&b, "SecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d\"\n", pl)
	b.WriteString("SecAction \"id:900510,phase:1,pass,t:none,nolog,setvar:tx.crs_xml_attr_inspect=1\"\n")
	b.WriteString(extra + "\n")
	fmt.Fprintf(&b, "Include %s\n", filepath.Join(crsDir, "crs-setup.conf.example"))
	for _, f := range files {
		if excludeFiles[filepath.Base(f)] {
			continue
		}
		fmt.Fprintf(&b, "Include %s\n", f)
	}
	for _, id := range removeIDs {
		fmt.Fprintf(&b, "SecRuleRemoveById %s\n", id)
	}
	return b.String(), nil
}

type result struct {
	Label       string  `json:"label"`
	Shape       string  `json:"shape"`
	BodyBytes   int     `json:"body_bytes"`
	N           int     `json:"n"`
	MeanMs      float64 `json:"mean_ms"`
	P50Ms       float64 `json:"p50_ms"`
	P95Ms       float64 `json:"p95_ms"`
	AllocsPerTx float64 `json:"allocs_per_tx"`
	BytesPerTx  float64 `json:"bytes_per_tx"`
	Interrupted int     `json:"interrupted"`
	Rules       []int   `json:"matched_rules,omitempty"`
}

func runOne(waf coraza.WAF, s shape) (interrupted bool, matched []int, err error) {
	tx := waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		if cerr := tx.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close tx: %w", cerr)
		}
	}()
	tx.ProcessConnection("172.30.36.96", 50000, "172.30.36.110", 8080)
	tx.ProcessURI(s.uri, s.method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "block.test")
	tx.AddRequestHeader("User-Agent", "k6/2.4.0 (https://k6.io/)")
	tx.AddRequestHeader("Accept-Encoding", "gzip")
	if s.ctype != "" {
		tx.AddRequestHeader("Content-Type", s.ctype)
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(s.body)))
	}
	tx.SetServerName("block.test")
	if it := tx.ProcessRequestHeaders(); it != nil {
		return true, matchedIDs(tx), nil
	}
	if len(s.body) > 0 {
		if it, _, werr := tx.WriteRequestBody(s.body); werr != nil {
			return false, nil, fmt.Errorf("write body: %w", werr)
		} else if it != nil {
			return true, matchedIDs(tx), nil
		}
	}
	it, perr := tx.ProcessRequestBody()
	if perr != nil {
		return false, nil, fmt.Errorf("process body: %w", perr)
	}
	if it != nil {
		return true, matchedIDs(tx), nil
	}
	tx.AddResponseHeader("Content-Type", "text/plain; charset=utf-8")
	if it := tx.ProcessResponseHeaders(200, "HTTP/1.1"); it != nil {
		return true, matchedIDs(tx), nil
	}
	return false, matchedIDs(tx), nil
}

func matchedIDs(tx types.Transaction) []int {
	var ids []int
	for _, m := range tx.MatchedRules() {
		ids = append(ids, m.Rule().ID())
	}
	return ids
}

func measure(label string, waf coraza.WAF, s shape, n, warmup int) (result, error) {
	var lastMatched []int
	for i := 0; i < warmup; i++ {
		if _, _, err := runOne(waf, s); err != nil {
			return result{}, err
		}
	}
	resetRuleProfile()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	durs := make([]float64, n)
	interrupted := 0
	for i := 0; i < n; i++ {
		start := time.Now()
		it, m, err := runOne(waf, s)
		durs[i] = float64(time.Since(start).Microseconds()) / 1000
		if err != nil {
			return result{}, err
		}
		if it {
			interrupted++
		}
		lastMatched = m
	}
	runtime.ReadMemStats(&after)
	sort.Float64s(durs)
	sum := 0.0
	for _, d := range durs {
		sum += d
	}
	return result{
		Label: label, Shape: s.name, BodyBytes: len(s.body), N: n,
		MeanMs: sum / float64(n), P50Ms: durs[n/2], P95Ms: durs[(n*95)/100],
		AllocsPerTx: float64(after.Mallocs-before.Mallocs) / float64(n),
		BytesPerTx:  float64(after.TotalAlloc-before.TotalAlloc) / float64(n),
		Interrupted: interrupted, Rules: lastMatched,
	}, nil
}

func main() {
	confDir := flag.String("conf", "/conf", "directory with coraza.conf-recommended")
	crsDir := flag.String("crs", "/crs", "CRS release directory")
	pl := flag.Int("pl", 1, "blocking paranoia level")
	engine := flag.String("engine", "On", "SecRuleEngine (On | DetectionOnly)")
	shapes := flag.String("shapes", "get,10:0,300:0,10:16000", "comma-separated shapes")
	n := flag.Int("n", 50, "measured transactions per shape")
	warmup := flag.Int("warmup", 5, "warm-up transactions per shape")
	cpuprofile := flag.String("cpuprofile", "", "write a CPU profile covering all measured runs")
	ablateFiles := flag.Bool("ablate-files", false, "also measure with each CRS rule file left out")
	ablateIDs := flag.String("ablate-ids", "", "comma-separated rule IDs to measure one at a time with SecRuleRemoveById")
	extra := flag.String("extra", "", "extra directives inserted before CRS (e.g. SecRxPreFilter On)")
	ruleprofDir := flag.String("ruleprof", "", "write per-rule cost JSON per shape to this directory (needs -tags ruleprof)")
	useWasilibs := flag.Bool("wasilibs", false, "replace @rx/@pm/@detectXSS with coraza-wasilibs (RE2, aho-corasick, libinjection; WASM, or native with -tags re2_cgo)")
	rxOnly := flag.Bool("rx-only", false, "with -wasilibs: replace only @rx")
	flag.Parse()
	switch {
	case *useWasilibs && *rxOnly:
		wasilibs.RegisterRX()
	case *useWasilibs:
		wasilibs.Register()
	}
	if *ruleprofDir != "" && !ruleProfAvailable {
		slog.Error("-ruleprof needs a build with -tags ruleprof -modfile=go.ruleprof.mod")
		os.Exit(2)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	var specs []shape
	for _, sp := range strings.Split(*shapes, ",") {
		s, err := buildShape(sp)
		if err != nil {
			logger.Error("bad shape", "err", err)
			os.Exit(2)
		}
		specs = append(specs, s)
	}

	build := func(exclude map[string]bool, remove []string) (coraza.WAF, error) {
		d, err := directives(*confDir, *crsDir, *pl, *engine, exclude, remove, *extra)
		if err != nil {
			return nil, err
		}
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(d))
		if err != nil {
			return nil, fmt.Errorf("new waf: %w", err)
		}
		return waf, nil
	}

	enc := json.NewEncoder(os.Stdout)
	emit := func(r result) {
		if err := enc.Encode(r); err != nil {
			logger.Error("encode", "err", err)
		}
	}

	base, err := build(nil, nil)
	if err != nil {
		logger.Error("baseline waf", "err", err)
		os.Exit(1)
	}
	if *cpuprofile != "" {
		f, err := os.Create(*cpuprofile)
		if err != nil {
			logger.Error("cpuprofile", "err", err)
			os.Exit(1)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			logger.Error("cpuprofile", "err", err)
			os.Exit(1)
		}
		defer f.Close()
		defer pprof.StopCPUProfile()
	}
	for _, s := range specs {
		r, err := measure("full", base, s, *n, *warmup)
		if err != nil {
			logger.Error("measure", "shape", s.name, "err", err)
			os.Exit(1)
		}
		emit(r)
		if *ruleprofDir != "" {
			name := strings.ReplaceAll(s.name, ":", "-")
			if err := dumpRuleProfile(filepath.Join(*ruleprofDir, fmt.Sprintf("rules-pl%d-%s.json", *pl, name)), *n); err != nil {
				logger.Error("rule profile", "err", err)
			}
		}
	}

	if *ablateFiles {
		files, _ := filepath.Glob(filepath.Join(*crsDir, "rules", "REQUEST-*.conf"))
		sort.Strings(files)
		for _, f := range files {
			name := filepath.Base(f)
			// 901 initialises variables and 949 evaluates the anomaly score: leaving them out breaks CRS.
			if strings.HasPrefix(name, "REQUEST-901") || strings.HasPrefix(name, "REQUEST-949") {
				continue
			}
			// Remove the file's rules by ID range after all includes: excluding the file itself breaks
			// SecRuleUpdateTargetById directives elsewhere that reference its rules.
			prefix := strings.TrimPrefix(name, "REQUEST-")[:3]
			waf, err := build(nil, []string{prefix + "000-" + prefix + "999"})
			if err != nil {
				logger.Error("ablate file", "file", name, "err", err)
				continue
			}
			for _, s := range specs {
				r, err := measure("without "+name, waf, s, *n, *warmup)
				if err != nil {
					logger.Error("measure", "file", name, "err", err)
					continue
				}
				emit(r)
			}
		}
	}

	if *ablateIDs != "" {
		for _, id := range strings.Split(*ablateIDs, ",") {
			waf, err := build(nil, []string{id})
			if err != nil {
				logger.Error("ablate id", "id", id, "err", err)
				continue
			}
			for _, s := range specs {
				r, err := measure("without "+id, waf, s, *n, *warmup)
				if err != nil {
					logger.Error("measure", "id", id, "err", err)
					continue
				}
				emit(r)
			}
		}
	}
}
