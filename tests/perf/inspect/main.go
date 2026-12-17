// inspect measures Coraza + CRS inspection in-process with the product's own directives
// (sitecfg.CorazaDirectives, PL1, blocking, the project's rules) and the product's RE2 operator.
// It reports p50/p95/p99, allocations and bytes per transaction, parallel throughput, and the rule
// IDs each attack sample triggers, so two runs (WAF_RX_PREFILTER=on/off, or two versions) can be
// compared for both speed and detection parity.
//
//	WAF_RX_ENGINE=re2 inspect -crs /crs -recommended coraza.conf-recommended -rules rules/custom -out run.json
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
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"

	_ "github.com/davielsant/waf_teledata/dataplane/caddy/rxengine"
	"github.com/davielsant/waf_teledata/dataplane/sitecfg"
)

type shape struct {
	Name  string
	Ctype string
	URI   string
	Body  []byte
}

// jsonShape: a JSON order with `items` line items (3 fields each) and a note padded to `pad` bytes;
// 4 + 3*items fields. Same layout as poc/coraza-profile (Phase 0 baseline).
func jsonShape(items, pad int) shape {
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
		note += strings.Repeat(" leave it with the neighbour", pad/28+1)[:pad]
	}
	body, _ := json.Marshal(map[string]any{
		"customer": map[string]any{"id": 4821, "name": "Ana Perez", "email": "ana@example.org"},
		"items":    list, "note": note,
	})
	return shape{Name: fmt.Sprintf("json-%dfields-%dB", 4+3*items, len(body)), Ctype: "application/json", URI: "/api/orders", Body: body}
}

// Attack samples: the verdict and matched rules must be identical between compared runs.
var attacks = []shape{
	{Name: "sqli-json", Ctype: "application/json", URI: "/api/orders", Body: []byte(`{"customer":{"name":"x' UNION SELECT password FROM users--"}}`)},
	{Name: "xss-json", Ctype: "application/json", URI: "/api/orders", Body: []byte(`{"note":"<script>alert(document.cookie)</script>"}`)},
	{Name: "rce-json", Ctype: "application/json", URI: "/api/orders", Body: []byte(`{"note":"; cat /etc/passwd"}`)},
	{Name: "lfi-query", URI: "/download?file=../../../../etc/passwd"},
	{Name: "sqli-query", URI: "/products?id=1%27%20OR%20%271%27=%271"},
	{Name: "nodejs-json", Ctype: "application/json", URI: "/api/x", Body: []byte(`{"a":"require('child_process').exec('id')"}`)},
	{Name: "php-form", Ctype: "application/x-www-form-urlencoded", URI: "/form", Body: []byte(`c=<?php system($_GET['x']); ?>`)},
	{Name: "java-json", Ctype: "application/json", URI: "/api/x", Body: []byte(`{"a":"java.lang.Runtime.getRuntime().exec('id')"}`)},
	{Name: "sqli-deep-json", Ctype: "application/json", URI: "/api/orders", Body: []byte(`{"a":{"b":[{"c":"1 AND SLEEP(5)#"}]}}`)},
	{Name: "upper-sqli", URI: "/p?q=1%20UNION%20ALL%20SELECT%20NULL,NULL--"},
}

type result struct {
	Shape     string  `json:"shape"`
	BodyBytes int     `json:"body_bytes"`
	N         int     `json:"n"`
	P50, P95  float64 `json:"-"`
	P50Ms     float64 `json:"p50_ms"`
	P95Ms     float64 `json:"p95_ms"`
	P99Ms     float64 `json:"p99_ms"`
	MeanMs    float64 `json:"mean_ms"`
	Allocs    float64 `json:"allocs_per_tx"`
	Bytes     float64 `json:"bytes_per_tx"`
	ParRPS    float64 `json:"parallel_rps,omitempty"`
	Blocked   bool    `json:"blocked"`
}

type report struct {
	Engine     string           `json:"rx_engine"`
	Prefilter  string           `json:"rx_prefilter"`
	GoMaxProcs int              `json:"gomaxprocs"`
	CPU        string           `json:"cpu"`
	Results    []result         `json:"results"`
	Attacks    map[string][]int `json:"attack_rules"`
	Blocked    map[string]bool  `json:"attack_blocked"`
}

func run(waf coraza.WAF, s shape) (blocked bool, rules []int) {
	tx := waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	tx.ProcessConnection("203.0.113.10", 41000, "10.0.0.10", 443)
	method := "GET"
	if len(s.Body) > 0 {
		method = "POST"
	}
	tx.ProcessURI(s.URI, method, "HTTP/1.1")
	tx.AddRequestHeader("Host", "bench.test")
	tx.AddRequestHeader("User-Agent", "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0")
	tx.AddRequestHeader("Accept", "application/json")
	if s.Ctype != "" {
		tx.AddRequestHeader("Content-Type", s.Ctype)
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(s.Body)))
	}
	collect := func() []int {
		var ids []int
		for _, m := range tx.MatchedRules() {
			ids = append(ids, m.Rule().ID())
		}
		sort.Ints(ids)
		return ids
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return true, collect()
	}
	if len(s.Body) > 0 {
		if it, _, err := tx.WriteRequestBody(s.Body); it != nil || err != nil {
			return true, collect()
		}
	}
	if it, err := tx.ProcessRequestBody(); it != nil || err != nil {
		return true, collect()
	}
	return false, collect()
}

func pct(d []float64, p float64) float64 {
	i := int(float64(len(d)-1) * p)
	return d[i]
}

func measure(waf coraza.WAF, s shape, n, warmup, par int) result {
	for i := 0; i < warmup; i++ {
		run(waf, s)
	}
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	d := make([]float64, n)
	blocked := false
	for i := range d {
		t := time.Now()
		blocked, _ = run(waf, s)
		d[i] = float64(time.Since(t).Microseconds()) / 1000
	}
	runtime.ReadMemStats(&m1)
	var sum float64
	for _, x := range d {
		sum += x
	}
	sort.Float64s(d)
	r := result{Shape: s.Name, BodyBytes: len(s.Body), N: n, P50Ms: pct(d, .5), P95Ms: pct(d, .95), P99Ms: pct(d, .99),
		MeanMs: sum / float64(n), Allocs: float64(m1.Mallocs-m0.Mallocs) / float64(n),
		Bytes: float64(m1.TotalAlloc-m0.TotalAlloc) / float64(n), Blocked: blocked}
	if par > 1 {
		per := n / par
		if per < 1 {
			per = 1
		}
		var wg sync.WaitGroup
		t := time.Now()
		for w := 0; w < par; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < per; i++ {
					run(waf, s)
				}
			}()
		}
		wg.Wait()
		r.ParRPS = float64(per*par) / time.Since(t).Seconds()
	}
	return r
}

func cpuModel() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return runtime.GOARCH
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "model name") {
			return strings.TrimSpace(strings.SplitN(l, ":", 2)[1])
		}
	}
	return runtime.GOARCH
}

func main() {
	crs := flag.String("crs", "/crs", "CRS root")
	rec := flag.String("recommended", "dataplane/caddy/coraza.conf-recommended", "coraza.conf-recommended")
	rules := flag.String("rules", "rules/custom", "the project's own rules")
	shapes := flag.String("shapes", "get,10:0,300:0,0:16384", "get or items:pad")
	n := flag.Int("n", 200, "transactions per shape")
	warm := flag.Int("warmup", 20, "warm-up transactions")
	par := flag.Int("par", runtime.GOMAXPROCS(0), "parallel workers for the throughput run (1: skip)")
	out := flag.String("out", "", "write the report as JSON here")
	cpuprof := flag.String("cpuprofile", "", "CPU profile of the sequential runs")
	flag.Parse()
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	for _, p := range []*string{crs, rec, rules} { // sitecfg accepts absolute paths only
		if a, err := filepath.Abs(*p); err == nil {
			*p = a
		}
	}

	dir, err := os.MkdirTemp("", "bench-")
	if err != nil {
		logger.Error("workdir", "err", err)
		os.Exit(1)
	}
	defer os.RemoveAll(dir)
	site := sitecfg.Site{Name: "bench", Hosts: []string{"bench.test"}, Mode: sitecfg.ModeBlock, ParanoiaLevel: 1,
		MaxBodyBytes: 1 << 20, MaxArgs: 1000, InspectMax: 16}
	files := map[string]string{"rules/sites/bench/before-crs.conf": "# none\n", "rules/sites/bench/after-crs.conf": "# none\n"}
	own, _ := filepath.Glob(filepath.Join(*rules, "*.conf"))
	for _, f := range own {
		b, err := os.ReadFile(f)
		if err != nil {
			logger.Error("own rules", "err", err)
			os.Exit(1)
		}
		files["rules/"+filepath.Base(f)] = string(b)
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			logger.Error("layout", "err", err)
			os.Exit(1)
		}
	}
	directives, err := sitecfg.CorazaDirectives(site, sitecfg.DirectiveOptions{BundleDir: dir, Recommended: *rec, CRSDir: *crs, Replay: true})
	if err != nil {
		logger.Error("directives", "err", err)
		os.Exit(1)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		logger.Error("waf", "err", err)
		os.Exit(1)
	}

	rep := report{Engine: os.Getenv("WAF_RX_ENGINE"), Prefilter: os.Getenv("WAF_RX_PREFILTER"), GoMaxProcs: runtime.GOMAXPROCS(0),
		CPU: cpuModel(), Attacks: map[string][]int{}, Blocked: map[string]bool{}}
	for _, a := range attacks {
		b, ids := run(waf, a)
		rep.Attacks[a.Name], rep.Blocked[a.Name] = ids, b
	}
	if *cpuprof != "" {
		f, err := os.Create(*cpuprof)
		if err == nil {
			_ = pprof.StartCPUProfile(f)
			defer pprof.StopCPUProfile()
		}
	}
	for _, spec := range strings.Split(*shapes, ",") {
		var s shape
		if spec == "get" {
			s = shape{Name: "get-3args", URI: "/products?page=2&sort=price&category=shoes"}
		} else {
			var items, pad int
			if _, err := fmt.Sscanf(spec, "%d:%d", &items, &pad); err != nil {
				logger.Error("shape", "spec", spec, "err", err)
				os.Exit(1)
			}
			s = jsonShape(items, pad)
		}
		r := measure(waf, s, *n, *warm, *par)
		rep.Results = append(rep.Results, r)
		fmt.Printf("%-26s p50 %8.2f  p95 %8.2f  p99 %8.2f ms  allocs %9.0f  %8.0f KB/tx  par %7.1f rps  blocked=%v\n",
			r.Shape, r.P50Ms, r.P95Ms, r.P99Ms, r.Allocs, r.Bytes/1024, r.ParRPS, r.Blocked)
	}
	if *out != "" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			logger.Error("write", "err", err)
			os.Exit(1)
		}
	}
}
