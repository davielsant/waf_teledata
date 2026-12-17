package api

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// L-018 / L-050: the platform sets an organization's share of the node; it reaches that
// organization's sites only, at its next publication. Inspection load is reported per site.
func TestOrganizationInspectionShareAndLoad(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.ensureOrgB()
	a, _ := e.user(orgA, "admin")
	b, _ := e.user(orgB, "admin")
	platform, _ := e.user(orgA, "platform")
	siteA, siteB := e.prefix+"-la", e.prefix+"-lb"
	for c, n := range map[*client]string{a: siteA, b: siteB} {
		if st, x, _ := c.do("POST", "/api/sites", site(n, n+".lab.test"), nil); st != 200 {
			t.Fatalf("site %s: %d %v", n, st, x)
		}
	}
	path := "/api/platform/orgs/" + orgB + "/limits"
	if st, _, _ := b.do("PUT", path, map[string]any{"max_inspections": 8, "reason": "own share"}, nil); st != 403 {
		t.Fatalf("an organization set its own share: %d", st)
	}
	for _, bad := range []any{0, 5000, "x"} {
		if st, _, _ := platform.do("PUT", path, map[string]any{"max_inspections": bad, "reason": "bad value"}, nil); st != 400 {
			t.Errorf("max_inspections %v accepted: %d", bad, st)
		}
	}
	if st, x, _ := platform.do("PUT", path, map[string]any{"max_inspections": 8, "reason": "standard plan"}, nil); st != 200 {
		t.Fatalf("set share: %d %v", st, x)
	}
	t.Cleanup(func() {
		platform.do("PUT", path, map[string]any{"max_inspections": nil, "reason": "test cleanup"}, nil)
	})
	e.advance(time.Second)
	v := b.publish(t)
	var cfg struct {
		Sites []struct {
			Name          string `json:"name"`
			OrgMaxInspect int    `json:"org_max_inspect"`
		} `json:"sites"`
	}
	if err := json.Unmarshal([]byte(e.bundleFile(v, "sites.json")), &cfg); err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	for _, s := range cfg.Sites {
		found[s.Name] = s.OrgMaxInspect
	}
	if found[siteB] != 8 || found[siteA] != 0 {
		t.Fatalf("organization share rendered %v", found)
	}
	if !strings.Contains(e.bundleFile(v, "Caddyfile"), "org_max_concurrent 8") {
		t.Fatal("org_max_concurrent missing from the Caddyfile")
	}
	_, orgs, _ := platform.do("GET", "/api/platform/orgs", nil, nil)
	if !strings.Contains(raw(orgs), `"max_inspections":8`) {
		t.Errorf("platform list lacks the share: %s", raw(orgs))
	}

	// Load figures: A sees its own refusals and peak; B never sees A's.
	e.asOrg(orgA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO usage_records (record_id, org_id, site_name, ts, requests, refused_site, refused_node, wait_ms, peak_inflight, inspect_limit)
			VALUES ($1,$2,$3,now(),100,7,2,500,16,16)`, fmt.Sprintf("%024x", time.Now().UnixNano()), orgA, siteA)
		return err
	})
	_, ua, _ := a.do("GET", "/api/usage?days=1", nil, nil)
	var u struct {
		Usage []struct {
			Site         string  `json:"site"`
			RefusedSite  int64   `json:"refused_site"`
			RefusedNode  int64   `json:"refused_node"`
			MeanWaitMs   float64 `json:"mean_wait_ms"`
			PeakInflight int64   `json:"peak_inflight"`
			InspectLimit int64   `json:"inspect_limit"`
			Dropped      int64   `json:"events_dropped"`
		} `json:"usage"`
	}
	_ = json.Unmarshal([]byte(raw(ua)), &u)
	ok := false
	for _, r := range u.Usage {
		if r.Site == siteA && r.RefusedSite == 7 && r.RefusedNode == 2 && r.MeanWaitMs == 5 && r.PeakInflight == 16 && r.InspectLimit == 16 {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("usage load figures: %s", raw(ua))
	}
	_, ov, _ := a.do("GET", "/api/overview", nil, nil)
	if !strings.Contains(raw(ov), `"load_alerts":[{"site":"`+siteA+`","refused":9,"peak_inflight":16,"inspect_limit":16,"events_dropped":0,"spool_pct":0}`) {
		t.Fatalf("overview saturation alert: %s", raw(ov))
	}
	if _, ob, _ := b.do("GET", "/api/overview", nil, nil); strings.Contains(raw(ob), siteA) {
		t.Fatal("B sees A's saturation")
	}
	if _, ub, _ := b.do("GET", "/api/usage?days=1", nil, nil); strings.Contains(raw(ub), siteA) {
		t.Fatal("B sees A's load")
	}
	_, pu, _ := platform.do("GET", "/api/platform/usage?days=1", nil, nil)
	if !strings.Contains(raw(pu), `"refused":`) {
		t.Fatalf("platform usage lacks refusals: %s", raw(pu))
	}
}
