package api

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Node pools (ADR-0021, L-050): an organization placed in a dedicated pool is published only to that
// pool's nodes and leaves every other node; a node downloads only its own pool's bundles.
func TestNodePools(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.ensureOrgB()
	a, _ := e.user(orgA, "admin")
	b, _ := e.user(orgB, "admin")
	platform, _ := e.user(orgA, "platform")
	pool := "dedicated-" + e.prefix
	poolPath := "/api/platform/orgs/" + orgB + "/pool"
	t.Cleanup(func() { platform.do("PUT", poolPath, map[string]any{"pool": nil, "reason": "test cleanup"}, nil) })

	siteA, siteB := e.prefix+"-pa", e.prefix+"-pb"
	if st, x, _ := a.do("POST", "/api/sites", site(siteA, siteA+".lab.test"), nil); st != 200 {
		t.Fatalf("site A: %d %v", st, x)
	}
	if st, x, _ := b.do("POST", "/api/sites", site(siteB, siteB+".lab.test"), nil); st != 200 {
		t.Fatalf("site B: %d %v", st, x)
	}
	b.publish(t)

	// Only the platform places organizations, and only on a pool that has a node.
	if st, _, _ := b.do("PUT", poolPath, map[string]any{"pool": pool, "reason": "own node please"}, nil); st != 403 {
		t.Errorf("organization placed itself: %d", st)
	}
	if st, _, _ := platform.do("PUT", poolPath, map[string]any{"pool": pool, "reason": "large customer"}, nil); st != 409 {
		t.Errorf("placed on a pool without nodes: %d", st)
	}
	for _, bad := range []map[string]any{{"pool": "Bad_Pool", "reason": "x y z"}, {"pool": pool, "reason": ""}, {"pool": "../etc", "reason": "path"}} {
		if st, _, _ := platform.do("PUT", poolPath, bad, nil); st != 400 {
			t.Errorf("invalid placement %v: %d", bad, st)
		}
	}
	if st, _, _ := platform.do("POST", "/api/platform/nodes", map[string]any{"name": e.prefix + "-bad", "pool": "../x"}, nil); st != 400 {
		t.Errorf("node with an invalid pool: %d", st)
	}

	enrol := func(name, p string) (string, string) {
		t.Helper()
		body := map[string]any{"name": name}
		if p != "" {
			body["pool"] = p
		}
		st, n, _ := platform.do("POST", "/api/platform/nodes", body, nil)
		if st != 200 {
			t.Fatalf("enrol %s: %d %v", name, st, n)
		}
		id := n["id"].(string)
		t.Cleanup(func() { platform.do("POST", "/api/platform/nodes/"+id+"/disable", nil, nil) })
		return id, n["token"].(string)
	}
	_, sharedTok := enrol(e.prefix+"-shared", "")
	dedID, dedTok := enrol(e.prefix+"-ded", pool)

	if st, x, _ := platform.do("PUT", poolPath, map[string]any{"pool": pool, "reason": "large customer"}, nil); st != 200 || x["publish_required"] != true {
		t.Fatalf("place B: %d %v", st, x)
	}
	e.advance(time.Second)
	v := a.publish(t)

	// The local (shared) bundle has A's site, not B's; the dedicated pool's bundle the reverse.
	if local := e.bundleFile(v, "sites.json"); !strings.Contains(local, siteA) || strings.Contains(local, siteB) {
		t.Errorf("shared bundle: A %v, B %v", strings.Contains(local, siteA), strings.Contains(local, siteB))
	}
	sharedSites := e.nodeBundleSites(sharedTok, v)
	dedSites := e.nodeBundleSites(dedTok, v)
	if !strings.Contains(sharedSites, siteA) || strings.Contains(sharedSites, siteB) {
		t.Errorf("shared node's bundle: %s", sharedSites)
	}
	if !strings.Contains(dedSites, siteB) || strings.Contains(dedSites, siteA) {
		t.Errorf("dedicated node's bundle: %s", dedSites)
	}
	if got := e.nodeSync(dedTok); got != v {
		t.Errorf("dedicated node syncs %q, want %q", got, v)
	}
	var pools string
	e.asOrg(orgA, func(tx pgx.Tx) error {
		// Test environments share a clock, so another test may have published the same version.
		return tx.QueryRow(ctx, `SELECT pools::text FROM bundle_publications WHERE version = $1 ORDER BY id DESC LIMIT 1`, v).Scan(&pools)
	})
	var counts map[string]int // organization B may have sites from other tests
	if json.Unmarshal([]byte(pools), &counts) != nil || counts[pool] < 1 || counts["shared"] < 1 {
		t.Errorf("publication pools: %s", pools)
	}

	// The last node of a pool with organizations cannot leave it.
	if st, _, _ := platform.do("PUT", "/api/platform/nodes/"+dedID+"/pool", map[string]any{"pool": "shared", "reason": "rebalance"}, nil); st != 409 {
		t.Errorf("last node left a pool in use: %d", st)
	}
	_, orgs, _ := platform.do("GET", "/api/platform/orgs", nil, nil)
	if !strings.Contains(raw(orgs), `"node_pool":"`+pool+`"`) {
		t.Errorf("platform listing lacks the pool")
	}
	_, nodes, _ := platform.do("GET", "/api/platform/nodes", nil, nil)
	if !strings.Contains(raw(nodes), `"pool":"`+pool+`"`) {
		t.Errorf("node listing lacks the pool")
	}

	// Back on the shared pool: B returns to every shared node; the dedicated node gets no sites.
	if st, _, _ := platform.do("PUT", poolPath, map[string]any{"pool": nil, "reason": "contract ended"}, nil); st != 200 {
		t.Fatalf("return B: %d", st)
	}
	e.advance(time.Second)
	v2 := a.publish(t)
	if local := e.bundleFile(v2, "sites.json"); !strings.Contains(local, siteA) || !strings.Contains(local, siteB) {
		t.Error("shared bundle lacks a site after the return")
	}
	if got := e.nodeSync(dedTok); got != v2 {
		t.Errorf("dedicated node syncs %q, want %q", got, v2)
	}
	if s := e.nodeBundleSites(dedTok, v2); strings.Contains(s, siteB) || strings.Contains(s, siteA) {
		t.Errorf("empty pool's bundle still has sites: %s", s)
	}
	// Now the node may leave its pool.
	if st, _, _ := platform.do("PUT", "/api/platform/nodes/"+dedID+"/pool", map[string]any{"pool": "shared", "reason": "rebalance"}, nil); st != 200 {
		t.Errorf("node move: %d", st)
	}

	// Audited in the provider's log and in the organization's.
	for _, org := range []string{orgA, orgB} {
		var n int
		e.asOrg(org, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'platform.org.pool' AND object_id = $1`, orgB).Scan(&n)
		})
		if n < 2 {
			t.Errorf("org %s: %d pool audit records", org, n)
		}
	}
}

func (e *env) nodeRequest(tok, path string) *http.Response {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.srv.URL+path, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp
}

func (e *env) nodeSync(tok string) string {
	e.t.Helper()
	resp := e.nodeRequest(tok, "/api/node/sync")
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out struct {
		Bundle string `json:"bundle"`
	}
	if resp.StatusCode != 200 || json.Unmarshal(b, &out) != nil {
		e.t.Fatalf("node sync: %d %s", resp.StatusCode, b)
	}
	return out.Bundle
}

// nodeBundleSites downloads a bundle as the node and returns its sites.json.
func (e *env) nodeBundleSites(tok, version string) string {
	e.t.Helper()
	resp := e.nodeRequest(tok, "/api/node/bundles/"+version)
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		e.t.Fatalf("node download %s: %d", version, resp.StatusCode)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err != nil {
			e.t.Fatalf("sites.json not in bundle %s: %v", version, err)
		}
		if strings.HasSuffix(h.Name, "sites.json") {
			b, _ := io.ReadAll(tr)
			return string(b)
		}
	}
}
