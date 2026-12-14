//go:build ruleprof

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/corazawaf/coraza/v3"
)

const ruleProfAvailable = true

func resetRuleProfile() { coraza.RuleProfileSnapshot(true) }

type ruleCost struct {
	Rule       string  `json:"rule"`
	TotalUsTx  float64 `json:"total_us_per_tx"`
	OperUsTx   float64 `json:"operator_us_per_tx"`
	ShareOfAll float64 `json:"share"`
}

// dumpRuleProfile writes per-rule microseconds per transaction, most expensive first.
func dumpRuleProfile(path string, n int) error {
	total, op := coraza.RuleProfileSnapshot(true)
	var all float64
	costs := make([]ruleCost, 0, len(total))
	for k, v := range total {
		us := float64(v.Microseconds()) / float64(n)
		all += us
		costs = append(costs, ruleCost{Rule: k, TotalUsTx: us, OperUsTx: float64(op[k].Microseconds()) / float64(n)})
	}
	sort.Slice(costs, func(i, j int) bool { return costs[i].TotalUsTx > costs[j].TotalUsTx })
	for i := range costs {
		costs[i].ShareOfAll = costs[i].TotalUsTx / all
	}
	b, err := json.MarshalIndent(costs, "", " ")
	if err != nil {
		return fmt.Errorf("marshal rule profile: %w", err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return fmt.Errorf("write rule profile: %w", err)
	}
	return nil
}
