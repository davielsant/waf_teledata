package behavior

import (
	"strings"
	"testing"
	"time"
)

func TestMergeState(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	until := float64(now.Add(time.Minute).Unix())
	ls := func(keys map[string][2]float64) LocalState {
		return LocalState{Format: StateFormat, Time: now, Limiters: map[string]LimiterState{"rl|s|a|ip|10|10": {Capacity: 10, Rate: 1, Keys: keys}}}
	}
	reports := map[string]Report{
		"self":  {State: ls(map[string][2]float64{"k": {9, 0}}), Received: now},
		"n2":    {State: ls(map[string][2]float64{"k": {4, 0}, "b": {0, until}}), Received: now.Add(-2 * time.Second)},
		"n3":    {State: ls(map[string][2]float64{"k": {3, 0}, "gone": {1, 0}}), Received: now},
		"stale": {State: ls(map[string][2]float64{"k": {10, until}}), Received: now.Add(-StateFreshFor - time.Second)},
	}
	rs := Merge(reports, "self", now)
	got := rs.Limiters["rl|s|a|ip|10|10"]
	// n2's 4 tokens decayed by 2 s at 1/s, plus n3's 3; self and the stale node are left out.
	if got["k"][0] != 5 || got["k"][1] != 0 || got["k"][2] != float64(now.Unix()) {
		t.Errorf("k = %v, want 5 tokens, no block", got["k"])
	}
	if got["b"][1] != until {
		t.Errorf("block from n2 lost: %v", got["b"])
	}
	if got["gone"][0] != 1 {
		t.Errorf("gone = %v", got["gone"])
	}
	if len(Merge(map[string]Report{"self": reports["self"]}, "self", now).Limiters) != 0 {
		t.Error("a node gets its own figures back")
	}
}

func TestValidateState(t *testing.T) {
	ok := LocalState{Format: StateFormat, Limiters: map[string]LimiterState{"id": {Capacity: 5, Rate: 1, Keys: map[string][2]float64{"k": {5, 0}}}}}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []LocalState{
		{Format: 2},
		{Format: StateFormat, Limiters: map[string]LimiterState{"id": {Capacity: 0, Rate: 1}}},
		{Format: StateFormat, Limiters: map[string]LimiterState{"id": {Capacity: 5, Rate: 1, Keys: map[string][2]float64{"k": {6, 0}}}}},
		{Format: StateFormat, Limiters: map[string]LimiterState{"id": {Capacity: 5, Rate: 1, Keys: map[string][2]float64{strings.Repeat("k", 300): {1, 0}}}}},
	}
	for i, s := range bad {
		if s.Validate() == nil {
			t.Errorf("report %d accepted", i)
		}
	}
}
