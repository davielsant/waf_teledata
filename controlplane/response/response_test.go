package response

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func enforce() Settings {
	s := Defaults()
	s.Mode = ModeEnforce
	return s
}

func attacks(n int, format string, count int) map[netip.Addr]int {
	m := map[netip.Addr]int{}
	for i := 0; i < n; i++ {
		m[netip.MustParseAddr(fmt.Sprintf(format, i))] = count
	}
	return m
}

func byState(ds []Decision) map[string][]Decision {
	out := map[string][]Decision{}
	for _, d := range ds {
		out[d.State] = append(out[d.State], d)
	}
	return out
}

// Response-limit tests (roadmap evidence for Phase 7).

func TestNeverWiderThanSlash24(t *testing.T) {
	s := enforce()
	s.MaxBlocksPerHour = 1000
	// 1,000 attacking addresses over four /24s, every /24 far above the escalation limit.
	in := Input{Settings: s, Now: now, Attacks: map[netip.Addr]int{}}
	for i := 0; i < 1000; i++ {
		in.Attacks[netip.AddrFrom4([4]byte{198, 18, byte(i / 250), byte(i%250 + 1)})] = 50
	}
	ds := Plan(in)
	widest := 32
	escalations := 0
	for _, d := range ds {
		widest = min(widest, d.Prefix.Bits())
		if d.Trigger == TriggerEscalation {
			escalations++
			if d.Prefix.Bits() != 24 {
				t.Fatalf("escalation to %s", d.Prefix)
			}
		}
	}
	if widest != 24 || escalations != 4 {
		t.Fatalf("widest /%d, %d escalations", widest, escalations)
	}
	// Already-blocked /24s never escalate further, whatever their number.
	var active []netip.Prefix
	for i := 0; i < 256; i++ {
		active = append(active, netip.MustParsePrefix(fmt.Sprintf("198.18.%d.0/24", i)))
	}
	if ds := Plan(Input{Settings: s, Now: now, ActiveAuto: active, Active: active}); len(ds) != 0 {
		t.Fatalf("a full /16 of /24 blocks produced %v", ds)
	}
	// IPv6: addresses escalate to their /48 at most.
	in6 := Input{Settings: s, Now: now, Attacks: attacks(6, "2001:db8:1:%x::1", 20)}
	for _, d := range Plan(in6) {
		if d.Prefix.Bits() < 48 {
			t.Fatalf("IPv6 action %s wider than /48", d.Prefix)
		}
	}
	for _, p := range []string{"198.18.0.0/23", "198.18.0.0/16", "0.0.0.0/0", "2001:db8::/47", "::/0"} {
		if CheckPrefix(netip.MustParsePrefix(p)) == nil {
			t.Errorf("CheckPrefix accepted %s", p)
		}
	}
	for _, p := range []string{"198.18.0.0/24", "198.18.0.7/32", "2001:db8:1::/48", "2001:db8::1/128"} {
		if CheckPrefix(netip.MustParsePrefix(p)) != nil {
			t.Errorf("CheckPrefix refused %s", p)
		}
	}
}

func TestHourlyCapMakesActionsPending(t *testing.T) {
	s := enforce()
	s.MaxBlocksPerHour = 20
	ds := Plan(Input{Settings: s, Now: now, Attacks: attacks(50, "203.0.%d.9", 30)}) // 50 addresses, all different /24s
	st := byState(ds)
	if len(st[StateActive]) != 20 || len(st[StatePending]) != 30 {
		t.Fatalf("active %d pending %d", len(st[StateActive]), len(st[StatePending]))
	}
	// Blocks already enforced in the last hour count against the limit.
	ds = Plan(Input{Settings: s, Now: now, Attacks: attacks(5, "203.0.%d.9", 30), AutoLastHour: 18})
	if st := byState(ds); len(st[StateActive]) != 2 || len(st[StatePending]) != 3 {
		t.Fatalf("with 18 used: %v", st)
	}
}

func TestProtectedRangesNeverBlocked(t *testing.T) {
	s := enforce()
	s.Protected = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28")}
	in := Input{Settings: s, Now: now,
		Attacks: map[netip.Addr]int{
			netip.MustParseAddr("192.0.2.5"):   99, // organization's protected range
			netip.MustParseAddr("10.0.0.220"):  99, // trusted proxy
			netip.MustParseAddr("66.249.64.1"): 99, // allowlisted crawler range
			netip.MustParseAddr("127.0.0.1"):   99, // built-in
		},
		Allowed: []netip.Prefix{netip.MustParsePrefix("10.0.0.220/32"), netip.MustParsePrefix("66.249.64.0/19"), netip.MustParsePrefix("127.0.0.0/8")},
	}
	if ds := Plan(in); len(ds) != 0 {
		t.Fatalf("protected addresses blocked: %v", ds)
	}
	// Escalation never covers a protected address: five attackers next to a protected /32.
	in = Input{Settings: s, Now: now, Attacks: map[netip.Addr]int{}}
	for i := 20; i < 25; i++ {
		in.Attacks[netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})] = 20
	}
	for _, d := range Plan(in) {
		if d.Trigger == TriggerEscalation {
			t.Fatalf("escalated over a protected range: %v", d.Prefix)
		}
	}
}

func TestModesExpiryAndRepeats(t *testing.T) {
	in := Input{Now: now, Attacks: attacks(6, "198.51.100.%d", 12)}
	in.Settings = Defaults() // monitor
	st := byState(Plan(in))
	if len(st[StateMonitor]) != 7 || len(st[StateActive]) != 0 { // 6 addresses + the /24 they would escalate to
		t.Fatalf("monitor mode: %v", st)
	}
	in.Settings.Mode = ModeOff
	if ds := Plan(in); ds != nil {
		t.Fatalf("off mode: %v", ds)
	}
	in.Settings = enforce()
	in.Settings.BlockMinutes = 1440
	for _, d := range Plan(in) {
		if d.Expires.Sub(now) > MaxBlock || d.Expires.Sub(now) <= 0 {
			t.Fatalf("expiry %v", d.Expires)
		}
	}
	// Below the event limit: nothing. Already blocked or recently proposed: not again.
	in.Attacks = map[netip.Addr]int{netip.MustParseAddr("198.51.100.1"): 9, netip.MustParseAddr("198.51.100.2"): 12, netip.MustParseAddr("198.51.100.3"): 12}
	in.Active = []netip.Prefix{netip.MustParsePrefix("198.51.100.2/32")}
	in.Recent = []netip.Prefix{netip.MustParsePrefix("198.51.100.3/32")}
	if ds := Plan(in); len(ds) != 0 {
		t.Fatalf("repeated or below the limit: %v", ds)
	}
	// Repeated brute force blocks the address too.
	in.Attacks, in.Active, in.Recent = nil, nil, nil
	in.BruteForce = map[netip.Addr]int{netip.MustParseAddr("198.51.100.9"): 3, netip.MustParseAddr("198.51.100.10"): 2}
	ds := Plan(in)
	if len(ds) != 1 || ds[0].Trigger != TriggerBruteForce || ds[0].Prefix.String() != "198.51.100.9/32" {
		t.Fatalf("brute force: %v", ds)
	}
	if err := (Settings{Mode: "auto", BlockMinutes: 1, MaxBlocksPerHour: 1, AttackEvents: 2, EscalateAfter: 2}).Validate(); err == nil {
		t.Error("invalid mode accepted")
	}
}
