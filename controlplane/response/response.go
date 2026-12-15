// Package response decides controlled automatic responses (Phase 7, ADR-0014). Plan is a pure
// function of the recorded attacks, the active blocks and the limits, so every limit is testable:
//   - the only automatic action is a temporary block of one address, or of a /24 (IPv4) / /48 (IPv6)
//     after enough addresses inside it were blocked; never wider (MaxPrefix, also a database CHECK);
//   - at most MaxBlocksPerHour automatic blocks; beyond that, actions wait for a person (pending);
//   - never inside a protected range (built-in, trusted proxies, allowlists, the organization's own);
//   - every block expires (BlockMinutes, at most 24 hours);
//   - mode monitor records what would be blocked, off does nothing.
package response

import (
	"fmt"
	"net/netip"
	"sort"
	"time"
)

// Modes.
const (
	ModeOff     = "off"
	ModeMonitor = "monitor"
	ModeEnforce = "enforce"
)

// Triggers.
const (
	TriggerAttackBurst = "attack-burst"
	TriggerBruteForce  = "brute-force"
	TriggerEscalation  = "escalation"
)

// States of an action.
const (
	StateMonitor = "monitor"
	StatePending = "pending"
	StateActive  = "active"
)

// Hard limits (not settings).
const (
	MaxPrefixV4     = 24
	MaxPrefixV6     = 48
	MaxBlock        = 24 * time.Hour
	BruteForceRepet = 3 // brute-force events from one address in an hour
)

// Settings are an organization's response limits.
type Settings struct {
	Mode             string         `json:"mode"`
	BlockMinutes     int            `json:"block_minutes"`
	MaxBlocksPerHour int            `json:"max_blocks_per_hour"`
	AttackEvents     int            `json:"attack_events"`
	EscalateAfter    int            `json:"escalate_after"`
	Protected        []netip.Prefix `json:"protected_ranges"`
}

// Defaults are the settings of an organization that saved none.
func Defaults() Settings {
	return Settings{Mode: ModeMonitor, BlockMinutes: 60, MaxBlocksPerHour: 20, AttackEvents: 10, EscalateAfter: 5}
}

// Validate checks settings entered by an administrator.
func (s Settings) Validate() error {
	switch {
	case s.Mode != ModeOff && s.Mode != ModeMonitor && s.Mode != ModeEnforce:
		return fmt.Errorf("mode must be off, monitor or enforce")
	case s.BlockMinutes < 1 || s.BlockMinutes > 1440:
		return fmt.Errorf("block_minutes must be 1-1440")
	case s.MaxBlocksPerHour < 1 || s.MaxBlocksPerHour > 1000:
		return fmt.Errorf("max_blocks_per_hour must be 1-1000")
	case s.AttackEvents < 2 || s.AttackEvents > 10000:
		return fmt.Errorf("attack_events must be 2-10000")
	case s.EscalateAfter < 2 || s.EscalateAfter > 256:
		return fmt.Errorf("escalate_after must be 2-256")
	case len(s.Protected) > 200:
		return fmt.Errorf("at most 200 protected ranges")
	}
	return nil
}

// CheckPrefix refuses anything wider than the automatic limit.
func CheckPrefix(p netip.Prefix) error {
	if !p.IsValid() {
		return fmt.Errorf("invalid prefix")
	}
	if (p.Addr().Is4() && p.Bits() < MaxPrefixV4) || (p.Addr().Is6() && p.Bits() < MaxPrefixV6) {
		return fmt.Errorf("%s is wider than /%d (IPv4) or /%d (IPv6): never blocked automatically", p, MaxPrefixV4, MaxPrefixV6)
	}
	return nil
}

// Input is what Plan decides from.
type Input struct {
	Settings Settings
	Now      time.Time
	// Attack events per address in the last 10 minutes, brute-force events per address in the last hour.
	Attacks, BruteForce map[netip.Addr]int
	// Active blocks (automatic or not) the plan must not repeat.
	Active []netip.Prefix
	// ActiveAuto are the active automatic blocks (escalation counts them).
	ActiveAuto []netip.Prefix
	// Allowed ranges: protected, trusted proxies, allowlists. Never blocked, and a prefix that
	// overlaps one is never blocked either.
	Allowed []netip.Prefix
	// Recent are prefixes with a recent monitor or pending action (not proposed twice).
	Recent []netip.Prefix
	// AutoLastHour counts automatic blocks enforced in the last hour.
	AutoLastHour int
}

// Decision is one action to record.
type Decision struct {
	Trigger  string
	Prefix   netip.Prefix
	State    string
	Reason   string
	Expires  time.Time
	Evidence map[string]any
}

func host(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen())
}

func covered(p netip.Prefix, list []netip.Prefix) bool {
	for _, q := range list {
		if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func overlaps(p netip.Prefix, list []netip.Prefix) bool {
	for _, q := range list {
		if q.Overlaps(p) {
			return true
		}
	}
	return false
}

// Escalation prefix of an address: its /24 or /48.
func escalation(a netip.Addr) netip.Prefix {
	if a.Is4() {
		p, _ := a.Prefix(MaxPrefixV4)
		return p
	}
	p, _ := a.Prefix(MaxPrefixV6)
	return p
}

type candidate struct {
	trigger string
	prefix  netip.Prefix
	count   int
	reason  string
	members []string
}

// Plan returns the actions to record, in a deterministic order.
func Plan(in Input) []Decision {
	s := in.Settings
	if s.Mode == ModeOff {
		return nil
	}
	allowed := append(append([]netip.Prefix{}, in.Allowed...), s.Protected...)
	var cands []candidate
	add := func(c candidate) {
		if CheckPrefix(c.prefix) != nil || covered(c.prefix, in.Active) || covered(c.prefix, in.Recent) || overlaps(c.prefix, allowed) {
			return
		}
		cands = append(cands, c)
	}
	seen := map[netip.Prefix]bool{}
	for a, n := range in.Attacks {
		if n >= s.AttackEvents {
			p := host(a)
			seen[p] = true
			add(candidate{trigger: TriggerAttackBurst, prefix: p, count: n, reason: fmt.Sprintf("%d attack events in 10 minutes (limit %d)", n, s.AttackEvents)})
		}
	}
	for a, n := range in.BruteForce {
		if p := host(a); n >= BruteForceRepet && !seen[p] {
			add(candidate{trigger: TriggerBruteForce, prefix: p, count: n, reason: fmt.Sprintf("%d brute-force lockouts in an hour", n)})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].count != cands[j].count {
			return cands[i].count > cands[j].count
		}
		return cands[i].prefix.Addr().Less(cands[j].prefix.Addr())
	})
	expires := in.Now.Add(min(time.Duration(s.BlockMinutes)*time.Minute, MaxBlock))
	budget := s.MaxBlocksPerHour - in.AutoLastHour
	var out []Decision
	decide := func(c candidate) {
		d := Decision{Trigger: c.trigger, Prefix: c.prefix, Reason: c.reason, Expires: expires,
			Evidence: map[string]any{"events": c.count}}
		if len(c.members) > 0 {
			d.Evidence["blocked_addresses"] = c.members
		}
		switch {
		case s.Mode == ModeMonitor:
			d.State = StateMonitor
		case budget > 0:
			d.State = StateActive
			budget--
		default:
			d.State = StatePending
			d.Reason += fmt.Sprintf("; over the limit of %d automatic blocks per hour: waits for approval", s.MaxBlocksPerHour)
		}
		out = append(out, d)
	}
	for _, c := range cands {
		decide(c)
	}
	// Escalation: enough blocked addresses inside one /24 (/48) block that prefix, never wider.
	groups := map[netip.Prefix][]string{}
	members := append([]netip.Prefix{}, in.ActiveAuto...)
	for _, d := range out {
		if d.State == StateActive || (s.Mode == ModeMonitor && d.State == StateMonitor) {
			members = append(members, d.Prefix)
		}
	}
	for _, p := range members {
		if p.Bits() != p.Addr().BitLen() {
			continue // only single addresses count
		}
		e := escalation(p.Addr())
		groups[e] = append(groups[e], p.Addr().String())
	}
	var esc []candidate
	for e, ms := range groups {
		if len(ms) >= s.EscalateAfter {
			sort.Strings(ms)
			if CheckPrefix(e) != nil || covered(e, in.Active) || covered(e, in.Recent) || overlaps(e, allowed) {
				continue
			}
			esc = append(esc, candidate{trigger: TriggerEscalation, prefix: e, count: len(ms), members: ms,
				reason: fmt.Sprintf("%d addresses in %s blocked automatically (limit %d)", len(ms), e, s.EscalateAfter)})
		}
	}
	sort.Slice(esc, func(i, j int) bool { return esc[i].prefix.Addr().Less(esc[j].prefix.Addr()) })
	for _, c := range esc {
		decide(c)
	}
	return out
}
