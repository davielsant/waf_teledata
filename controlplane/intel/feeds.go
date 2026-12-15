// Package intel is the control-plane side of threat intelligence (ADR-0011): feed parsing and
// fetching (intel-worker), and the snapshot builder that decides what blocks (API).
package intel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
)

// Limits on what one feed may contain.
const (
	MaxFeedBytes   = 32 << 20
	MaxFeedEntries = 200000
	MinBitsV4      = 8  // a feed may not list anything wider than a /8
	MinBitsV6      = 16 // or a /16 in IPv6
)

// Formats.
const (
	FormatSpamhausDROP = "spamhaus-drop-json" // NDJSON: {"cidr":"1.2.3.0/24","sblid":...} + a metadata line
	FormatIPList       = "ip-list"            // one address or prefix per line; # and ; start comments
	FormatPrefixesJSON = "prefixes-json"      // {"prefixes":[{"ipv4Prefix":...},{"ipv6Prefix":...}]} (crawler ranges)
)

// ParseFeed returns the canonical prefixes of a feed body. An empty result is an error: a feed that
// suddenly lists nothing is treated as a failed fetch, so it cannot silently drop every entry.
func ParseFeed(format string, body []byte) ([]netip.Prefix, error) {
	if len(body) > MaxFeedBytes {
		return nil, fmt.Errorf("feed larger than %d bytes", MaxFeedBytes)
	}
	var raw []string
	switch format {
	case FormatSpamhausDROP:
		sc := bufio.NewScanner(bytes.NewReader(body))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var rec struct {
				CIDR string `json:"cidr"`
				Type string `json:"type"`
			}
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				return nil, fmt.Errorf("drop line: %w", err)
			}
			if rec.Type == "metadata" {
				continue
			}
			raw = append(raw, rec.CIDR)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	case FormatIPList:
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			line := sc.Text()
			if i := strings.IndexAny(line, "#;"); i >= 0 {
				line = line[:i]
			}
			if line = strings.TrimSpace(line); line != "" {
				raw = append(raw, strings.Fields(line)[0])
			}
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	case FormatPrefixesJSON:
		var doc struct {
			Prefixes []struct {
				V4 string `json:"ipv4Prefix"`
				V6 string `json:"ipv6Prefix"`
			} `json:"prefixes"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return nil, fmt.Errorf("prefixes json: %w", err)
		}
		for _, p := range doc.Prefixes {
			if p.V4 != "" {
				raw = append(raw, p.V4)
			}
			if p.V6 != "" {
				raw = append(raw, p.V6)
			}
		}
	default:
		return nil, fmt.Errorf("unknown feed format %q", format)
	}
	if len(raw) > MaxFeedEntries {
		return nil, fmt.Errorf("feed has %d entries, more than %d", len(raw), MaxFeedEntries)
	}
	seen := make(map[netip.Prefix]bool, len(raw))
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("feed lists no addresses")
	}
	return out, nil
}

// ParsePrefix accepts an address or a prefix, returns it canonical (host bits cleared) and refuses
// prefixes wider than MinBitsV4 / MinBitsV6.
func ParsePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return p, fmt.Errorf("invalid prefix %q", s)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, fmt.Errorf("invalid address %q", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.Addr().Zone() != "" || !p.IsValid() {
		return p, fmt.Errorf("invalid prefix %q", s)
	}
	if (p.Addr().Is4() && p.Bits() < MinBitsV4) || (p.Addr().Is6() && p.Bits() < MinBitsV6) {
		return p, fmt.Errorf("prefix %s is too wide", s)
	}
	return p.Masked(), nil
}
