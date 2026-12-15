package intel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"
)

// Fetcher downloads feeds. Feed URLs are administrator input, so the client refuses non-public
// destinations (loopback, private, link-local, metadata) after DNS resolution and on every redirect
// (threat model T-ADM-4), unless AllowPrivate is set for a lab.
type Fetcher struct {
	AllowPrivate bool // lab only: feeds served from private addresses
	AllowHTTP    bool // lab only: plain-HTTP feeds
	Timeout      time.Duration
	client       *http.Client
}

// ErrDestination is returned when a feed resolves to a refused address.
var ErrDestination = errors.New("feed destination not allowed")

func (f *Fetcher) init() {
	if f.client != nil {
		return
	}
	if f.Timeout == 0 {
		f.Timeout = 60 * time.Second
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		a, err := netip.ParseAddr(host)
		if err != nil {
			return err
		}
		if !f.AllowPrivate && !Public(a) {
			return fmt.Errorf("%w: %s", ErrDestination, a)
		}
		return nil
	}}
	tr := &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, MaxIdleConns: 4, Proxy: nil}
	f.client = &http.Client{Timeout: f.Timeout, Transport: tr, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		return f.checkURL(r.URL)
	}}
}

// Public reports whether a is a globally routable unicast address.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Ranges IsGlobalUnicast/IsPrivate do not cover: shared address space, benchmarking, documentation.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("64:ff9b::/96"),
}

// CheckURL validates a feed URL before it is stored or fetched.
func (f *Fetcher) CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL")
	}
	return f.checkURL(u)
}

func (f *Fetcher) checkURL(u *url.URL) error {
	switch {
	case u.Scheme != "https" && !(f.AllowHTTP && u.Scheme == "http"):
		return fmt.Errorf("feed URL must be https")
	case u.Host == "" || u.User != nil || u.Fragment != "":
		return fmt.Errorf("invalid feed URL")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && !f.AllowPrivate && !Public(a) {
		return fmt.Errorf("%w: %s", ErrDestination, a)
	}
	return nil
}

// Get downloads a feed body (bounded by MaxFeedBytes).
func (f *Fetcher) Get(ctx context.Context, raw string) ([]byte, error) {
	f.init()
	if err := f.CheckURL(raw); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "waf-teledata-intel/1")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("feed answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxFeedBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxFeedBytes {
		return nil, fmt.Errorf("feed larger than %d bytes", MaxFeedBytes)
	}
	return body, nil
}
