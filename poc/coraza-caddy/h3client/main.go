// Command h3client sends one HTTPS request over HTTP/1.1, HTTP/2 or HTTP/3 and prints
// "<status>/h<negotiated protocol>". PoC test tool only: it skips certificate verification
// because the PoC uses Caddy's internal CA.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go/http3"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	proto := flag.String("proto", "2", "1.1 | 2 | 3")
	host := flag.String("host", "", "site host name (SNI and Host header)")
	addr := flag.String("addr", "127.0.0.1:8443", "address to connect to")
	ua := flag.String("ua", "waf-poc-client/1.0", "User-Agent")
	jsonBody := flag.String("json", "", "JSON request body (sends POST)")
	xmlBody := flag.String("xml", "", "XML request body (sends POST)")
	var query, form multi
	flag.Var(&query, "q", "query parameter key=value (repeatable)")
	flag.Var(&form, "form", "urlencoded form field key=value (repeatable, sends POST)")
	flag.Parse()

	u := url.URL{Scheme: "https", Host: *addr, Path: "/", RawQuery: encode(query)}
	method, ctype := http.MethodGet, ""
	var body io.Reader
	if *jsonBody != "" {
		method, ctype, body = http.MethodPost, "application/json", strings.NewReader(*jsonBody)
	}
	if *xmlBody != "" {
		method, ctype, body = http.MethodPost, "application/xml", strings.NewReader(*xmlBody)
	}
	if len(form) > 0 {
		method, ctype, body = http.MethodPost, "application/x-www-form-urlencoded", strings.NewReader(encode(form))
	}

	req, err := http.NewRequest(method, u.String(), body)
	if err != nil {
		fail(err)
	}
	req.Host = *host
	req.Header.Set("User-Agent", *ua)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}

	tlsConf := &tls.Config{ServerName: *host, InsecureSkipVerify: true} // lab only: internal CA
	var rt http.RoundTripper
	switch *proto {
	case "3":
		rt = &http3.Transport{TLSClientConfig: tlsConf}
	case "2", "1.1":
		p := new(http.Protocols)
		if *proto == "2" {
			p.SetHTTP2(true)
		} else {
			p.SetHTTP1(true)
		}
		rt = &http.Transport{TLSClientConfig: tlsConf, Protocols: p}
	default:
		fail(fmt.Errorf("unknown -proto %q", *proto))
	}

	resp, err := (&http.Client{Transport: rt, Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		fail(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	negotiated := fmt.Sprint(resp.ProtoMajor)
	if resp.ProtoMajor == 1 {
		negotiated = fmt.Sprintf("1.%d", resp.ProtoMinor)
	}
	fmt.Printf("%d/h%s", resp.StatusCode, negotiated)
}

func encode(kvs []string) string {
	v := url.Values{}
	for _, kv := range kvs {
		k, val, _ := strings.Cut(kv, "=")
		v.Add(k, val)
	}
	return v.Encode()
}

func fail(err error) {
	fmt.Printf("error:%v", err)
	os.Exit(1)
}
