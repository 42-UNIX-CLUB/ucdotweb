package web

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Review of 9236dbd: strayProxy tests the decoded path, the routes match the escaped one.
// Every spelling here is sent raw (no client-side cleaning), signed in, with the proxy header.
// None may be answered by /api/me, directly or after following the server's redirects with
// the header kept, as a browser's fetch does on the same origin.
func TestOptStrayProxySpellings(t *testing.T) {
	r := newRig(t, map[string]any{"login": "x", "status": "active", "ft_linked": true})
	c, _ := signIn(t, r)
	u, _ := url.Parse(r.app.URL)
	var cookie string
	for _, ck := range c.Jar.Cookies(u) {
		cookie += ck.Name + "=" + ck.Value + "; "
	}
	if cookie == "" {
		t.Fatal("no cookie")
	}
	raw := func(target string) (int, string, string) {
		conn, err := net.Dial("tcp", u.Host)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\nX-UCOS-Proxy: 1\r\nConnection: close\r\n\r\n", target, u.Host, cookie)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return 0, "", err.Error()
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Location"), string(b)
	}
	spellings := []string{
		"/api/me", "//api/me", "/./api/me", "/%61pi/me", "/api/%6de", "/api//me", "/api/me/", "/api/./me",
		"/proxy/../api/me", "/proxy/x/../../api/me", "/proxy/%2e%2e/api/me", "/proxy/..%2fapi/me",
		"/proxy%2f..%2fapi/me", "/proxy/..%2f..%2fapi/me", "/proxy/x/..%2f..%2f..%2fapi/me",
		"/proxy/.%2e/api/me", "/proxy/%2E%2E/api/me", "/proxy//../api/me", "/proxy/..;/api/me",
		"/%70roxy/../api/me", "/proxy/../API/me", "/proxy", "/proxy/..", "/proxy/../",
	}
	for _, sp := range spellings {
		target := sp
		for hop := 0; hop < 5; hop++ {
			code, loc, body := raw(target)
			if strings.Contains(body, `"signed_in"`) {
				t.Errorf("%s (as %s): answered by /api/me: %d %s", sp, target, code, strings.TrimSpace(body))
			}
			if code < 300 || code > 399 || loc == "" {
				t.Logf("%-34s -> %d", sp, code)
				break
			}
			t.Logf("%-34s -> %d Location %s", sp, code, loc)
			target = loc
		}
	}
}
