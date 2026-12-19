package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// mapGetter serves a fixed map; an absent URL is an error.
func mapGetter(m map[string]string) Getter {
	return func(u string) (io.ReadCloser, error) {
		v, ok := m[u]
		if !ok {
			// a non-nil body next to the error: a caller that ignored the
			// error would read an empty archive, not crash
			return io.NopCloser(strings.NewReader("")), errors.New(u + ": not found")
		}
		return io.NopCloser(strings.NewReader(v)), nil
	}
}

func TestFetchAccepts(t *testing.T) {
	got, err := Fetch(mapGetter(map[string]string{"https://a/x": "hello"}), []string{"https://a/x"}, sum([]byte("hello")), 10)
	if err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestFetchRefuses(t *testing.T) {
	good := sum([]byte("hello"))
	cases := []struct {
		name string
		m    map[string]string
		urls []string
		sha  string
		max  int64
		want string
	}{
		{"wrong bytes", map[string]string{"https://a/x": "hellp"}, []string{"https://a/x"}, good, 10, "pinned"},
		{"oversize", map[string]string{"https://a/x": "hello"}, []string{"https://a/x"}, good, 4, "byte limit"},
		{"unreachable", map[string]string{}, []string{"https://a/x"}, good, 10, "not found"},
		{"no url", map[string]string{}, nil, good, 10, "no URL"},
	}
	for _, c := range cases {
		got, err := Fetch(mapGetter(c.m), c.urls, c.sha, c.max)
		if err == nil || got != nil {
			t.Errorf("%s: got %q, %v", c.name, got, err)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q lacks %q", c.name, err, c.want)
		}
	}
}

func TestFetchExactLimit(t *testing.T) {
	if _, err := Fetch(mapGetter(map[string]string{"https://a/x": "hello"}), []string{"https://a/x"}, sum([]byte("hello")), 5); err != nil {
		t.Fatalf("a body of exactly max bytes is allowed: %v", err)
	}
}

func TestFetchFallsBackToMirror(t *testing.T) {
	m := map[string]string{"https://a/x": "evil", "https://b/x": "hello"}
	got, err := Fetch(mapGetter(m), []string{"https://a/x", "https://b/x"}, sum([]byte("hello")), 10)
	if err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestFetchNamesEveryFailure(t *testing.T) {
	m := map[string]string{"https://a/x": "evil", "https://b/x": "worse"}
	_, err := Fetch(mapGetter(m), []string{"https://a/x", "https://b/x"}, sum([]byte("hello")), 10)
	if err == nil || !strings.Contains(err.Error(), "https://a/x") || !strings.Contains(err.Error(), "https://b/x") {
		t.Fatalf("both mirrors should be named: %v", err)
	}
}

// A getter that fails but still hands back matching bytes must not be trusted.
func TestFetchGetterErrorWins(t *testing.T) {
	get := func(string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader("hello")), errors.New("late failure")
	}
	if got, err := Fetch(get, []string{"https://a/x"}, sum([]byte("hello")), 10); err == nil || got != nil {
		t.Fatalf("got %q, %v", got, err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestFetchReadError(t *testing.T) {
	get := func(string) (io.ReadCloser, error) { return io.NopCloser(errReader{}), nil }
	if _, err := Fetch(get, []string{"https://a/x"}, "", 10); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("got %v", err)
	}
}

func TestFetchSource(t *testing.T) {
	s := Source{Name: "p", Version: "1", URL: "https://a/p-1.tar.xz", SHA256: sum([]byte("arch")),
		SigURL: "https://a/p-1.tar.xz.sig", SigSHA256: sum([]byte("sig"))}
	m := map[string]string{s.URL: "arch", s.SigURL: "sig"}
	f, err := FetchSource(mapGetter(m), s)
	if err != nil || string(f.Archive) != "arch" || string(f.Sig) != "sig" || f.Source.Name != "p" {
		t.Fatalf("got %+v, %v", f, err)
	}
	m[s.SigURL] = "forged"
	if _, err := FetchSource(mapGetter(m), s); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("forged signature: %v", err)
	}
	m[s.URL] = "forged"
	if _, err := FetchSource(mapGetter(m), s); err == nil || !strings.Contains(err.Error(), "archive") {
		t.Fatalf("forged archive: %v", err)
	}
}

func TestHTTPGetterRefusesPlainHTTP(t *testing.T) {
	if _, err := HTTPGetter(0)("http://example.com/x"); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("got %v", err)
	}
}

func TestHTTPGetter(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "body") })
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	get := httpGetter(srv.Client())

	rc, err := get(srv.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if string(b) != "body" {
		t.Fatalf("got %q", b)
	}
	if _, err := get(srv.URL + "/missing"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("404: %v", err)
	}
	// the redirect policy is the one HTTPGetter installs
	c := srv.Client()
	c.CheckRedirect = HTTPGetterRedirectPolicy()
	c.Timeout = 3 * time.Second // a missing hop limit must fail, not hang
	if _, err := httpGetter(c)(srv.URL + "/loop"); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Fatalf("loop: %v", err)
	}
}

func TestRedirectPolicy(t *testing.T) {
	p := HTTPGetterRedirectPolicy()
	httpReq, _ := http.NewRequest("GET", "http://x/y", nil)
	if err := p(httpReq, nil); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("http redirect: %v", err)
	}
	sReq, _ := http.NewRequest("GET", "https://x/y", nil)
	if err := p(sReq, make([]*http.Request, 4)); err != nil {
		t.Fatalf("4 prior hops are allowed: %v", err)
	}
	if err := p(sReq, make([]*http.Request, 5)); err == nil {
		t.Fatal("5 prior hops must be refused")
	}
}
