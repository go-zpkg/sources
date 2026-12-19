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
}

// The client below is the one HTTPGetter builds (httpClient), only with the
// test server's transport: the timeout and the redirect policy are tested as
// wired, not as a copy.
func TestHTTPGetterWiring(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/x", http.StatusFound)
	})
	release := make(chan struct{})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	defer close(release)

	c := httpClient(200*time.Millisecond, srv.Client().Transport)
	if _, err := httpGetter(c)(srv.URL + "/loop"); err == nil || !strings.Contains(err.Error(), "too many redirects") {
		t.Fatalf("loop: %v", err)
	}
	if _, err := httpGetter(c)(srv.URL + "/plain"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("redirect to http: %v", err)
	}
	start := time.Now()
	if _, err := httpGetter(c)(srv.URL + "/slow"); err == nil || !strings.Contains(err.Error(), "deadline") && !strings.Contains(err.Error(), "Timeout") {
		t.Fatalf("slow: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the timeout did not apply: %v", d)
	}
}

func TestFetchSourceUsesMirrorsForBoth(t *testing.T) {
	s := Source{Name: "p", Version: "1", URL: "https://a/p-1.tar.xz", SHA256: sum([]byte("arch")),
		SigURL: "https://a/p-1.tar.xz.sig", SigSHA256: sum([]byte("sig")), Mirrors: []string{"https://m/"}}
	// the upstream is down: both files must come from the mirror
	m := map[string]string{"https://m/p-1.tar.xz": "arch", "https://m/p-1.tar.xz.sig": "sig"}
	f, err := FetchSource(mapGetter(m), s)
	if err != nil || string(f.Archive) != "arch" || string(f.Sig) != "sig" {
		t.Fatalf("got %+v, %v", f, err)
	}
	// and with only the archive on the mirror, the signature is what fails
	delete(m, "https://m/p-1.tar.xz.sig")
	if _, err := FetchSource(mapGetter(m), s); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("got %v", err)
	}
}

func TestFetchSourceBounds(t *testing.T) {
	type call struct {
		urls []string
		max  int64
	}
	var calls []call
	old := fetchFn
	fetchFn = func(_ Getter, urls []string, _ string, max int64) ([]byte, error) {
		calls = append(calls, call{urls, max})
		return nil, errors.New("stop")
	}
	defer func() { fetchFn = old }()
	s := Source{Name: "p", Version: "1", URL: "https://a/p-1.tar.xz", SigURL: "https://a/p-1.tar.xz.sig"}
	FetchSource(nil, s)
	// the archive is bounded at 512 MiB; the signature is fetched only after it
	if len(calls) != 1 || calls[0].max != 512<<20 {
		t.Fatalf("archive call: %+v", calls)
	}
	fetchFn = func(_ Getter, urls []string, _ string, max int64) ([]byte, error) {
		calls = append(calls, call{urls, max})
		return []byte("ok"), nil
	}
	calls = nil
	FetchSource(nil, s)
	if len(calls) != 2 || calls[0].max != 512<<20 || calls[1].max != 64<<10 {
		t.Fatalf("calls: %+v", calls)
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
