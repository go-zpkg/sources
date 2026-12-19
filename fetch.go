package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxArchiveBytes bounds one archive download; maxSigBytes one signature.
const (
	maxArchiveBytes = 512 << 20
	maxSigBytes     = 64 << 10
)

// fetchFn is a seam: a test reads the bounds FetchSource passes without
// downloading 512 MiB.
var fetchFn = Fetch

// Getter opens one URL. It is a seam so tests never touch the network.
type Getter func(url string) (io.ReadCloser, error)

// HTTPGetter returns a Getter that speaks https only (a redirect to anything
// else is refused too), accepts only a 200, and gives up after the timeout.
func HTTPGetter(timeout time.Duration) Getter {
	return httpGetter(httpClient(timeout, nil))
}

// httpClient is the client HTTPGetter uses; a test passes the transport of its
// TLS server so the timeout and the redirect policy are exercised as wired.
func httpClient(timeout time.Duration, rt http.RoundTripper) *http.Client {
	return &http.Client{Timeout: timeout, Transport: rt, CheckRedirect: HTTPGetterRedirectPolicy()}
}

// HTTPGetterRedirectPolicy refuses a redirect off https and a fifth hop.
func HTTPGetterRedirectPolicy() func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("redirect to %s refused", req.URL.Scheme)
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}
}

func httpGetter(c *http.Client) Getter {
	return func(u string) (io.ReadCloser, error) {
		if !strings.HasPrefix(u, "https://") {
			return nil, fmt.Errorf("%s: not https", u)
		}
		resp, err := c.Get(u)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
		}
		return resp.Body, nil
	}
}

// Fetch downloads from the first of urls whose content has the wanted sha256
// and returns it. Nothing is kept unless the digest matches. Every failure is
// reported: a mirror that serves other bytes is named, not silently skipped.
func Fetch(get Getter, urls []string, wantSHA string, max int64) ([]byte, error) {
	if len(urls) == 0 {
		return nil, errors.New("no URL to fetch from")
	}
	var errs []error
	for _, u := range urls {
		data, err := fetchOne(get, u, max)
		if err == nil {
			sum := sha256.Sum256(data)
			if got := hex.EncodeToString(sum[:]); got != wantSHA {
				err = fmt.Errorf("%s: sha256 is %s, pinned %s", u, got, wantSHA)
			}
		}
		if err == nil {
			return data, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func fetchOne(get Getter, u string, max int64) ([]byte, error) {
	rc, err := get(u)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", u, err)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s: over the %d byte limit", u, max)
	}
	return data, nil
}

// Fetched is a source whose archive and signature both matched their pins.
type Fetched struct {
	Source  Source
	Archive []byte
	Sig     []byte
}

// FetchSource fetches and checks the archive and its signature.
func FetchSource(get Getter, s Source) (*Fetched, error) {
	arch, err := fetchFn(get, urls(s.URL, s.Mirrors), s.SHA256, maxArchiveBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: archive: %w", s.ID(), err)
	}
	sig, err := fetchFn(get, urls(s.SigURL, s.Mirrors), s.SigSHA256, maxSigBytes)
	if err != nil {
		return nil, fmt.Errorf("%s: signature: %w", s.ID(), err)
	}
	return &Fetched{Source: s, Archive: arch, Sig: sig}, nil
}
