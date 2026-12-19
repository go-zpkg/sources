package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// fakeRegistry is an in-process OCI distribution endpoint: /v2/ ping, tags,
// manifests (HEAD/GET/PUT by tag or digest), blobs (HEAD/GET), the monolithic
// upload flow (POST then PUT) and the referrers API of the OCI distribution
// spec. It is a trimmed copy of the fake in go-zpkg/artifact's oci_test.go,
// which is a _test file and so cannot be imported.
type fakeRegistry struct {
	srv *httptest.Server

	mu        sync.Mutex
	blobs     map[string][]byte // "repo|digest"
	manifests map[string][]byte // "repo|ref" (tag or digest)
	mtypes    map[string]string
	tags      map[string]map[string]bool
	puts      int // manifest PUTs, to assert a refusal pushed nothing
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	fr := &fakeRegistry{
		blobs:     map[string][]byte{},
		manifests: map[string][]byte{},
		mtypes:    map[string]string{},
		tags:      map[string]map[string]bool{},
	}
	fr.srv = httptest.NewServer(http.HandlerFunc(fr.handle))
	t.Cleanup(fr.srv.Close)
	return fr
}

// base returns the oci:// base; a loopback host makes the client use plain HTTP.
func (fr *fakeRegistry) base() string {
	return "oci://" + strings.TrimPrefix(fr.srv.URL, "http://") + "/go-zpkg"
}

func (fr *fakeRegistry) putCount() int {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	return fr.puts
}

func dgst(b []byte) string { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }

func splitV2(p string) (repo, verb, ref string) {
	p = strings.TrimPrefix(p, "/v2/")
	for _, v := range []string{"/manifests/", "/blobs/uploads/", "/blobs/", "/tags/list", "/referrers/"} {
		if i := strings.Index(p, v); i >= 0 {
			repo, rest := p[:i], p[i:]
			switch {
			case strings.HasPrefix(rest, "/tags/list"):
				return repo, "tags", ""
			case strings.HasPrefix(rest, "/referrers/"):
				return repo, "referrers", strings.TrimPrefix(rest, "/referrers/")
			case strings.HasPrefix(rest, "/manifests/"):
				return repo, "manifests", strings.TrimPrefix(rest, "/manifests/")
			case strings.HasPrefix(rest, "/blobs/uploads/"):
				return repo, "uploads", strings.TrimPrefix(rest, "/blobs/uploads/")
			case strings.HasPrefix(rest, "/blobs/"):
				return repo, "blobs", strings.TrimPrefix(rest, "/blobs/")
			}
		}
	}
	return "", "", ""
}

func (fr *fakeRegistry) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/v2/" || r.URL.Path == "/v2" {
		w.WriteHeader(http.StatusOK)
		return
	}
	fr.mu.Lock()
	defer fr.mu.Unlock()
	repo, verb, ref := splitV2(r.URL.Path)
	switch verb {
	case "tags":
		set := fr.tags[repo]
		if set == nil {
			http.NotFound(w, r)
			return
		}
		var tags []string
		for t := range set {
			tags = append(tags, t)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": repo, "tags": tags})
	case "referrers":
		var manifests []ocispec.Descriptor
		seen := map[string]bool{}
		for key, body := range fr.manifests {
			i := strings.IndexByte(key, '|')
			if i < 0 || key[:i] != repo {
				continue
			}
			id := key[i+1:]
			if !strings.HasPrefix(id, "sha256:") || seen[id] {
				continue
			}
			var m ocispec.Manifest
			if json.Unmarshal(body, &m) != nil || m.Subject == nil || m.Subject.Digest.String() != ref {
				continue
			}
			seen[id] = true
			manifests = append(manifests, ocispec.Descriptor{
				MediaType:    fr.mtypes[key],
				ArtifactType: m.ArtifactType,
				Digest:       digest.Digest(id),
				Size:         int64(len(body)),
			})
		}
		w.Header().Set("Content-Type", ocispec.MediaTypeImageIndex)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schemaVersion": 2,
			"mediaType":     ocispec.MediaTypeImageIndex,
			"manifests":     manifests,
		})
	case "manifests":
		key := repo + "|" + ref
		switch r.Method {
		case "HEAD", "GET":
			body, ok := fr.manifests[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", fr.mtypes[key])
			w.Header().Set("Docker-Content-Digest", dgst(body))
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			if r.Method == "GET" {
				w.Write(body)
			}
		case "PUT":
			body, _ := io.ReadAll(r.Body)
			dg := dgst(body)
			fr.puts++
			fr.manifests[key] = body
			fr.mtypes[key] = r.Header.Get("Content-Type")
			fr.manifests[repo+"|"+dg] = body
			fr.mtypes[repo+"|"+dg] = r.Header.Get("Content-Type")
			if !strings.HasPrefix(ref, "sha256:") {
				if fr.tags[repo] == nil {
					fr.tags[repo] = map[string]bool{}
				}
				fr.tags[repo][ref] = true
			}
			var m ocispec.Manifest
			if json.Unmarshal(body, &m) == nil && m.Subject != nil {
				w.Header().Set("OCI-Subject", m.Subject.Digest.String())
			}
			w.Header().Set("Docker-Content-Digest", dg)
			w.WriteHeader(http.StatusCreated)
		}
	case "blobs":
		b, ok := fr.blobs[repo+"|"+ref]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Docker-Content-Digest", ref)
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		if r.Method == "GET" {
			w.Write(b)
		}
	case "uploads":
		switch r.Method {
		case "POST":
			w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/uploads/u1", repo))
			w.Header().Set("Docker-Upload-UUID", "u1")
			w.WriteHeader(http.StatusAccepted)
		case "PUT":
			body, _ := io.ReadAll(r.Body)
			dg := r.URL.Query().Get("digest")
			fr.blobs[repo+"|"+dg] = body
			w.Header().Set("Docker-Content-Digest", dg)
			w.WriteHeader(http.StatusCreated)
		}
	default:
		http.NotFound(w, r)
	}
}
