package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/go-attest/sign"
	"github.com/go-zpkg/artifact"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

const repoName = "go-zpkg/" + Project

func testFetched(archive, sig string) *Fetched {
	return &Fetched{
		Source: Source{Name: "autoconf", Version: "2.73", URL: "https://ftp.gnu.org/gnu/autoconf/autoconf-2.73.tar.xz",
			SHA256: artifact.SourceDigest([]byte(archive)), SigURL: "https://ftp.gnu.org/gnu/autoconf/autoconf-2.73.tar.xz.sig",
			SigSHA256: artifact.SourceDigest([]byte(sig))},
		Archive: []byte(archive),
		Sig:     []byte(sig),
	}
}

func newClient(t *testing.T) (*fakeRegistry, *artifact.OCIClient) {
	t.Helper()
	fr := newFakeRegistry(t)
	c, err := artifact.NewOCIClient(fr.base())
	if err != nil {
		t.Fatal(err)
	}
	return fr, c
}

// referrerManifests returns the stored manifests that name a subject.
func referrerManifests(fr *fakeRegistry, artifactType string) []ocispec.Manifest {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	var out []ocispec.Manifest
	seen := map[string]bool{}
	for key, body := range fr.manifests {
		if !strings.HasPrefix(key, repoName+"|sha256:") || seen[key] {
			continue
		}
		seen[key] = true
		var m ocispec.Manifest
		if json.Unmarshal(body, &m) == nil && m.Subject != nil && m.ArtifactType == artifactType {
			out = append(out, m)
		}
	}
	return out
}

func TestPublishRoundTrip(t *testing.T) {
	fr, c := newClient(t)
	kp, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	f := testFetched("tarball bytes", "upstream signature")
	p, err := Publish(c, kp, f)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "autoconf-2.73" || p.SHA256 != f.Source.SHA256 || p.Referrers != 2 {
		t.Fatalf("got %+v", p)
	}

	// the mirror view: pullable by digest, and pinned by URL
	got, err := c.PullSource(Project, f.Source.SHA256)
	if err != nil || string(got) != "tarball bytes" {
		t.Fatalf("PullSource: %q, %v", got, err)
	}
	if d, err := c.PinnedDigest(Project, f.Source.URL); err != nil || d != f.Source.SHA256 {
		t.Fatalf("PinnedDigest: %q, %v", d, err)
	}

	// the upstream signature is attached verbatim
	pgp := referrerManifests(fr, pgpSignatureType)
	if len(pgp) != 1 {
		t.Fatalf("%d upstream signature referrers", len(pgp))
	}
	fr.mu.Lock()
	blob := fr.blobs[repoName+"|"+pgp[0].Layers[0].Digest.String()]
	fr.mu.Unlock()
	if string(blob) != "upstream signature" {
		t.Fatalf("upstream signature blob %q", blob)
	}

	// our signature verifies under our public key and commits to the tarball
	ours := referrerManifests(fr, artifact.ArtifactTypeSignature)
	if len(ours) != 1 {
		t.Fatalf("%d signature referrers", len(ours))
	}
	fr.mu.Lock()
	payload := fr.blobs[repoName+"|"+ours[0].Layers[0].Digest.String()]
	fr.mu.Unlock()
	ann := ours[0].Annotations
	if err := artifact.VerifySignature(f.Archive, payload, ann[artifact.CosignSignatureAnnotation], kp.PublicKeyString()); err != nil {
		t.Fatalf("our signature does not verify: %v", err)
	}
	if ann[artifact.SignerKeyIDAnnotation] != hex.EncodeToString(kp.ID[:]) {
		t.Fatalf("key id annotation %q", ann[artifact.SignerKeyIDAnnotation])
	}
	if !strings.Contains(string(payload), "pkg:generic/autoconf@2.73") {
		t.Fatalf("payload does not name the source: %s", payload)
	}
	// and not under another key
	other, _ := sign.Generate()
	if err := artifact.VerifySignature(f.Archive, payload, ann[artifact.CosignSignatureAnnotation], other.PublicKeyString()); err == nil {
		t.Fatal("signature verified under a different key")
	}
}

func TestPublishIsIdempotent(t *testing.T) {
	_, c := newClient(t)
	kp, _ := sign.Generate()
	f := testFetched("tarball bytes", "upstream signature")
	a, err := Publish(c, kp, f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Publish(c, kp, f)
	if err != nil {
		t.Fatalf("second publication: %v", err)
	}
	if a.Manifest.Digest != b.Manifest.Digest || b.Referrers != 2 {
		t.Fatalf("first %+v, second %+v", a, b)
	}
}

func TestPublishRefusesWithoutKey(t *testing.T) {
	fr, c := newClient(t)
	// a panic must fail an assertion, not crash the binary
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Publish without a key panicked: %v", r)
		}
	}()
	if _, err := Publish(c, nil, testFetched("x", "y")); !errors.Is(err, ErrNoKey) {
		t.Fatalf("got %v", err)
	}
	if fr.putCount() != 0 {
		t.Fatal("something was pushed without a key")
	}
}

func TestPublishRefusesAnArchiveThatIsNotThePinnedOne(t *testing.T) {
	fr, c := newClient(t)
	kp, _ := sign.Generate()
	f := testFetched("x", "y")
	f.Archive = []byte("tampered")
	if _, err := Publish(c, kp, f); err == nil || !strings.Contains(err.Error(), "not the pinned") {
		t.Fatalf("got %v", err)
	}
	if fr.putCount() != 0 {
		t.Fatal("something was pushed")
	}
}

func TestPublishRefusesAChangedURLPin(t *testing.T) {
	_, c := newClient(t)
	kp, _ := sign.Generate()
	if _, err := Publish(c, kp, testFetched("first", "sig")); err != nil {
		t.Fatal(err)
	}
	// same URL, other bytes (the pinned list moved, the registry did not)
	if _, err := Publish(c, kp, testFetched("second", "sig")); err == nil || !strings.Contains(err.Error(), "is pinned to") {
		t.Fatalf("got %v", err)
	}
}

type failingRegistry struct {
	Registry
	pinErr, pushErr, referErr error
	artifactErr               error
	has                       bool
	referrers                 int
	published                 bool
	hasPlatErr, digestErr     error
	digest                    string
}

func (r failingRegistry) HasPlatform(string, string, string, string) (bool, error) {
	return r.published, r.hasPlatErr
}
func (r failingRegistry) ArtifactDigest(string, string, string, string) (string, error) {
	return r.digest, r.digestErr
}

func (r failingRegistry) PinnedDigest(string, string) (string, error) { return "", r.pinErr }
func (r failingRegistry) PushSource(string, []byte, string) (ocispec.Descriptor, error) {
	return ocispec.Descriptor{}, r.pushErr
}
func (r failingRegistry) PushWithReferrers(string, string, string, string, []byte, string, []artifact.Referrer) (ocispec.Descriptor, error) {
	return ocispec.Descriptor{}, r.artifactErr
}
func (r failingRegistry) HasSource(string, string) (bool, error) { return r.has, nil }
func (r failingRegistry) Referrers(string, ocispec.Descriptor) ([]ocispec.Descriptor, error) {
	return make([]ocispec.Descriptor, r.referrers), r.referErr
}

func TestPublishNamesEachFailure(t *testing.T) {
	kp, _ := sign.Generate()
	boom := errors.New("boom")
	ok := failingRegistry{pinErr: artifact.ErrSourceAbsent, has: true, referrers: 2}
	cases := []struct {
		name string
		mod  func(*failingRegistry)
		want string
	}{
		{"pin unreadable", func(r *failingRegistry) { r.pinErr = boom }, "reading the URL pin"},
		{"version unreadable", func(r *failingRegistry) { r.hasPlatErr = boom }, "reading the published version"},
		{"digest unreadable", func(r *failingRegistry) { r.published, r.digestErr = true, boom }, "reading the published digest"},
		{"version moved", func(r *failingRegistry) { r.published, r.digest = true, "sha256:"+sum([]byte("other")) }, "never moves"},
		{"push source", func(r *failingRegistry) { r.pushErr = boom }, "push source"},
		{"push artifact", func(r *failingRegistry) { r.artifactErr = boom }, "push artifact"},
		{"source missing after push", func(r *failingRegistry) { r.has = false }, "not readable after the push"},
		{"referrers unreadable", func(r *failingRegistry) { r.referErr = boom }, "listing referrers"},
		{"referrers missing", func(r *failingRegistry) { r.referrers = 1 }, "1 referrers after the push"},
	}
	for _, c := range cases {
		r := ok
		c.mod(&r)
		if _, err := Publish(r, kp, testFetched("x", "y")); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}
	if _, err := Publish(ok, kp, testFetched("x", "y")); err != nil {
		t.Fatalf("the all-good fake must publish: %v", err)
	}
	// the same bytes already published: a no-op, not a refusal
	same := ok
	same.published, same.digest = true, "sha256:"+sum([]byte("x"))
	if _, err := Publish(same, kp, testFetched("x", "y")); err != nil {
		t.Fatalf("an identical re-publication must be accepted: %v", err)
	}
	// an archive extension the registry has no media type for
	bad := testFetched("x", "y")
	bad.Source.URL = "https://ftp.gnu.org/gnu/autoconf/autoconf-2.73.zip"
	if _, err := Publish(ok, kp, bad); err == nil || !strings.Contains(err.Error(), "archive is not") {
		t.Errorf("unsupported extension: %v", err)
	}
}

// A published name+version must not move to other bytes, even under another URL
// (so the URL pin cannot catch it), and the refusal must push nothing.
func TestPublishRefusesAMovedVersion(t *testing.T) {
	fr, c := newClient(t)
	kp, _ := sign.Generate()
	if _, err := Publish(c, kp, testFetched("first", "sig")); err != nil {
		t.Fatal(err)
	}
	puts := fr.putCount()
	moved := testFetched("second", "sig")
	moved.Source.URL = "https://mirror.example/autoconf-2.73.tar.xz"
	if _, err := Publish(c, kp, moved); err == nil || !strings.Contains(err.Error(), "never moves") {
		t.Fatalf("got %v", err)
	}
	if fr.putCount() != puts {
		t.Fatal("the refusal pushed something")
	}
	// the same bytes, even under another URL, are accepted
	again := testFetched("first", "sig")
	again.Source.URL = "https://mirror.example/autoconf-2.73.tar.xz"
	if _, err := Publish(c, kp, again); err != nil {
		t.Fatalf("identical bytes: %v", err)
	}
}

// layerTypes returns the media types of every manifest layer in the registry.
func layerTypes(fr *fakeRegistry) map[string]bool {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	out := map[string]bool{}
	for _, body := range fr.manifests {
		var m ocispec.Manifest
		if json.Unmarshal(body, &m) != nil || m.Subject != nil {
			continue
		}
		for _, l := range m.Layers {
			out[l.MediaType] = true
		}
	}
	return out
}

func TestPublishMediaTypeFollowsTheArchive(t *testing.T) {
	for url, want := range map[string]string{
		"https://x.example/p-1.tar.gz":  artifact.MediaLayerGz,
		"https://x.example/p-1.tgz":     artifact.MediaLayerGz,
		"https://x.example/p-1.tar.xz":  artifact.MediaLayerXz,
		"https://x.example/p-1.tar.zst": artifact.MediaLayerZst,
	} {
		fr, c := newClient(t)
		kp, _ := sign.Generate()
		f := testFetched("bytes", "sig")
		f.Source.URL = url
		if _, err := Publish(c, kp, f); err != nil {
			t.Fatal(url, err)
		}
		types := layerTypes(fr)
		if !types[want] {
			t.Errorf("%s: no %s layer, got %v", url, want, types)
		}
		for _, other := range []string{artifact.MediaLayerGz, artifact.MediaLayerXz, artifact.MediaLayerZst} {
			if other != want && types[other] {
				t.Errorf("%s: carries %s", url, other)
			}
		}
	}
}

func TestPublishNamesAPayloadFailure(t *testing.T) {
	kp, _ := sign.Generate()
	boom := errors.New("boom")
	old := signingPayload
	signingPayload = func(string, string) ([]byte, error) { return nil, boom }
	defer func() { signingPayload = old }()
	r := failingRegistry{pinErr: artifact.ErrSourceAbsent, has: true, referrers: 2}
	if _, err := Publish(r, kp, testFetched("x", "y")); err == nil || !errors.Is(err, boom) || !strings.Contains(err.Error(), "signing payload") {
		t.Errorf("got %v, want the payload failure named", err)
	}
}

func TestLoadKey(t *testing.T) {
	t.Setenv(SigningKeyEnv, "")
	if _, err := LoadKey(); !errors.Is(err, ErrNoKey) || !strings.Contains(err.Error(), "ZPKG_SIGNING_KEY is not set") {
		t.Fatalf("absent key: %v", err)
	}
	t.Setenv(SigningKeyEnv, "not a key")
	_, err := LoadKey()
	if err == nil || strings.Contains(err.Error(), "not a key") {
		t.Fatalf("malformed key must be refused without echoing it: %v", err)
	}
	if v := lookup(SigningKeyEnv); v != "" {
		t.Fatal("the key stayed in the environment")
	}
	kp, _ := sign.Generate()
	t.Setenv(SigningKeyEnv, kp.SecretKeyFile("test"))
	got, err := LoadKey()
	if err != nil || got.ID != kp.ID {
		t.Fatalf("valid key: %v", err)
	}
	if v := lookup(SigningKeyEnv); v != "" {
		t.Fatal("the key stayed in the environment after a good load")
	}
}
