package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/go-attest/sign"
	"github.com/go-zpkg/artifact"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// Project is the repository the sources are published to, "<base>/sources".
// zpkb's source mirror reads the same project (sourceMirrorProject).
const Project = "sources"

// SigningKeyEnv names the variable holding the signing key.
const SigningKeyEnv = "ZPKG_SIGNING_KEY"

// ErrNoKey is returned when the signing key is absent: nothing is published
// unsigned.
var ErrNoKey = errors.New(SigningKeyEnv + " is not set: refusing to publish unsigned")

// pgpSignatureType is the artifact type of the upstream detached signature.
const pgpSignatureType = "application/pgp-signature"

// Registry is the part of *artifact.OCIClient the publisher uses.
type Registry interface {
	HasSource(project, sha256hex string) (bool, error)
	PushSource(project string, data []byte, uri string) (ocispec.Descriptor, error)
	PinnedDigest(project, uri string) (string, error)
	HasPlatform(project, ver, osn, arch string) (bool, error)
	ArtifactDigest(project, ver, osn, arch string) (string, error)
	PushWithReferrers(project, ver, osn, arch string, tarball []byte, ext string, refs []artifact.Referrer) (ocispec.Descriptor, error)
	Referrers(project string, subject ocispec.Descriptor) ([]ocispec.Descriptor, error)
}

// LoadKey reads the signing key from the environment once and removes it from
// it, so no child process inherits it. The key is never printed.
func LoadKey() (*sign.Keypair, error) {
	v := os.Getenv(SigningKeyEnv)
	if v == "" {
		return nil, ErrNoKey
	}
	os.Unsetenv(SigningKeyEnv)
	kp, err := sign.LoadSecretKey(v)
	if err != nil {
		// the error of LoadSecretKey is not echoed: it could quote the key
		return nil, errors.New(SigningKeyEnv + " is set but is not a valid secret key")
	}
	return kp, nil
}

// Published is what a publication read back.
type Published struct {
	ID        string
	SHA256    string
	Manifest  ocispec.Descriptor
	Referrers int
}

// signatureReferrer is the signature referrer zpkb attaches (zpkb
// cmd/zpkb/publish.go signatureReferrer): the signature is a bare Ed25519 one,
// so the key id rides along as a hint, never a name.
func signatureReferrer(payload []byte, kp *sign.Keypair) artifact.Referrer {
	return artifact.Referrer{
		ArtifactType: artifact.ArtifactTypeSignature,
		MediaType:    artifact.MediaSimpleSigning,
		Blob:         payload,
		Annotations: map[string]string{
			artifact.CosignSignatureAnnotation: kp.SignPayload(payload),
			artifact.SignerKeyIDAnnotation:     hex.EncodeToString(kp.ID[:]),
		},
	}
}

// signingPayload is a seam: the real one cannot fail on a validated source.
var signingPayload = sign.SimpleSigningPayload

// Publish stores one verified source and signs it.
//
// The archive is pushed as a mirror source (tag sha256-<digest>, plus the
// URL pin zpkb reads), then as a versioned artifact "<name>-<version>" that
// carries two referrers: the upstream detached signature, and ours, a cosign
// simple-signing payload committing to the tarball digest.
//
// A URL already pinned to another digest is refused: upstream changed what it
// serves under a fixed name, which a human must look at. So is a name+version
// already published with another archive digest, whatever the URL; the same
// bytes again are a no-op. The upstream signature of a published version is
// not compared.
func Publish(reg Registry, kp *sign.Keypair, f *Fetched) (*Published, error) {
	if kp == nil {
		return nil, ErrNoKey
	}
	s := f.Source
	if got := artifact.SourceDigest(f.Archive); got != s.SHA256 {
		return nil, fmt.Errorf("%s: archive digest %s is not the pinned %s", s.ID(), got, s.SHA256)
	}
	pinned, err := reg.PinnedDigest(Project, s.URL)
	switch {
	case err == nil && pinned != s.SHA256:
		return nil, fmt.Errorf("%s: %s is pinned to %s in the registry, the list says %s", s.ID(), s.URL, pinned, s.SHA256)
	case err != nil && !errors.Is(err, artifact.ErrSourceAbsent):
		return nil, fmt.Errorf("%s: reading the URL pin: %w", s.ID(), err)
	}
	// A published name+version never moves to other bytes, whatever the URL.
	has, err := reg.HasPlatform(Project, s.ID(), "source", "any")
	if err != nil {
		return nil, fmt.Errorf("%s: reading the published version: %w", s.ID(), err)
	}
	if has {
		have, err := reg.ArtifactDigest(Project, s.ID(), "source", "any")
		if err != nil {
			return nil, fmt.Errorf("%s: reading the published digest: %w", s.ID(), err)
		}
		if have != "sha256:"+s.SHA256 {
			return nil, fmt.Errorf("%s: already published with archive %s, the list says sha256:%s: a published version never moves", s.ID(), have, s.SHA256)
		}
	}
	ext, err := s.Ext()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.ID(), err)
	}
	if _, err := reg.PushSource(Project, f.Archive, s.URL); err != nil {
		return nil, fmt.Errorf("%s: push source: %w", s.ID(), err)
	}
	payload, err := signingPayload("pkg:generic/"+s.Name+"@"+s.Version, "sha256:"+s.SHA256)
	if err != nil {
		return nil, fmt.Errorf("%s: signing payload: %w", s.ID(), err)
	}
	refs := []artifact.Referrer{
		{ArtifactType: pgpSignatureType, MediaType: pgpSignatureType, Blob: f.Sig},
		signatureReferrer(payload, kp),
	}
	man, err := reg.PushWithReferrers(Project, s.ID(), "source", "any", f.Archive, ext, refs)
	if err != nil {
		return nil, fmt.Errorf("%s: push artifact: %w", s.ID(), err)
	}
	// Read back: a publication nobody checked is not a publication.
	ok, err := reg.HasSource(Project, s.SHA256)
	if err != nil || !ok {
		return nil, fmt.Errorf("%s: source %s not readable after the push (%v)", s.ID(), s.SHA256, err)
	}
	got, err := reg.Referrers(Project, man)
	if err != nil {
		return nil, fmt.Errorf("%s: listing referrers: %w", s.ID(), err)
	}
	if len(got) < len(refs) {
		return nil, fmt.Errorf("%s: %d referrers after the push, want %d", s.ID(), len(got), len(refs))
	}
	return &Published{ID: s.ID(), SHA256: s.SHA256, Manifest: man, Referrers: len(got)}, nil
}
