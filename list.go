// Package main is the go-zpkg/sources tool: it reads the declared list of
// upstream source archives, fetches each one, checks it against the sha256
// pinned in the list, and publishes it signed to an OCI registry.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/go-zpkg/artifact"
)

// Source is one declared upstream archive and its detached signature.
type Source struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	SigURL    string `json:"sig_url"`
	SigSHA256 string `json:"sig_sha256"`
	// Mirrors are base URLs (ending in "/") tried after URL and SigURL; the
	// pinned sha256 makes any mirror as trustworthy as upstream.
	Mirrors []string `json:"mirrors,omitempty"`
}

// List is the content of sources.json.
type List struct {
	Sources []Source `json:"sources"`
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,63}$`)

// maxListBytes bounds the declared list: it is read before anything is trusted.
const maxListBytes = 1 << 20

// ParseList decodes and validates a declared list. Unknown fields, trailing
// data, an empty list, duplicates and malformed entries are all refused.
func ParseList(data []byte) (*List, error) {
	if len(data) > maxListBytes {
		return nil, fmt.Errorf("list is %d bytes, over the %d limit", len(data), maxListBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var l List
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("list: trailing data after the document")
	}
	if len(l.Sources) == 0 {
		return nil, fmt.Errorf("list: no source declared")
	}
	seen := map[string]bool{}
	for i := range l.Sources {
		s := &l.Sources[i]
		if err := s.validate(); err != nil {
			return nil, fmt.Errorf("list: source %d (%s %s): %w", i, s.Name, s.Version, err)
		}
		id := s.ID()
		if seen[id] {
			return nil, fmt.Errorf("list: %s declared twice", id)
		}
		seen[id] = true
	}
	return &l, nil
}

// LoadList reads and parses a list file.
func LoadList(path string) (*List, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseList(data)
}

// ID is the stable identifier of a source, "<name>-<version>".
func (s *Source) ID() string { return s.Name + "-" + s.Version }

// platformSuffix is what the registry client appends to a version tag for the
// per-platform manifest of a source ("--" + os "source" + "-" + arch "any").
const platformSuffix = "--source-any"

var (
	// tagRe is the tag grammar of the OCI distribution spec.
	tagRe = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
	// storeTagRe is the shape of the tags the registry client keeps for itself
	// ("url-<sha256 of the URL>", "sha256-<digest>"): a declared source must
	// never be able to produce one.
	storeTagRe = regexp.MustCompile(`^(url|sha256)-[0-9a-f]{64}$`)
)

// checkTags refuses an ID whose published tags are not legal OCI tags, would
// land in the store's own tag namespaces, or could shadow the platform tag of
// another source. It runs in check, so publish cannot fail half way.
func checkTags(id string) error {
	if strings.Contains(id, "--") {
		return fmt.Errorf("%q contains --, which separates a version from its platform in a tag", id)
	}
	for _, tag := range []string{id, id + platformSuffix} {
		if !tagRe.MatchString(tag) {
			return fmt.Errorf("tag %q is not a legal OCI tag ([a-zA-Z0-9_][a-zA-Z0-9._-]{0,127})", tag)
		}
	}
	// the platform tag ends in "--source-any", so only the version tag can
	// have the store's shape
	if storeTagRe.MatchString(id) {
		return fmt.Errorf("tag %q is in the registry client's own url-/sha256- tag space", id)
	}
	return nil
}

// Ext is the archive extension the artifact is published under, taken from the
// last element of the URL path: it decides the layer media type.
func (s *Source) Ext() (string, error) {
	u, err := url.Parse(s.URL)
	if err != nil {
		return "", fmt.Errorf("url %q: %w", s.URL, err)
	}
	p := strings.ToLower(u.Path)
	switch {
	case strings.HasSuffix(p, ".tar.xz"):
		return artifact.ExtTarXz, nil
	case strings.HasSuffix(p, ".tar.gz"), strings.HasSuffix(p, ".tgz"):
		return artifact.ExtTarGz, nil
	case strings.HasSuffix(p, ".tar.zst"):
		return artifact.ExtTarZst, nil
	}
	return "", fmt.Errorf("url %q: archive is not .tar.xz, .tar.gz, .tgz or .tar.zst", s.URL)
}

func (s *Source) validate() error {
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("name %q is not [a-z0-9][a-z0-9._+-]{0,63}", s.Name)
	}
	if !nameRe.MatchString(s.Version) {
		return fmt.Errorf("version %q is not [a-z0-9][a-z0-9._+-]{0,63}", s.Version)
	}
	if err := checkTags(s.ID()); err != nil {
		return err
	}
	for _, f := range []struct{ what, v string }{{"url", s.URL}, {"sig_url", s.SigURL}} {
		if err := checkHTTPS(f.what, f.v); err != nil {
			return err
		}
	}
	for _, m := range s.Mirrors {
		if err := checkHTTPS("mirror", m); err != nil {
			return err
		}
		if !strings.HasSuffix(m, "/") {
			return fmt.Errorf("mirror %q must end in /", m)
		}
	}
	if _, err := s.Ext(); err != nil {
		return err
	}
	if err := checkSHA("sha256", s.SHA256); err != nil {
		return err
	}
	return checkSHA("sig_sha256", s.SigSHA256)
}

func checkHTTPS(what, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("%s %q is not a plain https URL", what, raw)
	}
	return nil
}

func checkSHA(what, v string) error {
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 32 || v != strings.ToLower(v) {
		return fmt.Errorf("%s %q is not 64 lowercase hex digits", what, v)
	}
	return nil
}

// urls returns the URL of an artifact then its mirror alternatives, the
// mirror URL being the base joined with the last path element of the
// primary one.
func urls(primary string, mirrors []string) []string {
	out := []string{primary}
	base := primary[strings.LastIndex(primary, "/")+1:]
	for _, m := range mirrors {
		out = append(out, m+base)
	}
	return out
}
