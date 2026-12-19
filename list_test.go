package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodSHA = "9fd672b1c8425fac2fa67fa0477b990987268b90ff36d5f016dae57be0d6b52e"

func entry(mod func(*Source)) []byte {
	return []byte(`{"sources":[` + srcJSON(mod) + `]}`)
}

func mustJSON(s Source) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func srcJSON(mod func(*Source)) string {
	s := Source{
		Name: "autoconf", Version: "2.73",
		URL: "https://ftp.gnu.org/gnu/autoconf/autoconf-2.73.tar.xz", SHA256: goodSHA,
		SigURL: "https://ftp.gnu.org/gnu/autoconf/autoconf-2.73.tar.xz.sig", SigSHA256: goodSHA,
	}
	if mod != nil {
		mod(&s)
	}
	return mustJSON(s)
}

func TestParseListAccepts(t *testing.T) {
	l, err := ParseList(entry(func(s *Source) { s.Mirrors = []string{"https://mirrors.kernel.org/gnu/autoconf/"} }))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Sources) != 1 || l.Sources[0].ID() != "autoconf-2.73" {
		t.Fatalf("got %+v", l)
	}
}

// The longest ID whose derived tag still fits the 128 characters of a tag.
func TestParseListAcceptsTheLongestTag(t *testing.T) {
	name, ver := strings.Repeat("a", 58), strings.Repeat("1", 57)
	if _, err := ParseList(entry(func(s *Source) { s.Name, s.Version = name, ver })); err != nil {
		t.Fatalf("a %d character tag is legal: %v", len(name+"-"+ver+platformSuffix), err)
	}
	if _, err := ParseList(entry(func(s *Source) { s.Name, s.Version = name, ver+"1" })); err == nil {
		t.Fatal("a 129 character tag is not")
	}
}

func TestSourceExt(t *testing.T) {
	for url, want := range map[string]string{
		"https://h/p.tar.xz": ".tar.xz", "https://h/p.TAR.GZ": ".tar.gz", "https://h/p.tgz": ".tar.gz",
		"https://h/p.tar.zst?x=1": ".tar.zst",
	} {
		got, err := (&Source{URL: url}).Ext()
		if err != nil || got != want {
			t.Errorf("%s: %q, %v", url, got, err)
		}
	}
	if _, err := (&Source{URL: "https://h/p.tar.bz2"}).Ext(); err == nil {
		t.Error(".tar.bz2 has no media type")
	}
	// a guard that is gone would dereference a nil URL: report it as a
	// failed assertion, not as a crash
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("an unparsable URL crashed Ext: %v", r)
		}
	}()
	if _, err := (&Source{URL: "https://h/%zz"}).Ext(); err == nil || !strings.Contains(err.Error(), "invalid URL escape") {
		t.Errorf("an unparsable URL must say why: %v", err)
	}
}

func TestParseListRefuses(t *testing.T) {
	long := strings.Repeat("a", 65)
	for name, tc := range map[string]struct {
		data []byte
		want string
	}{
		"empty list":       {[]byte(`{"sources":[]}`), "no source declared"},
		"not json":         {[]byte(`nope`), "list:"},
		"unknown field":    {[]byte(`{"sources":[],"x":1}`), "unknown field"},
		"trailing data":    {append(entry(nil), []byte(` {}`)...), "trailing data"},
		"too big":          {[]byte(strings.Repeat(" ", maxListBytes+1)), "over the"},
		"bad name":         {entry(func(s *Source) { s.Name = "Auto/conf" }), "name"},
		"long name":        {entry(func(s *Source) { s.Name = long }), "name"},
		"bad version":      {entry(func(s *Source) { s.Version = "" }), "version"},
		"upper version":    {entry(func(s *Source) { s.Version = "2.73A" }), "version"},
		"slash version":    {entry(func(s *Source) { s.Version = "2/73" }), "version"},
		"space version":    {entry(func(s *Source) { s.Version = "2 73" }), "version"},
		"dash version":     {entry(func(s *Source) { s.Version = "-2.73" }), "version"},
		"long version":     {entry(func(s *Source) { s.Version = long }), "version"},
		"plus is no tag":   {entry(func(s *Source) { s.Version = "2.73+1" }), "not a legal OCI tag"},
		"tag too long":     {entry(func(s *Source) { s.Name = strings.Repeat("a", 60); s.Version = strings.Repeat("1", 60) }), "not a legal OCI tag"},
		"url tag space":    {entry(func(s *Source) { s.Name = "url"; s.Version = goodSHA }), "tag space"},
		"sha256 tag space": {entry(func(s *Source) { s.Name = "sha256"; s.Version = goodSHA }), "tag space"},
		"double dash":      {entry(func(s *Source) { s.Version = "1--source-any" }), "--"},
		"zip archive":      {entry(func(s *Source) { s.URL = "https://ftp.gnu.org/gnu/autoconf/autoconf-2.73.zip" }), "archive is not"},
		"http url":         {entry(func(s *Source) { s.URL = "http://ftp.gnu.org/x" }), "https URL"},
		"url credentials":  {entry(func(s *Source) { s.URL = "https://u:p@ftp.gnu.org/x" }), "https URL"},
		"no host":          {entry(func(s *Source) { s.SigURL = "https:///x" }), "https URL"},
		"bad mirror":       {entry(func(s *Source) { s.Mirrors = []string{"ftp://m/"} }), "mirror"},
		"mirror no slash":  {entry(func(s *Source) { s.Mirrors = []string{"https://m/x"} }), "must end in /"},
		"short sha":        {entry(func(s *Source) { s.SHA256 = "ab" }), "sha256"},
		"non hex sha":      {entry(func(s *Source) { s.SHA256 = strings.Repeat("z", 64) }), "sha256"},
		"uppercase sha":    {entry(func(s *Source) { s.SHA256 = strings.ToUpper(goodSHA) }), "lowercase"},
		"bad sig sha":      {entry(func(s *Source) { s.SigSHA256 = "ab" }), "sig_sha256"},
		"duplicate source": {[]byte(`{"sources":[` + srcJSON(nil) + `,` + srcJSON(nil) + `]}`), "declared twice"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseList(tc.data); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoadList(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.json")
	if err := os.WriteFile(p, entry(nil), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadList(p); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadList(p + ".missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file must report ErrNotExist, got %v", err)
	}
}

// The committed list must itself be valid.
func TestCommittedListIsValid(t *testing.T) {
	l, err := LoadList("sources.json")
	if err != nil {
		t.Fatal(err)
	}
	if l.Sources[0].ID() != "autoconf-2.73" {
		t.Fatalf("first entry is %s", l.Sources[0].ID())
	}
}

func TestURLs(t *testing.T) {
	got := urls("https://a/x/f.tar.xz", []string{"https://m/y/"})
	if len(got) != 2 || got[0] != "https://a/x/f.tar.xz" || got[1] != "https://m/y/f.tar.xz" {
		t.Fatalf("got %v", got)
	}
}
