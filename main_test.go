package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-attest/sign"
	"github.com/go-zpkg/artifact"
)

func lookup(k string) string { return os.Getenv(k) }

// writeList writes a one-entry list whose pins match the in-memory bytes.
func writeList(t *testing.T, archive, sig string) (path string, get Getter) {
	t.Helper()
	f := testFetched(archive, sig)
	s := f.Source
	body := mustJSON(s)
	p := filepath.Join(t.TempDir(), "sources.json")
	if err := os.WriteFile(p, []byte(`{"sources":[`+body+`]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return p, mapGetter(map[string]string{s.URL: archive, s.SigURL: sig})
}

// run executes the CLI. A panic is turned into an error that names it, so a
// missing guard fails an assertion instead of crashing the binary.
func run(args ...string) (_ string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("PANIC: %v", r)
		}
	}()
	cmd := RootCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err = cmd.Execute()
	return out.String(), err
}

func withSeams(t *testing.T, get Getter, reg Registry, key func() (*sign.Keypair, error)) {
	t.Helper()
	g, r, k := newGetter, newRegistry, loadKey
	t.Cleanup(func() { newGetter, newRegistry, loadKey = g, r, k })
	newGetter = func() Getter { return get }
	newRegistry = func(string) (Registry, error) { return reg, nil }
	loadKey = key
}

func TestCheckCommand(t *testing.T) {
	p, get := writeList(t, "arch", "sig")
	withSeams(t, get, nil, nil)
	out, err := run("check", "--list", p)
	if err != nil || !strings.Contains(out, "ok autoconf-2.73 sha256:"+artifact.SourceDigest([]byte("arch"))) {
		t.Fatalf("got %q, %v", out, err)
	}
	// a list entry whose bytes moved upstream is refused
	p2, _ := writeList(t, "arch", "sig")
	withSeams(t, mapGetter(map[string]string{}), nil, nil)
	if _, err := run("check", "--list", p2); err == nil || strings.Contains(err.Error(), "PANIC") || !strings.Contains(err.Error(), "archive:") {
		t.Fatalf("an unreachable source: %v", err)
	}
	if _, err := run("check", "--list", p2+".missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing list: %v", err)
	}
}

func TestPublishCommandRefusesWithoutKeyBeforeAnyFetch(t *testing.T) {
	p, _ := writeList(t, "arch", "sig")
	fetched := false
	get := func(string) (io.ReadCloser, error) { fetched = true; return nil, errors.New("must not be called") }
	withSeams(t, get, nil, LoadKey)
	t.Setenv(SigningKeyEnv, "")
	_, err := run("publish", "--list", p)
	if !errors.Is(err, ErrNoKey) {
		t.Fatalf("got %v", err)
	}
	if fetched {
		t.Fatal("a source was fetched before the key was checked")
	}
}

func TestPublishCommand(t *testing.T) {
	fr, c := newClient(t)
	_ = fr
	kp, _ := sign.Generate()
	p, get := writeList(t, "arch", "sig")
	withSeams(t, get, c, func() (*sign.Keypair, error) { return kp, nil })
	out, err := run("publish", "--list", p)
	if err != nil || !strings.Contains(out, "published autoconf-2.73 sha256:") || !strings.Contains(out, "2 referrers") {
		t.Fatalf("got %q, %v", out, err)
	}
	if ok, err := c.HasSource(Project, artifact.SourceDigest([]byte("arch"))); err != nil || !ok {
		t.Fatalf("not in the registry: %v", err)
	}
}

func TestPublishCommandDefaultRegistry(t *testing.T) {
	p, get := writeList(t, "arch", "sig")
	kp, _ := sign.Generate()
	var got string
	withSeams(t, get, failingRegistry{pinErr: artifact.ErrSourceAbsent, has: true, referrers: 2}, func() (*sign.Keypair, error) { return kp, nil })
	newRegistry = func(base string) (Registry, error) {
		got = base
		return failingRegistry{pinErr: artifact.ErrSourceAbsent, has: true, referrers: 2}, nil
	}
	if _, err := run("publish", "--list", p); err != nil {
		t.Fatal(err)
	}
	if got != "oci://ghcr.io/go-zpkg" {
		t.Fatalf("default registry %q", got)
	}
	if _, err := run("publish", "--list", p, "--registry", "oci://localhost:5000/x"); err != nil || got != "oci://localhost:5000/x" {
		t.Fatalf("--registry: %q, %v", got, err)
	}
}

func TestPublishCommandStopsOnErrors(t *testing.T) {
	kp, _ := sign.Generate()
	key := func() (*sign.Keypair, error) { return kp, nil }
	p, get := writeList(t, "arch", "sig")

	withSeams(t, get, nil, key)
	newRegistry = func(string) (Registry, error) { return nil, errors.New("no registry") }
	if _, err := run("publish", "--list", p); err == nil || !strings.Contains(err.Error(), "no registry") {
		t.Fatalf("registry: %v", err)
	}
	withSeams(t, get, nil, key)
	if _, err := run("publish", "--list", p+".missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("list: %v", err)
	}
	withSeams(t, mapGetter(map[string]string{}), failingRegistry{}, key)
	if _, err := run("publish", "--list", p); err == nil || strings.Contains(err.Error(), "PANIC") || !strings.Contains(err.Error(), "archive:") {
		t.Fatalf("unfetchable source: %v", err)
	}
	withSeams(t, get, failingRegistry{pinErr: errors.New("boom")}, key)
	if _, err := run("publish", "--list", p); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("publish: %v", err)
	}
}

func TestMainReportsErrors(t *testing.T) {
	code := -1
	old := osExit
	osExit = func(c int) { code = c }
	defer func() { osExit = old }()
	oldArgs := os.Args
	os.Args = []string{"sources", "check", "--list", "/nonexistent/sources.json"}
	defer func() { os.Args = oldArgs }()
	main()
	if code != 1 {
		t.Fatalf("exit code %d", code)
	}
}
