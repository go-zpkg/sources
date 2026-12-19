# sources

Declared upstream source archives for go-zpkg, republished as signed OCI
artifacts on `ghcr.io/go-zpkg`. The tarballs and signatures are never stored
in git: `sources.json` holds only the URLs and the digests they must have.

**Status: nothing is published yet.** The signing key `ZPKG_SIGNING_KEY` is
not set on this repository, so the `publish` job has never run; the text below
says what it will do, not what it has done.

## sources.json

A JSON object with a `sources` list. Each source has a `name`, a `version`, the archive `url`
and its `sha256`, the upstream signature `sig_url` and its `sig_sha256`, and
optional `mirrors` (alternative base URLs). Unknown fields are refused.

Currently: `autoconf-2.73`.

## Commands

    go run . check                # fetch each source, verify sizes and digests
    go run . publish              # check, then push to the registry

`publish` reads the signing key from `ZPKG_SIGNING_KEY` before any network
access and **refuses** with `ZPKG_SIGNING_KEY is not set: refusing to publish
unsigned` when it is absent. The variable is cleared from the process
environment once read. Registry credentials come from `OCI_TOKEN` or
`OCI_USERNAME` / `OCI_PASSWORD`; `--registry` defaults to
`oci://ghcr.io/go-zpkg`.

For each source, `publish` pushes the archive (project `sources`, tags
`<name>-<version>` and `<name>-<version>--source-any`) with the layer media
type of its file name (`.tar.xz`, `.tar.gz`/`.tgz`, `.tar.zst`; any other
extension is refused), pins its URL to the digest, and attaches two referrers:
the upstream detached signature verbatim (`application/pgp-signature`) and our
signature over a simple-signing payload for `pkg:generic/<name>@<version>`. It
then reads the artifact back.

A published version never moves. A name+version already in the registry with
another archive digest is refused by name, whatever the URL, and a URL already
pinned to another digest is refused too. Re-publishing identical bytes changes
nothing. (The upstream signature of a published version is not compared.)

`check` (run on every pull request) refuses, before anything is published, an
ID that is not a legal OCI tag: the tags `<name>-<version>` and
`<name>-<version>--source-any` must match `[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}`
(so `+` and anything over 128 characters are refused), the ID may not contain
`--`, and it may not have the shape `url-<64 hex>` or `sha256-<64 hex>`, the
tags the registry client keeps for itself.

## Why ghcr.io

The LAN registry is not reachable from GitHub runners, so the CI publishes to
ghcr.io. CI runs tests and `check` on pull requests; only a push to `main`
runs `publish`, and only that job has `packages: write` and the key. Publish
runs are serialised (`concurrency: publish`, never cancelled) and time-limited.
Actions are pinned by commit SHA. The job has no GitHub `environment:` (no
required reviewers): that needs a repository setting that is the owner's to make.

## Provenance of the autoconf-2.73 entry

Checked:

- the tarball and its `.sig` were fetched once from mirrors.kernel.org
  (ftp.gnu.org was unreachable) and their sha256 recorded here;
- the tarball sha256 equals the one in the go-zpkg/recipes autoconf recipe;
- `gpgv` with the keyring of go-zpkg/zpkb (`fetch/gnu-keyring.gpg`) reports a
  good signature by 82F854F3CE73174B8B63174091FCC32B6769AA64 (Zack Weinberg),
  the signer pinned in zpkb `fetch/gnu-signers.go`.

Not checked: the bytes against ftp.gnu.org itself; the CI `check` job fetches
from the listed URL and mirror and compares digests, not the upstream
signature.
