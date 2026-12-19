# sources

Declared upstream source archives for go-zpkg, republished as signed OCI
artifacts on `ghcr.io/go-zpkg`. The tarballs and signatures are never stored
in git: `sources.json` holds only the URLs and the digests they must have.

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

For each source, `publish` pushes the archive (project `sources`, tag
`<name>-<version>`), pins its URL to the digest (a different digest for a known
URL is refused), and attaches two referrers: the upstream detached signature
verbatim (`application/pgp-signature`) and our signature over a simple-signing
payload for `pkg:generic/<name>@<version>`. It then reads the artifact back.
Re-publishing an identical source changes nothing.

## Why ghcr.io

The LAN registry is not reachable from GitHub runners, so the CI publishes to
ghcr.io. CI runs tests and `check` on pull requests; only a push to `main`
runs `publish`, and only that job has `packages: write` and the key.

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
