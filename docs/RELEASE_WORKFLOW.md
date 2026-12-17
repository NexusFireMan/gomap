# GoMap Release Workflow

This document describes how maintainers publish GoMap releases, binaries, Debian packages, container images, and the GitHub Pages APT repository.

GoMap has two permanent protected branches: `dev` for integration and `main` for stable releases. Changes travel through a short-lived branch, a PR into `dev`, and then a PR from `dev` into `main`. See [Contributing](../CONTRIBUTING.md#protected-branch-workflow).

## Integration And Release Preparation

Complete the [release readiness checklist and two-VM regression](RELEASE_READINESS.md)
before promotion. Review actual coverage warnings, not only successful test exit
codes; silent ports and unavailable lab services cannot be signed off as closed.

1. Prepare the version and changelog on a temporary branch targeting `dev`.
2. Merge reviewed work into `dev` after `Branch Policy`, `Lint`, and `Test` pass.
3. Open `dev` into `main`, summarize the release, and reference completed issues with `Closes #N`.
4. Merge with a merge commit after checks pass. Never squash, rebase, or delete the permanent branches.
5. Tag the reviewed commit on `main` explicitly when ready to publish.

Merging a PR does not itself create a release. Release Please is no longer used; maintainers choose the version and publish its tag. A `dev` push runs CI, not release, container, or APT publishing. If needed, synchronize `main` back into `dev` through a merge-commit PR before starting the next cycle.

## Release Inputs

A release is driven by a semantic version tag:

```bash
git checkout main
git pull --ff-only origin main
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

Use patch releases for backwards-compatible fixes, minor releases for backwards-compatible features, and major releases for breaking changes.

Before tagging, confirm:

- `CHANGELOG.md` has a section for the release version.
- `cmd/gomap/version.go` has the matching fallback version.
- The release commit is already merged into `main`.
- Required checks on `main` have passed.
- No generated binaries, private notes, credentials, lab logs, or local scan outputs are committed.

## GitHub Release And Binaries

The `Release` workflow runs on tags matching `v*.*.*` and verifies that the tagged commit belongs to `main` before publishing. Do not move or reuse published tags.

Workflow file:

- `.github/workflows/release.yml`

Release builder:

- GoReleaser, configured in `.goreleaser.yml`

GoReleaser performs:

- `go mod tidy`
- `go test ./...`
- static Go builds with `CGO_ENABLED=0`
- embedded version metadata via ldflags:
  - `cmd/gomap.Version`
  - `cmd/gomap.Commit`
  - `cmd/gomap.Date`

Published archive targets:

- Linux `amd64`
- Linux `arm64`
- macOS `amd64`
- macOS `arm64`
- Windows `amd64`
- Windows `arm64`

Archive formats:

- `.tar.gz` for Linux and macOS
- `.zip` for Windows

Each archive includes:

- `gomap` (`gomap.exe` on Windows)
- `README.md`
- `CHANGELOG.md`

## Debian Packages

GoReleaser also builds Debian packages through its `nfpms` configuration.

Published package targets:

- `gomap_<version>_linux_amd64.deb`
- `gomap_<version>_linux_arm64.deb`

Package behavior:

- Installs the binary at `/usr/bin/gomap`.
- Installs documentation under `/usr/share/doc/gomap/`.
- Uses the repository license and maintainer metadata from `.goreleaser.yml`.

Users can install a release asset directly:

```bash
sudo dpkg -i gomap_<version>_linux_amd64.deb
```

## Android APK

The tag-triggered Release workflow first checks ancestry against protected
`main`. Its reusable Android build runs without signing credentials and checks
debug-host JVM regressions, lint and minified release packaging. Production is
`com.nexusfireman.gomap`; debug remains `.dev`. Android 12/API 31 is the minimum,
target API is 37, and the universal APK contains ARM64 and x86_64 only.

Configure the GitHub environment **android-release**, preferably with required
maintainer approval. Add these secrets through GitHub Settings, never in files
tracked by Git or pull-request comments:

- `ANDROID_KEYSTORE_BASE64`: base64 encoding of the persistent production keystore.
- `ANDROID_KEYSTORE_PASSWORD`: password for that keystore.
- `ANDROID_KEY_ALIAS`: alias of its signing key.
- `ANDROID_KEY_PASSWORD`: password for that private key.

Set the environment variable `ANDROID_SIGNING_CERT_SHA256` to the independently
verified public certificate SHA-256 digest (lowercase hex without separators).
The variable must match the reviewed `android/release-certificate.sha256` pin;
the signing job rejects a different identity. The public certificate is not a private key. Keep an encrypted, recoverable
backup of the keystore and passwords outside GitHub; do not generate a new key
per tag or use the SDK debug keystore. Follow [Android app signing](https://developer.android.com/studio/publish/app-signing).

The maintained environment permits `v*` tags, requires approval from
`NexusFireMan` and disables administrator bypass. Self-approval is permitted for
the single maintainer; review this policy when adding maintainers.

The signing job verifies the unsigned candidate before injecting credentials,
decodes the keystore into a private temporary file, signs through `apksigner`
using environment-based passwords, checks the expected certificate fingerprint
and deletes the temporary keystore on exit. Only the signed APK and public
certificate move to GoReleaser. Signing failure blocks that Release workflow;
there is no unsigned/debug fallback. The separate existing GHCR tag workflow
can still run independently; its success does not imply APK/release success.

Release assets include `gomap_<version>_android.apk` and
`android-signing-certificate.pem`; both are included in GoReleaser's unified
`checksums.txt` using its [extra-file support](https://goreleaser.com/customization/package/checksum/).
Version names follow the tag, while Android's integer version code follows the
Release workflow run number. Keep this counter increasing for future upgrades.
The production ID is separate from the existing development install; they may
coexist and do not share app data.

No release is authorized by building a candidate. Validate the actual minified,
persistently signed APK on a device before distribution, including native
loopback/authorized lab scanning, cancellation, screen lock, permission denial,
export and update continuity. See [Android checks and limitations](ANDROID.md).

## Checksums

GoReleaser publishes `checksums.txt` with release assets.

Maintainers and users can verify downloaded artifacts with:

```bash
sha256sum -c checksums.txt
```

Only verify files downloaded from the matching GitHub release page.

## GHCR Container Images

The `Container` workflow publishes GoMap images to GitHub Container Registry.

Workflow file:

- `.github/workflows/container.yml`

Registry image:

- `ghcr.io/nexusfireman/gomap`

Triggers:

- push to `main`
- push of tags matching `v*.*.*`
- manual `workflow_dispatch`

Manual container builds are previews of the selected ref. Release tag builds must belong to `main`; a branch build does not update `latest`.

Platforms:

- `linux/amd64`
- `linux/arm64`

Tag behavior:

- branch builds publish branch and SHA tags.
- release tag builds publish the release tag and `latest`.

The Docker build embeds:

- release version or `dev`
- git commit SHA
- UTC build date

## APT Repository On GitHub Pages

The project portal and APT payload share one validated Pages artifact. The
portfolio repository serves `/`, while this repository serves `/gomap/`.
See [website hosting and rollback](WEBSITE.md) for source layout, collision guards
and the separate website-build/signing jobs. Do not deploy a website-only tree
over Pages or move existing `dists/`, `pool/` or public-key URLs.

The `APT Repository` workflow publishes a signed APT repository to GitHub Pages after the `Release` workflow completes successfully.

Its workflow and any manual dispatch run from `main`, never from `dev`.

Workflow file:

- `.github/workflows/apt-repo.yml`

Public repository URL:

- `https://nexusfireman.github.io/gomap`

The workflow:

1. Downloads non-draft, non-prerelease `.deb` assets from GitHub Releases.
2. Builds repository metadata with `scripts/build-apt-repo.sh`.
3. Publishes packages under `pool/main/g/gomap/`.
4. Generates `Packages`, `Packages.gz`, and `Release` metadata for `amd64` and `arm64`.
5. Exports the public key as:
   - `gomap-archive-keyring.gpg`
   - `gomap-archive-keyring.asc`
6. Signs the repository metadata as:
   - `dists/stable/InRelease`
   - `dists/stable/Release.gpg`
7. Deploys the generated repository through GitHub Pages.

The published APT source entry is:

```text
deb [signed-by=/usr/share/keyrings/gomap-archive-keyring.gpg] https://nexusfireman.github.io/gomap stable main
```

## APT Signing Secrets

The APT workflow requires repository secrets:

- `APT_GPG_PRIVATE_KEY`
- `APT_GPG_PASSPHRASE`

Security notes:

- Do not commit private keys, passphrases, exported secret key material, or temporary `GNUPGHOME` contents.
- Rotate the signing key if a secret is exposed.
- Keep only the public key published through GitHub Pages.
- Use GitHub Actions secrets for private signing material.

## Release Notes

Use the matching `CHANGELOG.md` section as the source for release notes.

Release notes should mention:

- user-facing changes
- bug fixes
- distribution changes
- known operational notes
- security-relevant packaging or signing changes

Avoid including:

- private infrastructure details
- secret names beyond documented repository secret names
- credentials or tokens
- local lab logs
- unsupported target details

## Post-Release Verification

After a release, verify:

- the GitHub Release exists and is not a draft
- archives and `.deb` assets are uploaded
- the Android APK and public signing certificate are uploaded, and both occur in `checksums.txt`
- `apksigner verify --print-certs` confirms the expected Android release signer
- `checksums.txt` is present
- the `Release` workflow passed
- the `Container` workflow passed
- the `APT Repository` workflow passed
- `ghcr.io/nexusfireman/gomap:<version>` exists
- `ghcr.io/nexusfireman/gomap:latest` points to the latest tagged release
- `apt update` resolves `InRelease` and `Packages` from GitHub Pages
- `apt install gomap` installs the expected version in a clean lab environment

Example verification commands:

```bash
gh release view vX.Y.Z --repo NexusFireMan/gomap
docker pull ghcr.io/nexusfireman/gomap:vX.Y.Z
curl -fsSLo InRelease https://nexusfireman.github.io/gomap/dists/stable/InRelease
gpgv --keyring /usr/share/keyrings/gomap-archive-keyring.gpg InRelease
```

Use authorized lab systems for installation checks.

The signature check assumes the trusted repository keyring was installed first. `InRelease` is signed metadata, not a public key. The self-updater requires a downloaded, matching checksum before extracting a release binary; a failure can trigger the documented `go install` fallback.

### Installation Diagnostics And Removal

`--doctor` and `--remove` inspect regular-file candidates from PATH/common
locations, resolving absolute targets and deduplicating symlink aliases.
They execute candidate binaries with `-v`; use trusted directories and PATH,
especially with elevated privileges. A recognized version is a declaration,
not proof that the executable is an authentic GoMap build.

Version subprocesses have a two-second deadline, package queries five seconds.
Each stdout/stderr stream is capped at 16 KiB; inherited-pipe cleanup is bounded
with a 100 ms wait delay. Oversized, failed or timed-out version results are
not used as version evidence. These limits are per command, not a total doctor
budget, and do not guarantee termination of arbitrary descendant process trees.

Package detection currently uses `dpkg -S` with the C locale. Matching ownership
responses preserve multiarch names (`gomap:amd64`). Only the explicit no-match
diagnostic is treated as unowned after a failed query; other failures, malformed
results and mismatched paths disable automatic removal. If dpkg is unavailable,
this lookup reports no supported package owner; that does not establish absence
of ownership by RPM, Homebrew or another unsupported package manager.

Removal skips reported package-managed copies and candidates without a recognized
version or with unresolved ownership. Skips are reported for manual review.
For eligible copies, any removal failure produces an error even if other copies
were removed. Direct removal rejects directories and symlinks before attempting
deletion; discovered aliases refer to their resolved target, which may leave
dangling links after removal. Concurrent filesystem changes are not prevented.

Regression fixtures exercise metadata decisions, report rendering, command
limits and removal of disposable regular files only:

```bash
go test -race ./cmd/gomap -run 'TestInstallation|TestDiagnostic' -count=10
make ci
```

They do not run real installation discovery/removal, real package queries or
sudo, and do not certify elevated replacement/removal, package-manager
interoperability or the complete updater fallback workflow.
