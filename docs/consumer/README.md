# Using fsguard in another project

Templates in this folder: [`renovate.json`](renovate.json) (update PRs),
[`fsguard-update.yml`](fsguard-update.yml) (update check in CI) and
[`dependabot.yml`](dependabot.yml) (the other GitHub Actions).

## Pin a commit

A tag can be moved, a commit SHA cannot. Pin the commit of a release and keep its tag as a
comment on the same line: Renovate and `tools/check_update.py` read the version from that comment.
The SHA below is `git rev-parse v1.0.0^{commit}`.

```text
Cargo.toml        fsguard = { git = "https://github.com/johnnyjack123/fsguard", rev = "e87a538a2387a3b1158b54f274f3964a7fe098e9" } # v1.0.0
requirements.txt  fsguard @ git+https://github.com/johnnyjack123/fsguard@e87a538a2387a3b1158b54f274f3964a7fe098e9#subdirectory=python  # v1.0.0
pyproject.toml    "fsguard @ git+https://github.com/johnnyjack123/fsguard@e87a538a2387a3b1158b54f274f3964a7fe098e9#subdirectory=python",  # v1.0.0
CMakeLists.txt    GIT_TAG e87a538a2387a3b1158b54f274f3964a7fe098e9 # v1.0.0
pubspec.yaml      ref: e87a538a2387a3b1158b54f274f3964a7fe098e9 # v1.0.0
workflow          uses: johnnyjack123/fsguard/.github/actions/check-update@e87a538a2387a3b1158b54f274f3964a7fe098e9 # v1.0.0
```

In `pyproject.toml` the dependency array must span several lines for the comment. `package.json`
allows no comments and NuGet installs a release asset instead of a commit: see
[npm](#npm-and-prepare) and [verify release assets](#verify-release-assets).
Commit the lock files too (`Cargo.lock`, `package-lock.json`, `pubspec.lock`,
`packages.lock.json`); they record the commit or hash, and `cargo build --locked`, `npm ci`,
`dart pub get --enforce-lockfile` and `dotnet restore --locked-mode` refuse anything else.

Renovate writes the commit on every update. When you edit a pin by hand, take the commit from
the line that ends in `^{}` (the tags are annotated):

```sh
git ls-remote https://github.com/johnnyjack123/fsguard 'refs/tags/v1.0.0*'
```

## npm and `prepare`

`node/dist` is not committed, so an install from git (`github:johnnyjack123/fsguard#v1.0.0`)
builds fsguard on your machine: npm installs fsguard's development dependencies and runs its
`prepare` script, code from that commit running in your CI with the secrets of the job.
`--ignore-scripts` does not help there: it skips the build and leaves a package without code.

- **Release tarball (recommended):** every release after v0.1.0 attaches `fsguard-<version>.tgz`,
  covered by `SHA256SUMS` and build provenance. Installing it runs no fsguard code, and
  `package-lock.json` records its sha512 integrity:
  `npm install --ignore-scripts https://github.com/johnnyjack123/fsguard/releases/download/vX.Y.Z/fsguard-X.Y.Z.tgz`.
  Renovate updates the URL; refresh `package-lock.json` on its branch with
  `npm install --ignore-scripts`.
- **npm registry (later):** a plain version requirement and `npm ci --ignore-scripts`.
- **Git (as before):** commit `package-lock.json`, which pins the commit, and run `npm ci` in a
  step without secrets. Renovate's npm manager updates the lock file itself.

## Updates with Renovate

`renovate.json`:

- looks fsguard up as **GitHub releases** (`github-releases`), also where Renovate's own npm and
  GitHub Actions managers would use tags (`overrideDatasource`). A release's date is set by GitHub
  when the release is published; a tag's date (`github-tags`) is the commit date, which the
  author sets freely, so a backdated tag would pass the waiting time at once.
- opens the PR two days after the release was published (`minimumReleaseAge`, with
  `timestamp-required` and `internalChecksFilter: strict`, so a release without a date waits).
  Patch releases then merge on their own when your CI is green (enable *Allow auto-merge* and
  require the CI check on the default branch); minor and major releases wait for review.
- writes the commit of the new tag together with the tag comment, and marks a PR that changes
  only the commit of an unchanged version (a moved tag): never merge it, report it.

What Renovate cannot check:

- that the commit is the released one: it resolves the tag when it looks up the update. fsguard
  protects its release tags and assets ([`docs/RELEASING.md`](../RELEASING.md)); v0.1.0 predates
  that.
- the content: the waiting time gives others a chance to notice a bad release; your CI and your
  review of the PR decide.
- release assets (`.nupkg`, `.tgz`): verify them as below.
- security releases: they wait like any other release, because Renovate only knows advisory
  databases. The update check below fails on them even when nobody merges the PR.
- lock files edited by the custom managers: run `cargo update -p fsguard`,
  `dart pub upgrade fsguard` or `npm install --ignore-scripts` on the branch.

## Update check in CI

[`fsguard-update.yml`](fsguard-update.yml) downloads `tools/check_update.py` by commit and runs
it weekly and on pull requests; the composite action (pinned as above) does the same in one
step. The check fails with exit code 1 on a pending security fix, 3 when the releases cannot be
fetched and 4 when a release marked as a security fix has no version tag.
`--allow-network-errors` (action input `allow-network-errors: true`) only warns about network
errors, for offline builds.
All exit codes are listed at the top of [`tools/check_update.py`](../../tools/check_update.py).

## Verify release assets

Releases after v0.1.0 carry `SHA256SUMS` and build provenance for each asset; `gh release verify`
works for releases published after the maintainer enabled immutable releases:

```sh
gh release download vX.Y.Z --repo johnnyjack123/fsguard --dir fsguard-vX.Y.Z
cd fsguard-vX.Y.Z
gh attestation verify SHA256SUMS --repo johnnyjack123/fsguard \
  --signer-workflow johnnyjack123/fsguard/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
sha256sum -c SHA256SUMS                       # PowerShell: Get-FileHash -Algorithm SHA256 <file>
gh release verify vX.Y.Z --repo johnnyjack123/fsguard
gh release verify-asset vX.Y.Z Fsguard.X.Y.Z.nupkg --repo johnnyjack123/fsguard
```

v0.1.0 has neither. Its assets had these SHA-256 values on 2026-12-24:
`d4ba03434e936d2216fe492da30c151a06b7acdc9ee539a2b0869b0e55140f94` `Fsguard.0.1.0.nupkg`,
`00226161ac1427df144d3c8b24489bf3bdd12058bbb44111c1fc0f0753b67bba` `Fsguard.0.1.0.snupkg`.
