# Releasing fsguard

## Checklist

1. Add the version's section to `CHANGELOG.md`. A security fix gets a `### Security` section; the
   release title then gets `[security]`, and `tools/check_update.py` fails consumer builds that
   pin an older version.
2. Set the same version in `rust/Cargo.toml`, `python/pyproject.toml`,
   `python/src/fsguard/__init__.py`, `package.json`, `cpp/CMakeLists.txt`, `dart/pubspec.yaml`,
   `csharp/src/Fsguard/Fsguard.csproj`, `tools/bypass_scan.py` and `tools/check_update.py`
   (`tools/tests/test_versions.py` checks that they agree), and also in
   `cpp/include/fsguard/fsguard.hpp`, `dart/lib/src/confinement.dart` (`_version`),
   `python/src/fsguard/testing.py` (`_VERSION`) and `package-lock.json`, which that test does not
   check yet. Merge to `main` and wait for green CI. Work branches get CI only through their pull
   requests; `main` runs it on push. When the macOS arm64 runners have no capacity, run
   `system.yml` by hand with `macos_runner=macos-15-intel`.
3. Tag that commit and push only the tag. The tag must be `vX.Y.Z` without a suffix; the release
   workflow refuses anything else.

   ```sh
   git tag -a vX.Y.Z -m "fsguard vX.Y.Z" && git push origin vX.Y.Z
   ```

4. The [release workflow](../.github/workflows/release.yml) builds `Fsguard.X.Y.Z.nupkg`,
   `Fsguard.X.Y.Z.snupkg` and `fsguard-X.Y.Z.tgz`, writes `SHA256SUMS`, signs build provenance
   for all four files in a separate job, and publishes the release with them (gh creates a draft,
   uploads, then publishes). It never replaces an asset: a tag that already has a release, even a
   draft, stops it, and so does a tag that moved after the build. If a run failed and left a draft
   behind, delete the draft before running it again.
5. [Verify the release](#verify-a-release).
6. Update the pins in `README.md` and `docs/consumer/` to the new tag and its commit
   (`git rev-parse vX.Y.Z^{commit}`).

Never move or delete a published tag; publish a new patch release instead. Titles and notes stay
editable even on immutable releases: never remove the security marker from a published one.

## Repository settings (owner only)

Agents and workflows do not change repository settings. The owner enables these once, before the
next release; both were enabled before 1.0. Immutability only applies to releases published
afterwards; v0.1.0 stays mutable.

1. **Tag ruleset for `v*`.** Settings → Rules → Rulesets → New ruleset → New tag ruleset: name
   `release tags`, enforcement status *Active*, no bypass list, target tags → Add target →
   Include by pattern `v*`; rules *Restrict updates*, *Restrict deletions*, *Block force pushes*;
   Create. Or:

   ```sh
   gh api -X POST repos/johnnyjack123/fsguard/rulesets --input - <<'JSON'
   {
     "name": "release tags",
     "target": "tag",
     "enforcement": "active",
     "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
     "rules": [{ "type": "update" }, { "type": "deletion" }, { "type": "non_fast_forward" }]
   }
   JSON
   ```

   Optionally a second tag ruleset with *Restrict creations* for `v*` and *Repository admin* in
   its bypass list, so that only admins can create release tags. A bypass list on the first
   ruleset would let those actors move tags again.
2. **Immutable releases.** Settings → General → Releases → *Enable release immutability*. Or:

   ```sh
   gh api -X PUT repos/johnnyjack123/fsguard/immutable-releases
   ```

Check both:

```sh
gh api repos/johnnyjack123/fsguard/rulesets --jq '.[] | {id, name, target, enforcement}'
gh api repos/johnnyjack123/fsguard/rulesets/<id> --jq '{conditions, bypass_actors, rules: [.rules[].type]}'
gh api repos/johnnyjack123/fsguard/immutable-releases    # "enabled": true
```

## Verify a release

```sh
gh release view vX.Y.Z --repo johnnyjack123/fsguard --json isImmutable,assets \
  --jq '{isImmutable, assets: [.assets[].name]}'
git ls-remote https://github.com/johnnyjack123/fsguard 'refs/tags/vX.Y.Z*'   # ^{} line: the tagged commit
gh release download vX.Y.Z --repo johnnyjack123/fsguard --dir "fsguard-vX.Y.Z" && cd "fsguard-vX.Y.Z"
sha256sum -c SHA256SUMS
for f in *; do
  gh attestation verify "$f" --repo johnnyjack123/fsguard \
    --signer-workflow johnnyjack123/fsguard/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
done
gh release verify vX.Y.Z --repo johnnyjack123/fsguard
gh release verify-asset vX.Y.Z Fsguard.X.Y.Z.nupkg --repo johnnyjack123/fsguard
```

Expect `isImmutable: true`, four assets (`Fsguard.X.Y.Z.nupkg`, `Fsguard.X.Y.Z.snupkg`,
`fsguard-X.Y.Z.tgz`, `SHA256SUMS`), `OK` for every line of `SHA256SUMS`, and a verified
attestation for every file. Consumers verify the same way
([`docs/consumer/README.md`](consumer/README.md)).
