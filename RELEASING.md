# Releasing

This page is for maintainers.

## Before the tag

1. Pick the version `X.Y.Z` (or `X.Y.Z-rc1` for a release candidate).
2. Set it in every version file:
   - `Cargo.toml` and `Cargo.lock` (run `cargo update -p gpu-blackbox --offline` or `cargo build` to refresh the lock)
   - `crates/mock-nvml/Cargo.toml` and the `mock-nvml` entry in `Cargo.lock`
   - `fuzz/Cargo.lock`
   - `deploy/helm/gpu-blackbox/Chart.yaml` (`appVersion`; bump `version` when the chart changes)
   - `deploy/kubernetes/daemonset.yaml` (the image tag and the version labels; keep it equal to `helm template gpu-blackbox deploy/helm/gpu-blackbox` from Helm v4.3.3, the version CI pins; Helm 3 prints no blank line before `---`)
   - `docs/integrations.md` (the `FROM` line)
   - `README.md` (the `Version X.Y.Z. Linux only.` line)
3. Move the `[Unreleased]` entries in `CHANGELOG.md` under a new `## [X.Y.Z] - YYYY-MM-DD` heading. The release notes are taken from this section. A `-rc` tag uses the section of its own version, or of the base version when there is none.
4. Run `bash scripts/check-version.sh X.Y.Z`. It fails when any file above disagrees.
5. Run `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` and `cargo deny check`.
6. Merge to `main` and wait for CI to pass.

## Dry run

Push a scratch tag such as `v0.0.0-rc1` first (this needs a version bump to `0.0.0-rc1` on a scratch branch, because the release checks the tag against the version files). Check that:

- the Release workflow runs CI, builds both tarballs and publishes a GitHub pre-release with `SHA256SUMS`;
- the image `ghcr.io/<owner>/gpu-blackbox:0.0.0-rc1` exists for `linux/amd64` and `linux/arm64`, and there is no `:latest` for it;
- the `README` install commands work against the pre-release assets.

Then delete the pre-release, the image tag and the scratch tag.

## Tag

```
git tag -a vX.Y.Z -m "gpu-blackbox X.Y.Z"
git push origin vX.Y.Z
```

The Release workflow (`.github/workflows/release.yml`) does the rest:

1. runs the CI workflow on the tag;
2. checks that every version file matches the tag;
3. builds `x86_64` and `aarch64` tarballs (glibc 2.28 baseline) and checks their dynamic dependencies;
4. writes `SHA256SUMS`, build provenance attestations and the release notes from the changelog;
5. publishes the GitHub release (a tag with `-` in it is marked as a pre-release);
6. pushes the multi-arch image to `ghcr.io` with the version tag, and with `latest` only for a tag without `-`.

## After the release

- Download the tarball from the release page on a clean machine and run the README install and `replay` commands.
- Run `gh attestation verify gpu-blackbox-x86_64-unknown-linux-gnu.tar.gz --repo <owner>/gpu-blackbox` to check the provenance.
- Start a new empty `## [Unreleased]` section in `CHANGELOG.md`.
