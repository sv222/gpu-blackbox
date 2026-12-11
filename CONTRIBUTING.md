# Contributing to gpu-blackbox

Thank you for helping. This page says how to build, test and propose a change.

## Before you start

- Bugs and feature ideas: open an issue and pick a form.
- Questions: use [GitHub Discussions](https://github.com/sv222/gpu-blackbox/discussions).
- Security problems: do not open an issue. Follow [SECURITY.md](SECURITY.md).
- Large changes: open an issue first, so we can agree on the idea before you write code.

## Build and test

You need Rust 1.100 or newer on Linux (`rust-toolchain.toml` selects the stable toolchain with `clippy` and `rustfmt`). The code reads `/proc`, `/sys` and `/dev/kmsg`, so it builds and tests on Linux only.

```
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

All three must pass. CI runs the same commands, plus `cargo deny check`, a build with the minimum Rust version and the Helm checks in `.github/workflows/ci.yml`.

Notes:

- The tests need no GPU and no root. They read fake `/proc` and `/sys` trees under `tests/fixtures/`.
- `mock-nvml` (in `crates/mock-nvml`) is a fake NVML library. The integration tests build it when it is missing. To build it yourself: `cargo build -p mock-nvml`.
- The golden outputs in `tests/golden/` are the reference results of the replay scenarios. A change that alters them must say why in the pull request.
- If you change the `incident.json` fields, regenerate the schema with `cargo run --locked -- schema > docs/schema/incident-v1.json`. Changes inside schema v1 must be additive.
- To run the fuzz target you need nightly Rust and `cargo-fuzz`: `cargo +nightly fuzz run kmsg_classify` from the repository root.

## Code rules

- Follow the style of the surrounding code. Do not add code comments: names and tests say what the code does.
- A bug fix comes with a test that fails without the fix.
- Wire-format and fault facts (Xid meaning, kernel message formats) need a source: a captured line in `tests/fixtures/` or a link in the docs.
- Keep the daemon safe by default: no network calls, no new reads of process secrets, no writes outside the state dir.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make small commits. Write the subject line in the imperative mood, in one line, for example `Fix the quarantine lift after a reset`. No long bodies.
3. Update the docs and `CHANGELOG.md` (under `[Unreleased]`) when behavior changes.
4. Run the three commands above.
5. Open a pull request and fill in the template.

## License of contributions

gpu-blackbox is `MIT OR Apache-2.0`. Inbound equals outbound: when you submit a contribution, it is licensed under the same two licenses, without extra terms. There is no CLA and no DCO sign-off.

## Conduct

Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).
