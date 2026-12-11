# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |
| older | no |

While the project is below 1.0, only the latest 0.x minor version gets security fixes.

## Report a vulnerability

Do not open a public issue or discussion for a security problem.

Use GitHub private vulnerability reporting: open the repository, go to the Security tab and choose "Report a vulnerability" ([direct link](https://github.com/sv222/gpu-blackbox/security/advisories/new)).

Please include the version (`gpu-blackbox --version`), your kernel and distribution, the steps to reproduce, and what an attacker can do. Do not attach real bundles with secrets from production nodes.

## What to expect

- We confirm that we received your report within 7 days.
- We tell you our assessment and a plan within 14 days.
- We aim to ship a fix within 90 days, and sooner for serious problems. We credit you in the release notes unless you prefer not to be named.
- We publish an advisory when a fix is released.

## Scope

In scope: the `gpu-blackbox` binary, the container image, the Helm chart and manifests in `deploy/`, and the files the daemon writes.

Examples of interest: reading data the daemon should not read (for example `environ` in the default setup), secrets that pass the redaction rules in the default setup, files written with wrong permissions, and crashes caused by a crafted kernel log line or `/proc` content.

Out of scope: problems that need an attacker who is already root on the node, and the documented limits of secret masking under the opt-in `cmdline_policy = "full"` (see "Limits of secret masking" in the README).
