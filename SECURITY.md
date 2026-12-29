# Security policy

## Scope and intended use

Authorized Security Lab is a **defensive, bounded assessment tool** for
systems you own or are explicitly authorized to test (your lab, your
production assets with written approval, CTF/research ranges you control).

It intentionally does **not** provide:

- exploit development or delivery,
- payload delivery or remote command execution,
- credential theft, persistence, or lateral-movement automation.

If a feature request crosses that line, it will be declined or redesigned as
a safe, non-destructive validation (for example "detect the vulnerable
configuration" instead of "exploit it").

## Reporting a vulnerability

Please open a private security advisory on GitHub, or contact the maintainer
through the repository owner profile. Do not file public issues for
vulnerabilities in this tool itself until a fix is available.

Include: affected version, reproduction steps with a lab target only, and
the impact you observed.

## Hardening notes for operators

- Keep the listener (`listeners`) on loopback (`127.0.0.1`) unless your lab
  design requires otherwise; it stores only cooperative hello metadata.
- Treat `.aslab/state.json` and exported reports as sensitive: they contain
  your asset inventory and findings.
- API keys from `ApiKeyStore` are shown once at creation and stored hashed;
  rotate and revoke (`revoke`) promptly.
- Run `aslab doctor` before an engagement to confirm configuration and
  module health.
