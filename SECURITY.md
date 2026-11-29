# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | ✅        |
| < 1.0   | ❌        |

## Reporting a Vulnerability

lgw-box runs as root on your VPS and exposes a web panel, so please report
security issues responsibly. **Do not open a public issue for a vulnerability.**

- Email: admin@lgwu.net (subject: `[lgw-box security] <short description>`)
- Or open a private security advisory on GitHub (Security → Advisories).

Please include:

1. A description of the issue and its impact.
2. Steps to reproduce (or a proof of concept).
3. The version/commit you tested against.
4. Any suggested fix, if you have one.

We will acknowledge your report within 3 working days, confirm the issue,
and coordinate a fix and disclosure timeline with you. Credit will be given
in the release notes unless you ask to remain anonymous.

## Scope Notes

- The web panel listens on `0.0.0.0` by default and runs as root. Restrict
  access with a cloud security group, firewall, or VPN. HTTP (plaintext)
  mode is for LAN use only; never expose it on the public internet.
- sing-box binaries are downloaded from GitHub releases and verified by
  SHA256 checksum. If a checksum mismatch occurs, installation stops.
- Credentials (UUIDs, passwords, Reality keys, TLS private keys) live under
  `/etc/lgw-box` with `0700` directories and `0600` files. Keep that host
  free of untrusted local users and do not share snapshots/backups that
  include it.
