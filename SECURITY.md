# Security Policy

This repository follows the main Busbar security policy
([SECURITY.md](https://github.com/GetBusbar/busbar/blob/dev/SECURITY.md)) and
[threat model](https://github.com/GetBusbar/busbar/blob/dev/THREAT_MODEL.md), maintained in the
core repository. Supported versions and release flow are described there.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public issues, pull
requests, or discussions.**

Instead, report privately through either channel:

- Email **security@getbusbar.com**, or
- GitHub's [private vulnerability reporting](https://github.com/GetBusbar/terraform-provider-busbar/security/advisories/new)
  (the **Security** tab on the repository).

The **security contact** for this project is the Busbar maintainer, **Matthew Jackson**, who owns
the disclosure queue and this policy and monitors **security@getbusbar.com**.

Please include:

- A description of the issue and its potential impact.
- Steps to reproduce (proof-of-concept if available).
- Affected version / commit.
- Any suggested mitigation.

We aim to **acknowledge your report within 48 hours**, work with you on a fix, and
coordinate disclosure timing. Confirmed vulnerabilities are published as
[GitHub Security Advisories](https://github.com/GetBusbar/terraform-provider-busbar/security/advisories),
through which we request and issue **CVE** identifiers. We credit reporters who wish to be
credited once a fix is released.

### Safe harbor

We support good-faith security research. If you make a genuine effort to comply with this
policy while investigating an issue, we will consider your research authorized, we will not
pursue or support legal action against you for it, and we will work with you to understand
and resolve the issue quickly. Good faith means: you report privately through the channels
above and give us a reasonable time to remediate before any disclosure; you only interact
with accounts and systems you own or have explicit permission to test; you do not access,
modify, delete, or exfiltrate data that is not yours; and you avoid privacy violations,
service degradation, and data destruction. This authorization covers your research activity
only; it is not a waiver of any third party's rights, and it does not authorize testing
against systems operated by our users or other parties.

## Scope

This policy covers the Terraform provider for Busbar, including how it handles admin tokens, TLS and mTLS settings, and sensitive values in state. Issues in the Busbar gateway itself are covered by the
[main policy](https://github.com/GetBusbar/busbar/blob/dev/SECURITY.md).
