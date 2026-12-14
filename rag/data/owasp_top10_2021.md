---
source: OWASP Top 10:2021
url: https://owasp.org/Top10/
topic: owasp-top10
language: any
---

# OWASP Top 10 (2021) — summary for code reviewers

## A01:2021 Broken Access Control
<!-- owasp_id: A01:2021; cwe_id: CWE-22, CWE-284, CWE-639, CWE-862; url: https://owasp.org/Top10/A01_2021-Broken_Access_Control/ -->
Broken access control means users can act outside their intended permissions: reading other users' records
by changing an id (insecure direct object reference), calling admin endpoints without a role check,
or escaping a directory with `../` path traversal. In code review, look for request handlers that load an
object by id without checking that it belongs to the caller, routes missing an authorization decorator,
and file paths built from user input.
Prevention: deny by default; enforce authorization on the server for every request, not only in the UI;
check ownership when loading records; resolve file paths and confirm they stay inside an allowed base
directory; log access-control failures and rate-limit them.

## A02:2021 Cryptographic Failures
<!-- owasp_id: A02:2021; cwe_id: CWE-259, CWE-295, CWE-327, CWE-328, CWE-330, CWE-916; url: https://owasp.org/Top10/A02_2021-Cryptographic_Failures/ -->
Cryptographic failures expose sensitive data through weak or missing cryptography: passwords hashed with
MD5 or SHA-1, data sent over plain HTTP, TLS certificate verification disabled, hard-coded keys, or
security tokens generated with a non-cryptographic random number generator.
Prevention: classify sensitive data and encrypt it in transit (TLS) and at rest; hash passwords with a slow,
salted algorithm (bcrypt, scrypt, Argon2, PBKDF2); never disable certificate verification; generate tokens
with a CSPRNG (Python `secrets`); keep keys in a key management service such as Azure Key Vault.

## A03:2021 Injection
<!-- owasp_id: A03:2021; cwe_id: CWE-77, CWE-78, CWE-79, CWE-89, CWE-94; url: https://owasp.org/Top10/A03_2021-Injection/ -->
Injection happens when untrusted data is sent to an interpreter as part of a command or query: SQL built
with string formatting, shell commands built from user input, `eval`/`exec` on request data, or template
and LDAP queries assembled by concatenation. An attacker can then read or change data or run commands.
Prevention: keep data separate from commands. Use parameterised queries or an ORM, pass argument lists
to subprocess without a shell, never evaluate input as code, validate input against an allow-list, and
escape output for its context (HTML, shell, SQL identifiers). Static analysis flags most string-built queries.

## A04:2021 Insecure Design
<!-- owasp_id: A04:2021; cwe_id: CWE-209, CWE-256, CWE-501; url: https://owasp.org/Top10/A04_2021-Insecure_Design/ -->
Insecure design is a missing or ineffective security control at the design level, which no amount of
correct implementation can fix: no rate limiting on password reset, business flows that trust client-side
prices, or recovery questions as the only second factor.
Prevention: threat-model critical flows, use secure design patterns and reference architectures, write
abuse-case tests, and add limits (rate, quantity, time) to every sensitive operation.

## A05:2021 Security Misconfiguration
<!-- owasp_id: A05:2021; cwe_id: CWE-16, CWE-489, CWE-611; url: https://owasp.org/Top10/A05_2021-Security_Misconfiguration/ -->
Security misconfiguration covers insecure defaults and settings: debug mode enabled in production,
verbose error pages with stack traces, default accounts, open cloud storage, unnecessary features enabled,
and XML parsers that resolve external entities (XXE).
Prevention: a repeatable hardening process, configuration per environment with debug off in production,
minimal installed features, generic error messages to users, and XML parsing with external entities
disabled (for example `defusedxml` in Python).

## A06:2021 Vulnerable and Outdated Components
<!-- owasp_id: A06:2021; cwe_id: CWE-1104, CWE-1395; url: https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/ -->
Applications inherit the vulnerabilities of their libraries and frameworks. Unpinned or old dependencies
with published CVEs are a common entry point.
Prevention: keep an inventory of dependencies with pinned versions, scan them continuously (pip-audit,
Dependabot, Trivy), subscribe to advisories, upgrade to fixed versions promptly, and remove unused packages.
A vulnerable dependency with a known fix should be treated as a major finding.

## A07:2021 Identification and Authentication Failures
<!-- owasp_id: A07:2021; cwe_id: CWE-287, CWE-384, CWE-798; url: https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/ -->
Authentication failures let attackers impersonate users: hard-coded credentials, weak or default
passwords, missing brute-force protection, session ids that are not rotated on login, and credentials in
source control.
Prevention: never hard-code credentials (load them from Key Vault or environment variables and rotate
any that leaked); use multi-factor authentication; limit failed logins; rotate session ids after login;
use a well-tested identity provider rather than custom authentication.

## A08:2021 Software and Data Integrity Failures
<!-- owasp_id: A08:2021; cwe_id: CWE-502, CWE-829, CWE-494; url: https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/ -->
Integrity failures occur when code or data is trusted without verification: deserialising untrusted data
with `pickle` or unsafe YAML, auto-updates without signature checks, and CI/CD pipelines that pull
unverified dependencies.
Prevention: never deserialise untrusted input with formats that can instantiate objects; use JSON or
`yaml.safe_load`; sign and verify artefacts; pin dependencies with hashes; protect the build pipeline.

## A09:2021 Security Logging and Monitoring Failures
<!-- owasp_id: A09:2021; cwe_id: CWE-532, CWE-778; url: https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/ -->
Without logging and alerting, attacks go unnoticed. The opposite failure also matters: logging passwords,
tokens or personal data creates a new leak.
Prevention: log authentication and access-control events with enough context, centralise logs, alert on
suspicious patterns, and mask secrets and personal data before writing logs.

## A10:2021 Server-Side Request Forgery
<!-- owasp_id: A10:2021; cwe_id: CWE-918; url: https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/ -->
SSRF happens when an application fetches a URL supplied by the user, letting attackers reach internal
services or cloud metadata endpoints (for example 169.254.169.254).
Prevention: validate URLs against an allow-list of hosts and schemes, resolve and block private and
link-local address ranges, disable redirects or re-validate after them, and segment the network so the
application cannot reach sensitive internal endpoints.
