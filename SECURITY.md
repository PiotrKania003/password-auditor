# Security Policy

## Supported versions

Security fixes are intended for the latest version available on the default
branch. If versioned releases are published, supported releases may be listed
here.

## Reporting a vulnerability

Do not report exploitable vulnerabilities, real passwords, private hashes,
API keys, tokens, or other sensitive material in a public issue.

Use GitHub's **Private vulnerability reporting** feature for this repository,
if it is enabled. If it is unavailable, contact the repository maintainer
through a private contact method listed on the maintainer's GitHub profile.
Do not include sensitive data in a public issue.

When reporting a potential vulnerability, include where possible:

- A concise description and potential impact.
- The affected version, commit, or branch.
- Relevant environment and configuration details.
- Minimal reproduction steps using synthetic or sanitized data.
- Any suggested mitigation.

Please allow reasonable time for investigation and remediation before public
disclosure. The maintainer will make a good-faith effort to review reports and
coordinate a response; no response time or service level is guaranteed.

## Scope

Reports are especially relevant when they concern:

- Unsafe handling of hash or wordlist input.
- Unexpected disclosure of input data, recovered passwords, or audit results.
- Dependency vulnerabilities that materially affect this project.
- Bugs that could cause unintended file access or execution.

This policy does not authorize testing systems or services that you do not own
or have explicit permission to test.

## Sensitive data

Use synthetic examples whenever possible. If a report contains credentials or
secrets, assume they are compromised: revoke or rotate them and avoid
redistributing them in follow-up messages.
