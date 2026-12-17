# Ethical Use and Project Scope

## Project purpose

`pwaudit` is an educational project demonstrating selected concepts from
password security and defensive security auditing. Its scope includes parsing
supported password hashes, checking hashes against an operator-supplied
wordlist, estimating password entropy, and classifying audit results.

It is intended for learning, controlled demonstrations, and authorized
security assessments. It is not intended to facilitate unauthorized access
to accounts or systems.

## Scope of the current implementation

The repository code is the authoritative source for features that are actually
implemented. The current documented scope includes:

- Parsing SHA1 and NTLM hash records.
- Reading hash input from files.
- Checking hashes against a wordlist supplied by the user.
- Mapping dictionary-check results back to input records.
- Calculating a theoretical password-entropy estimate.
- Classifying risk using crack status and a caller-supplied HIBP occurrence
  count.
- Producing structured analysis results.

HIBP lookup and HTML report generation have been described as planned
functionality. They must not be represented as implemented until the relevant
code and tests are present.

## Responsible-use principles

1. **Authorization first.** Analyze only hashes you are entitled and explicitly
   authorized to assess. Possession of a file is not proof of permission.
2. **Controlled data.** Prefer synthetic, test, or otherwise approved datasets.
   Do not put real credentials or sensitive production data in examples,
   tests, logs, screenshots, or public issue reports.
3. **Careful handling.** Restrict access to input hashes and recovered
   passwords. Do not disclose recovered credentials.
4. **No harmful deployment.** Do not use the project to access third-party
   accounts, evade access controls, or act outside an agreed assessment scope.
5. **Honest reporting.** Describe implemented capabilities and limitations
   accurately. Do not claim that planned features or safeguards already exist.
6. **Data minimization.** Retain only data necessary for an authorized audit
   and securely dispose of it when no longer needed.

## Design constraints and limitations

`pwaudit` is a small Python library, not a general-purpose, high-performance
password recovery suite.

- Dictionary checking uses a wordlist supplied by the operator; this repository
  does not need to distribute password lists.
- Supported hash algorithms are SHA1 and NTLM. These are legacy algorithms
  and should not be used to store new passwords.
- Entropy is a theoretical estimate based on character classes and does not
  model real-world password-selection behavior.
- HIBP occurrence counts are supplied by the caller unless and until an
  integration is implemented.
- CLI, rule-based candidate generation, mask generation, GPU acceleration,
  candidate limits, and HTML reporting must be considered unimplemented unless
  they are present in the code and covered by tests.

These constraints describe project scope; they do not guarantee that the
software prevents misuse. Future candidate-generation or network features
should be designed with explicit scope, resource limits, privacy considerations,
and tests.

## Educational and Academic Context

`pwaudit` is an educational project designed to demonstrate selected concepts related to password security, hash analysis, and defensive security auditing.

The project may be used as a learning resource, a programming exercise, or supporting material for academic work related to cybersecurity and information security.

Its implementation and documentation aim to promote:
- Understanding of password hashing and hash identification.
- Practical knowledge of offline password auditing.
- Awareness of password strength, entropy, and common security weaknesses.
- Responsible handling of authentication data.
- The importance of authorization and ethical security practices.

The project is independently maintained and does not imply endorsement, approval, or affiliation with any university, academic institution, or research organization.

Anyone using pwaudit in academic work should independently verify the technical claims, cite the project appropriately, and comply with the requirements of their institution.

## Legal and policy context

Users are responsible for complying with applicable law, including relevant
provisions of the Polish Criminal Code and data-protection law such as GDPR
(RODO), where applicable. See [DISCLAIMER.md](DISCLAIMER.md) for context.
This document is not legal advice.

## Maintenance

Update this file whenever the project's purpose, data sources, supported
features, or security-relevant design decisions materially change.
