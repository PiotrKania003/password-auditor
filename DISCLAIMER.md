# Disclaimer

## Purpose and authorized use

`pwaudit` is an educational project for learning about password-hash formats,
offline password auditing, password entropy, and risk classification.

Use this software only on hashes that you are legally entitled to access and
explicitly authorized to audit, such as hashes from your own test environment
or an assessment for which you have permission. Possession of a hash file does
not, by itself, establish authorization to analyze its contents.

Do not use this project to obtain unauthorized access to accounts, systems,
networks, or information, or to recover another person's credentials without
appropriate authorization.

## No warranty and limitation of liability

The software is provided under the MIT License on an "AS IS" basis, without
warranty of any kind, express or implied. See [LICENSE](LICENSE) for the full
license terms, including the warranty disclaimer and limitation of liability.

The maintainers do not guarantee that the software or its results are
complete, accurate, secure, or suitable for a particular purpose. Entropy
estimates are theoretical and are not a definitive measure of password
strength.

Nothing in this document excludes or limits liability where such exclusion or
limitation is prohibited by applicable law. This disclaimer does not grant
permission to access or process data for which you lack authorization.

## Data handling

- Treat hash files, recovered plaintext passwords, and audit reports as
  sensitive information.
- Prefer synthetic or otherwise authorized data for testing.
- Do not commit real passwords, production hashes, API keys, tokens, or other
  secrets to this repository.
- Store audit inputs and outputs securely, restrict access, and delete them
  when they are no longer needed.
- Before sending data to an external service, assess whether you are
  authorized to do so and whether the transfer is appropriate.

## Legal context

Users operating in Poland should consider, among other applicable provisions:

- Articles 267–269 and 269a–269b of the Polish Criminal Code (*Kodeks karny*),
  concerning specified forms of unauthorized access, interference with
  information or systems, and certain tools or data intended to enable
  prohibited acts.
- Regulation (EU) 2016/679 (GDPR/RODO), where hashes, recovered credentials,
  or related audit records constitute or can be linked to personal data.
- Other applicable national and EU laws, contractual obligations, and
  organizational security policies.

The applicability of any provision depends on the facts, purpose,
authorization, and manner of use. This section is informational only and is
not legal advice. Consult a qualified legal professional for advice on a
specific situation.

## User responsibility

You are responsible for ensuring that your use of `pwaudit` is lawful,
authorized, and consistent with applicable policies. The project authors do
not encourage unauthorized access, credential theft, or other unlawful
activity.
