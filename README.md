# pwaudit

A Python library for auditing password hashes (SHA1 / NTLM).

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

It supports parsing hash files, dictionary-based password checking, calculating password entropy, and classifying risk based on crack status and the number of appearances in the Have I Been Pwned (HIBP) database.

## Table of Contents

- [Features](#features)
  - [Hash loading (`loader`)](#hash-loading-loader)
  - [Dictionary attack (`dictionary`)](#dictionary-attack-dictionary)
  - [Password entropy (`entropy`)](#password-entropy-entropy)
  - [Risk classification (`classifier`)](#risk-classification-classifier)
  - [Analysis (`analyzer`)](#analysis-analyzer)
- [Installation](#installation)
- [Usage](#usage)
- [Project structure](#project-structure)
- [Tests](#tests)
- [Requirements](#requirements)
- [Security and limitations](#security-and-limitations)
- [Ongoing](#ongoing)
- [Contributing](#contributing)
- [License](#license)

## Features

### Hash loading (`loader`)

- Supported input formats:
  - `hash`
  - `username:hash`
- Supported algorithms:
  - **SHA1** — 40 hexadecimal characters
  - **NTLM** — 32 hexadecimal characters
- Validates hexadecimal characters and hash length.
- Converts valid lines into `HashRecord` objects and invalid lines into `LoadError` objects.
- `parse_line()` parses a single line.
- `load_file()` reads a file and returns a tuple: `(records, errors)`.
- Both functions accept an optional `forced` algorithm (`Algorithm.SHA1` or `Algorithm.NTLM`) to reject hashes that do not match the selected algorithm.
- Empty lines are skipped.

### Dictionary attack (`dictionary`)

- Checks SHA1 and NTLM hashes against a user-provided wordlist.
- Reads the wordlist line by line, so the entire file does not need to be loaded into memory.
- `crack()` returns a dictionary mapping each matched hash to its plaintext password.
- `apply_results()` maps those matches to the input records and returns a list of `(is_cracked, password)` tuples in the same order as the records. It does **not** modify the `HashRecord` objects.

### Password entropy (`entropy`)

The entropy calculation identifies which of the following character classes occur in a password:

- Uppercase ASCII letters (`A-Z`)
- Lowercase ASCII letters (`a-z`)
- Digits (`0-9`)
- Special characters (any character outside the three ASCII classes above)

The estimated entropy is calculated using:

\[
H = L \times \log_2(N)
\]

where:

- \(L\) is the password length.
- \(N\) is the sum of the sizes of the character classes present in the password.

The implementation uses 26 characters for each letter class, 10 for digits, and 33 for special characters. This is a theoretical estimate based on character classes; it does not account for predictable patterns, common passwords, or other weaknesses in password choice. Non-ASCII characters are treated as special characters.

| Entropy (bits) | Category |
|----------------|----------|
| < 28           | Very weak |
| 28 – < 36      | Weak |
| 36 – < 60      | Moderate |
| 60 – < 128     | Strong |
| ≥ 128          | Very strong |

`classify_entropy()` returns an `EntropyCategory` enum. Its `.value` is the corresponding Polish category name (for example, `Silna`).

### Risk classification (`classifier`)

`classify_risk(is_cracked, hibp_count)` applies the following rules:

| `is_cracked` | `hibp_count` | Risk category |
|--------------|--------------|---------------|
| `True`       | > 0          | Critical |
| `True`       | 0            | Weak |
| `False`      | > 0          | Compromised |
| `False`      | 0            | No matches |
| Any          | `None`       | No classification (`None`) |

The function returns a `RiskCategory` enum. Its `.value` is the corresponding Polish category name (for example, `Krytyczne`).

### Analysis (`analyzer`)

The `analyze(password, is_cracked, hibp_count)` function returns an `AnalysisResult` object containing:

- `is_cracked` — whether the password was found by the dictionary attack.
- `hibp_count` — the number of HIBP occurrences supplied by the caller.
- `risk_category` — the result of risk classification, or `None` when `hibp_count` is `None`.
- `entropy_bits` — calculated entropy, or `None` when no password is supplied.
- `entropy_category` — entropy category, or `None` when no password is supplied.

If `is_cracked=True`, a plaintext `password` must be provided; otherwise, `analyze()` raises `ValueError`.

## Installation

Clone the repository and install its dependencies:

```bash
git clone https://github.com/PiotrKania003/password-auditor.git
cd password-auditor
pip install -r requirements.txt
```

## Usage

### Load hashes from a file

A hash file can contain either one hash per line or `username:hash` entries.

```python
from pwaudit.loader import load_file, Algorithm

records, errors = load_file("hashes.txt")

print(f"Loaded records: {len(records)}")
print(f"Invalid lines: {len(errors)}")

# Optionally require all hashes to use one algorithm:
sha1_records, sha1_errors = load_file(
    "hashes.txt",
    forced=Algorithm.SHA1,
)
```

To parse a single line:

```python
from pwaudit.loader import parse_line

record = parse_line(
    "jkowalski:5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8",
    line_number=1,
)
print(record)
```

### Run a dictionary attack

```python
from pwaudit.loader import load_file
from pwaudit.dictionary import crack, apply_results

records, errors = load_file("hashes.txt")

# found maps each cracked hash to its plaintext password.
found = crack(records, "wordlist.txt")

# Results are returned in the same order as records.
results = apply_results(records, found)
# Example: [(True, "password"), (False, None)]
```

### Calculate entropy

```python
from pwaudit.entropy import calculate_entropy, classify_entropy

bits = calculate_entropy("Kanapka12@")
category = classify_entropy(bits)

print(f"{bits:.2f}")       # 65.70
print(category.value)      # Silna
```

### Classify risk

```python
from pwaudit.classifier import classify_risk

risk = classify_risk(is_cracked=True, hibp_count=9659354)

print(risk.value)  # Krytyczne
```

If `hibp_count` is `None`, `classify_risk()` returns `None`.

### Perform a full analysis

```python
from pwaudit.analyzer import analyze

result = analyze(
    password="password",
    is_cracked=True,
    hibp_count=9659354,
)

print(result.risk_category.value)     # Krytyczne
print(result.entropy_bits)            # 37.603...
print(result.entropy_category.value)  # Umiarkowana
```

The example above uses a known test password only to demonstrate the API. Do not use real credentials in documentation or tests.

## Project structure

```text
pwaudit/
├── analyzer.py      # Main analysis function
├── classifier.py    # Risk classification
├── dictionary.py    # Dictionary-based password checking
├── entropy.py       # Entropy calculation and classification
├── loader.py        # Hash parsing and file loading
├── models.py        # AnalysisResult data model
└── __init__.py

tests/
├── test_analyzer.py
├── test_classifier.py
├── test_dictionary.py
├── test_entropy.py
├── test_hashing.py
├── test_loader.py
├── test_models.py
└── test_sanity.py
```

## Tests

Run the test suite from the repository root:

```bash
pytest
```

For more detailed output:

```bash
pytest -v
```

## Requirements

- Python **3.10 or newer**
- Main dependencies include `pycryptodome`, `requests`, and `pytest`.

The complete, pinned dependency list is maintained in `requirements.txt`.

## Security and limitations

- The library currently supports loading hashes from files, checking them against a supplied wordlist, and passing the results to the analysis and risk-classification functions.
- HIBP lookup is **not integrated yet**. The caller must currently provide `hibp_count` manually.
- The planned HIBP integration is intended to use the **k-anonymity** model: only a partial hash prefix is sent to the service, and the full hash is compared locally against returned suffixes. The full password hash should not be sent to HIBP.
- Entropy is a theoretical estimate based on the character classes present in a password. It does not measure password strength against real-world guessing strategies and does not guarantee resistance to cracking.
- SHA1 and NTLM are legacy hash algorithms. This project audits hashes in those formats; they should not be used to store new passwords.
- Only use the dictionary attack on hashes you are authorized to audit.
- Do not use real passwords or sensitive production credentials in examples, tests, logs, or issue reports.

## Ongoing

Planned features:

- **HIBP integration** — retrieve hash occurrence counts using the k-anonymity model.
- **HTML report** — generate analysis results as an HTML file.

## Contributing

Contributions, bug reports, and feature suggestions are welcome.

Before submitting a pull request, make sure the tests pass:

```bash
pytest
```

## License

MIT
