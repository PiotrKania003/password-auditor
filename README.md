# pwaudit

A library for auditing passwords and hashes (SHA1 / NTLM).

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

It supports parsing hash files, calculating password entropy, and classifying risk based on crack status and the number of appearances in the Have I Been Pwned (HIBP) database.

## Table of Contents

- [Features](#features)
  - [Hash loading (`loader`)](#hash-loading-loader)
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

- Supported formats: `hash` and `username:hash`
- Algorithms: **SHA1** (40 hex characters) and **NTLM** (32 hex characters)
- Hex and length validation
- Returns `HashRecord` or `LoadError`

### Password entropy (`entropy`)

Character classes: uppercase letters, lowercase letters, digits, special characters.

Formula: \( H = L \times \log_2(N) \), where \( L \) is the password length and \( N \) is the size of the alphabet of used character classes.

This is a theoretical estimate based on the assumed character set. It does not account for predictable patterns or common password choices.

| Entropy (bits) | Category     |
|----------------|--------------|
| < 28           | Very weak    |
| 28 – 35.9      | Weak         |
| 36 – 59.9      | Moderate     |
| 60 – 127.9     | Strong       |
| ≥ 128          | Very strong  |

### Risk classification (`classifier`)

| is_cracked | hibp_count | Risk category   |
|------------|------------|-----------------|
| True       | > 0        | **Critical**    |
| True       | 0          | **Weak**        |
| False      | > 0        | **Compromised** |
| False      | 0          | **No matches**  |

### Analysis (`analyzer`)

The `analyze(password, is_cracked, hibp_count)` function returns an `AnalysisResult` object containing:
- crack status
- HIBP occurrence count
- risk category
- entropy (bits + category)

## Installation

```bash
git clone https://github.com/<your-username>/pwaudit.git
cd pwaudit
pip install -r requirements.txt
```

## Usage

```python
from pwaudit.loader import parse_line
from pwaudit.analyzer import analyze
from pwaudit.entropy import calculate_entropy, classify_entropy
from pwaudit.classifier import classify_risk

# Parse a hash line
record = parse_line("jkowalski:5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", 1)
print(record)

# Entropy
bits = calculate_entropy("Kanapka12@")
print(bits)                    # ~65.70
print(classify_entropy(bits))  # Strong

# Risk
risk = classify_risk(is_cracked=True, hibp_count=9659354)
print(risk)  # Critical

# Full analysis
result = analyze(password="password", is_cracked=True, hibp_count=9659354)
print(result.risk_category)     # Critical
print(result.entropy_category)  # Moderate
```

## Project structure

```
pwaudit/
├── analyzer.py      # Main analysis function
├── classifier.py    # Risk classification
├── entropy.py       # Entropy calculation and classification
├── loader.py        # Hash parsing
├── models.py        # AnalysisResult data model
└── __init__.py

tests/
├── test_analyzer.py
├── test_classifier.py
├── test_entropy.py
├── test_loader.py
├── test_models.py
├── test_hashing.py
└── test_sanity.py
```

## Tests

```bash
pytest
# or with more details
pytest -v
```

## Requirements

- Python ≥ 3.10
- Main dependencies: `pycryptodome`, `requests`, `pytest`

Full list in `requirements.txt`.

## Security and limitations

- The current analysis functions receive `is_cracked` and `hibp_count` as input parameters. Dictionary-based password checking and HIBP lookups are not integrated yet.
- HIBP integration is planned to use the **k-anonymity** model: only a partial hash prefix is sent to the service, and the full hash is compared locally against the returned suffixes. The full password hash should not be sent to HIBP.
- The entropy value is a theoretical estimate based on character classes and does not guarantee that a password is resistant to guessing or cracking.
- Do not use real passwords or sensitive production credentials in examples, tests, logs, or issue reports.

## Ongoing

Planned features currently under development:

- **File-based password analysis** – load and process hashes from a file
- **Dictionary attack** – crack passwords using a user-provided dictionary (source of `is_cracked`)
- **HIBP integration** – check hash occurrences in the Have I Been Pwned database using the k-anonymity model (source of `hibp_count`)
- **HTML report** – generate analysis results as an HTML file

## Contributing

Contributions, bug reports, and feature suggestions are welcome.

Before submitting a pull request, make sure that the tests pass:

```bash
pytest
```

## License

MIT
