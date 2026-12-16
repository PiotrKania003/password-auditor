import string
from dataclasses import dataclass
from enum import Enum

class Algorithm(Enum):
    SHA1 = "SHA1"
    NTLM = "NTLM"

@dataclass(frozen=True)
class HashRecord:
    line_number: int
    username: str | None
    hash_value: str | None
    algorithm: Algorithm | None

@dataclass(frozen=True)
class LoadError:
    line_number: int
    content: str
    reason: str

def hexdigits_checker(str_hexdigit):
    if str_hexdigit is None:
        return None
    if str_hexdigit == "" or type(str_hexdigit) != str:
        return False
    for i in str_hexdigit:
        if i not in string.hexdigits:
            return False
    return True

def detect_algorithm(hash_value):
    if len(hash_value) == 32:
        return Algorithm.NTLM
    if len(hash_value) == 40:
        return Algorithm.SHA1
    return None

def parse_line(line, line_number, forced=None):
    value = line.strip()
    if value == "":
        return None
    parts = value.rsplit(":", 1)
    if len(parts) == 2:
        username = parts[0]
        hash_value = parts[1].lower()
    else:
        username = None
        hash_value = parts[0].lower()
    algorithm = detect_algorithm(hash_value)
    if not hexdigits_checker(hash_value):
        return LoadError(line_number, value[:50], "Provided string is not a hash")
    if algorithm is None:
        return LoadError(line_number, value[:50], "Provided hash is not supported")
    if forced is not None:
        if forced != algorithm:
            return LoadError(line_number, value[:50], "Detected algorithm do not match forced one")
    return HashRecord(line_number, username, hash_value, algorithm)

def load_file(file_path, forced=None):
    records = []
    errors = []
    with open(file_path, encoding="utf-8-sig", errors="replace") as f:
        for number, line in enumerate(f, start=1):
            parsed = parse_line(line, number, forced)
            if isinstance(parsed, LoadError):
                errors.append(parsed)
            if isinstance(parsed, HashRecord):
                records.append(parsed)
    return records, errors