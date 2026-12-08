from pwaudit.entropy import classify_char, classify_password
import pytest

@pytest.mark.parametrize("char, expected", [
    ("a", "lower"),
    ("A", "upper"),
    ("1", "digit"),
    ("@", "special"),
    ("ą", "special"),
    (" ", "special"),
])
def test_classify_char(char, expected):
    assert classify_char(char) == expected

@pytest.mark.parametrize("password, expected", [
    ("password", {"lower"}),
    ("PASSWORD", {"upper"}),
    ("123456", {"digit"}),
    ("@@@@@", {"special"}),
    ("pass12@", {"lower", "digit", "special"}),
    ("paSS12@", {"lower", "upper", "digit", "special"}),
    ("", set()),
    ("ą", {"special"})
])
def test_classify_password(password, expected):
    assert classify_password(password) == expected