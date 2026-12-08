from pwaudit.entropy import classify_char, classify_password, class_sum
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

@pytest.mark.parametrize("password, expected", [
    ("password", 26),
    ("PASSWORD", 26),
    ("passWORD", 52),
    ("pAsSwOrD", 52),
    ("pass123", 36),
    ("pass12@", 69),
    ("paSS12@", 95),
    (" ", 33),
    ("ą", 33),
    ("", 0)
])
def test_class_sum(password, expected):
    assert class_sum(classify_password(password)) == expected