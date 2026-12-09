from pwaudit.entropy import classify_char, classify_password, class_sum, calculate_entropy, EntropyCategory, classify_entropy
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

@pytest.mark.parametrize("password, expected", [
    ("password", 37.603),
    ("passWORD", 45.603),
    ("pass1234", 41.359),
    ("pass12@@", 48.868),
    ("paSS12@@", 52.559),
    ("ąąąąąąąą", 40.355),
    ("", 0),
    ("@@@", 15.133),
    ("a", 4.700),
    ("aaAA", 22.802),
    ("pA1@", 26.279),
    ("12345678", 26.575)
])
def test_calculate_entropy(password, expected):
    assert calculate_entropy(password) == pytest.approx(expected, abs=0.001)

@pytest.mark.parametrize("value, expected", [
    (0, EntropyCategory.BARDZO_SLABA),
    (27.9, EntropyCategory.BARDZO_SLABA),
    (28, EntropyCategory.SLABA),
    (35.9, EntropyCategory.SLABA),
    (36, EntropyCategory.UMIARKOWANA),
    (59.9, EntropyCategory.UMIARKOWANA),
    (60, EntropyCategory.SILNA),
    (127.9, EntropyCategory.SILNA),
    (128, EntropyCategory.BARDZO_SILNA),
    (256, EntropyCategory.BARDZO_SILNA)
])
def test_classify_entropy(value, expected):
    assert classify_entropy(value) == expected