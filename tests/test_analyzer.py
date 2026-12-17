import pytest
from pwaudit.analyzer import analyze
from pwaudit.entropy import EntropyCategory
from pwaudit.classifier import RiskCategory

@pytest.mark.parametrize("password, is_cracked, hibp_count, risk, bits, entropy", [
    ("password", True, 9659354,
     RiskCategory.CRITICAL, 37.6035, EntropyCategory.MODERATE),
    ("password", True, 0,
     RiskCategory.WEAK, 37.6035, EntropyCategory.MODERATE),
    (None, False, 0,
     RiskCategory.NO_MATCH, None, None),
    (None, False, 5,
     RiskCategory.COMPROMISED, None, None),
    ("password", True, None,
     None, 37.6035, EntropyCategory.MODERATE),
    (None, False, None,
     None, None, None),
    ("Literabe32!", False, 0,
     RiskCategory.NO_MATCH, 65.6986, EntropyCategory.STRONG),
    ("Literabe32!", False, 5,
     RiskCategory.COMPROMISED, 65.6986, EntropyCategory.STRONG),
    ("", False, 0,
     RiskCategory.NO_MATCH, 0, EntropyCategory.VERY_WEAK)
])
def test_analyze(password, is_cracked, hibp_count, risk, bits, entropy):
    result = analyze(password, is_cracked, hibp_count)
    assert result.is_cracked is is_cracked
    assert result.hibp_count == hibp_count
    assert result.risk_category == risk
    if bits is None:
        assert result.entropy_bits is None
    else:
        assert result.entropy_bits == pytest.approx(bits, abs=0.0001)
    assert result.entropy_category == entropy

def test_analyze_ValueError():
    with pytest.raises(ValueError):
        analyze(None, True, 0)