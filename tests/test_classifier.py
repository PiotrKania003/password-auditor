from pwaudit.classifier import classify_risk, RiskCategory
import pytest

@pytest.mark.parametrize("is_cracked, hibp_count, expected", [
    (True, 1, RiskCategory.KRYTYCZNE),
    (True, 1827, RiskCategory.KRYTYCZNE),
    (True, 0, RiskCategory.SLABE),
    (False, 1, RiskCategory.SKOMPROMITOWANE),
    (False, 124124, RiskCategory.SKOMPROMITOWANE),
    (False, 0, RiskCategory.BRAK_DOPASOWAN),
    (True, None, None),
    (False, None, None)
])

def test_classifier(is_cracked, hibp_count, expected):
    assert classify_risk(is_cracked, hibp_count) == expected

