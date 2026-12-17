from pwaudit.classifier import classify_risk, RiskCategory
import pytest

@pytest.mark.parametrize("is_cracked, hibp_count, expected", [
    (True, 1, RiskCategory.CRITICAL),
    (True, 1827, RiskCategory.CRITICAL),
    (True, 0, RiskCategory.WEAK),
    (False, 1, RiskCategory.COMPROMISED),
    (False, 124124, RiskCategory.COMPROMISED),
    (False, 0, RiskCategory.NO_MATCH),
    (True, None, None),
    (False, None, None)
])

def test_classifier(is_cracked, hibp_count, expected):
    assert classify_risk(is_cracked, hibp_count) == expected

