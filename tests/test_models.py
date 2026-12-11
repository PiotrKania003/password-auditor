from dataclasses import FrozenInstanceError

import pytest
from pwaudit.models import AnalysisResult
from pwaudit.classifier import classify_risk, RiskCategory
from pwaudit.entropy import classify_entropy, calculate_entropy, EntropyCategory

def test_correct_analysis_result():
    k = AnalysisResult(
        is_cracked= True,
        hibp_count= 12,
        risk_category = RiskCategory.KRYTYCZNE,
        entropy_bits = 37.603,
        entropy_category = EntropyCategory.UMIARKOWANA
    )
    assert k.is_cracked == True
    assert k.hibp_count == 12
    assert k.risk_category == RiskCategory.KRYTYCZNE
    assert k.entropy_bits == 37.603
    assert k.entropy_category == EntropyCategory.UMIARKOWANA

def test_result_without_password_analysis_result():
    k = AnalysisResult(
        is_cracked= False,
        hibp_count= 0,
        risk_category = RiskCategory.BRAK_DOPASOWAN,
        entropy_bits = None,
        entropy_category = None
    )
    assert k.is_cracked == False
    assert k.hibp_count == 0
    assert k.risk_category == RiskCategory.BRAK_DOPASOWAN
    assert k.entropy_bits is None

def test_hibp_error_analysis_result():
    k = AnalysisResult(
        is_cracked= True,
        hibp_count= None,
        risk_category = None,
        entropy_bits = 37.603,
        entropy_category = EntropyCategory.UMIARKOWANA
    )
    assert k.is_cracked is True
    assert k.hibp_count is None
    assert k.risk_category is None


def test_result_is_immutable_analysis_result():
    k = AnalysisResult(
        is_cracked=True,
        hibp_count=None,
        risk_category=None,
        entropy_bits=37.603,
        entropy_category=EntropyCategory.UMIARKOWANA
    )
    with pytest.raises(FrozenInstanceError):
        k.hibp_count = 10

def test_equality_analysis_result():
    k = AnalysisResult(
        is_cracked=True,
        hibp_count=None,
        risk_category=None,
        entropy_bits=37.603,
        entropy_category=EntropyCategory.UMIARKOWANA
    )
    assert k == AnalysisResult(
        is_cracked = True,
        hibp_count = None,
        risk_category = None,
        entropy_bits = 37.603,
        entropy_category = EntropyCategory.UMIARKOWANA
    )

def test_inequality_analysis_result():
    k = AnalysisResult(
        is_cracked=True,
        hibp_count=None,
        risk_category=None,
        entropy_bits=37.603,
        entropy_category=EntropyCategory.UMIARKOWANA
    )
    assert k != AnalysisResult(
        is_cracked = True,
        hibp_count = None,
        risk_category = None,
        entropy_bits = 37.605,
        entropy_category = EntropyCategory.UMIARKOWANA
    )