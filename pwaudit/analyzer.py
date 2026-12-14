from pwaudit.classifier import classify_risk
from pwaudit.entropy import calculate_entropy, classify_entropy
from pwaudit.models import AnalysisResult


def analyze(password, is_cracked, hibp_count):
    entropy_bits = None
    entropy_category = None
    if is_cracked and password is None:
        raise ValueError("Password assigned as cracked must be provided")
    if password is not None:
        entropy_bits = calculate_entropy(password)
        entropy_category = classify_entropy(entropy_bits)
    risk_category = classify_risk(is_cracked, hibp_count)

    return AnalysisResult(
        is_cracked=is_cracked,
        hibp_count=hibp_count,
        risk_category=risk_category,
        entropy_bits=entropy_bits,
        entropy_category=entropy_category
    )