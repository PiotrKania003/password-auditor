from enum import Enum

class RiskCategory(Enum):
    CRITICAL = "Critical"
    WEAK = "Weak"
    COMPROMISED = "Compromised"
    NO_MATCH = "No matches"

def classify_risk(is_cracked, hibp_count):
    if hibp_count is None:
        return None
    elif is_cracked and hibp_count > 0:
        return RiskCategory.CRITICAL
    elif is_cracked and hibp_count == 0:
        return RiskCategory.WEAK
    elif not is_cracked and hibp_count > 0:
        return RiskCategory.COMPROMISED
    else:
        return RiskCategory.NO_MATCH