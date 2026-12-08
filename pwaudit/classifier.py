import string
from enum import Enum

class RiskCategory(Enum):
    KRYTYCZNE = "Krytyczne"
    SLABE = "Słabe"
    SKOMPROMITOWANE = "Skompromitowane"
    BRAK_DOPASOWAN = "Brak dopasowań"

def classify_risk(is_cracked, hibp_count):
    if hibp_count is None:
        return None
    elif is_cracked and hibp_count > 0:
        return RiskCategory.KRYTYCZNE
    elif is_cracked and hibp_count == 0:
        return RiskCategory.SLABE
    elif not is_cracked and hibp_count > 0:
        return RiskCategory.SKOMPROMITOWANE
    else:
        return RiskCategory.BRAK_DOPASOWAN