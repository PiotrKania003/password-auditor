import math
import string
from enum import Enum

class EntropyCategory(Enum):
    VERY_WEAK = "Very weak"
    WEAK = "Weak"
    MODERATE = "Moderate"
    STRONG = "Strong"
    VERY_STRONG = "Very strong"

def classify_char(char):
    if char in string.ascii_uppercase:
        return "upper"
    elif char in string.ascii_lowercase:
        return "lower"
    elif char in string.digits:
        return "digit"
    else:
        return "special"

def classify_password(password):
    classes = set()
    for char in password:
        classes.add(classify_char(char))
    return classes

def class_sum(classes):
    total = 0
    if len(classes) == 0:
        return total
    for state in classes:
        if state == "upper" or state == "lower":
            total += 26
        if state == "digit":
            total += 10
        if state == "special":
            total += 33
    return total

def calculate_entropy(password):
    if len(password) == 0:
        return 0.0
    return len(password) * math.log2(class_sum(classify_password(password)))

def classify_entropy(value):
    if value < 28:
        return EntropyCategory.VERY_WEAK
    elif 28 <= value < 36:
        return EntropyCategory.WEAK
    elif 36 <= value < 60:
        return EntropyCategory.MODERATE
    elif 60 <= value < 128:
        return EntropyCategory.STRONG
    return EntropyCategory.VERY_STRONG