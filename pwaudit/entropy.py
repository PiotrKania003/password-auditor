import math
import string
from enum import Enum

class EntropyCategory(Enum):
    BARDZO_SLABA = "Bardzo słaba"
    SLABA = "Słaba"
    UMIARKOWANA = "Umiarkowana"
    SILNA = "Silna"
    BARDZO_SILNA = "Bardzo silna"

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
        return EntropyCategory.BARDZO_SLABA
    elif 28 <= value < 36:
        return EntropyCategory.SLABA
    elif 36 <= value < 60:
        return EntropyCategory.UMIARKOWANA
    elif 60 <= value < 128:
        return EntropyCategory.SILNA
    return EntropyCategory.BARDZO_SILNA