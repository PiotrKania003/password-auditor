import math
import string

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
    else:
       return len(password) * math.log2(class_sum(classify_password(password)))