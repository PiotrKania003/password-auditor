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