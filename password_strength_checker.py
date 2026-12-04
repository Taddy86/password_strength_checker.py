import re

def check_password_strength(password: str) -> dict:
    """
    Evaluates the strength of a given password based on length, character variety,
    and common weak patterns, returning a classification and actionable feedback.
    """
    score = 0
    feedback = []

    # 1. Length check
    length = len(password)
    if length >= 12:
        score += 2
    elif length >= 8:
        score += 1
        feedback.append("Increase password length to at least 12 characters for stronger protection.")
    else:
        feedback.append("Password is too short. Use at least 8 characters (12+ recommended).")

    # 2. Uppercase letters check
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add at least one uppercase letter (A-Z).")

    # 3. Lowercase letters check
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add at least one lowercase letter (a-z).")

    # 4. Numbers check
    if re.search(r"[0-9]", password):
        score += 1
    else:
        feedback.append("Include at least one numeric digit (0-9).")

    # 5. Special characters check
    if re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=\\/\[\]~`]", password):
        score += 1
    else:
        feedback.append("Include at least one special character (e.g., !, @, #, $, %).")

    # 6. Common weak patterns check
    common_patterns = ["password", "123456", "qwerty", "admin", "letmein", "welcome", "111111"]
    if any(pattern in password.lower() for pattern in common_patterns):
        score = max(0, score - 2)
        feedback.append("Avoid common words or predictable sequences (e.g., 'password', '123456').")

    # Classify strength based on total score (max 6)
    if score <= 2:
        strength = "Weak"
    elif score <= 4:
        strength = "Moderate"
    elif score == 5:
        strength = "Strong"
    else:
        strength = "Very Strong"

    return {
        "strength": strength,
        "score": f"{score}/6",
        "feedback": feedback
    }


def main():
    print("=== Password Strength Checker ===")
    password = input("Enter a password to evaluate: ")

    if not password:
        print("Error: Password cannot be empty.")
        return

    result = check_password_strength(password)

    print(f"\nStrength Rating: {result['strength']} ({result['score']})")
    if result["feedback"]:
        print("Suggestions to improve security:")
        for tip in result["feedback"]:
            print(f" - {tip}")
    else:
        print("Great job! Your password meets all recommended security criteria.")


if __name__ == "__main__":
    main()
