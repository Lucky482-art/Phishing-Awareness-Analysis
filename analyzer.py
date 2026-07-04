import re

# Common phishing keywords
PHISHING_KEYWORDS = [
    "urgent",
    "verify",
    "account",
    "password",
    "bank",
    "click here",
    "login",
    "update",
    "confirm",
    "limited time",
    "winner",
    "congratulations",
    "gift",
    "free",
    "claim",
    "invoice",
    "payment",
    "security alert",
    "otp"
]

# Suspicious URL patterns
URL_PATTERN = r"(https?://[^\s]+|www\.[^\s]+)"


def analyze_message(message):
    message_lower = message.lower()

    red_flags = []

    # Check keywords
    for keyword in PHISHING_KEYWORDS:
        if keyword in message_lower:
            red_flags.append(f"Suspicious keyword found: '{keyword}'")

    # Check URLs
    urls = re.findall(URL_PATTERN, message)

    if urls:
        for url in urls:
            red_flags.append(f"Suspicious link detected: {url}")

    # Too many exclamation marks
    if message.count("!") >= 3:
        red_flags.append("Too many exclamation marks")

    # Urgency
    urgency_words = [
        "immediately",
        "urgent",
        "now",
        "today",
        "asap"
    ]

    for word in urgency_words:
        if word in message_lower:
            red_flags.append("Creates a sense of urgency")
            break

    # Decide risk
    if len(red_flags) >= 5:
        risk = "HIGH RISK"
    elif len(red_flags) >= 2:
        risk = "SUSPICIOUS"
    else:
        risk = "SAFE"

    return risk, red_flags