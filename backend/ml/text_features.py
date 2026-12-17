
import re
import unicodedata


def normalize_email_text(
    sender: str,
    subject: str,
    body: str
) -> str:
    """
    Normalize email fields into one text document.

    Does not open links or execute email content.
    """

    values = [sender, subject, body]

    cleaned_values = []

    for value in values:

        value = unicodedata.normalize(
            "NFKC",
            value or ""
        )

        # Remove control characters.
        value = "".join(
            char for char in value
            if char in "\n\t" or ord(char) >= 32
        )

        # Normalize whitespace.
        value = re.sub(
            r"\s+",
            " ",
            value
        ).strip()

        cleaned_values.append(value)

    combined_text = (
        "sender " + cleaned_values[0]
        + " subject " + cleaned_values[1]
        + " body " + cleaned_values[2]
    )

    return combined_text


def get_email_indicators(
    sender: str,
    subject: str,
    body: str
) -> list[str]:
    """
    Return basic explainable indicators.

    These are heuristic indicators, not proof of phishing.
    """

    indicators = []

    combined = f"{subject} {body}".lower()

    suspicious_phrases = [
        "verify your account",
        "account suspended",
        "confirm your password",
        "urgent action required",
        "unusual activity",
        "payment failed",
        "claim your reward",
        "reset your password",
        "account will be closed",
    ]

    for phrase in suspicious_phrases:

        if phrase in combined:

            indicators.append(
                f"Potentially suspicious wording detected: {phrase}."
            )

    if "@" not in sender and sender.strip():

        indicators.append(
            "Sender does not appear to be a standard email address."
        )

    if not subject.strip():

        indicators.append(
            "Email subject is empty."
        )

    if re.search(
        r"https?://",
        body,
        re.IGNORECASE
    ):

        indicators.append(
            "Email body contains one or more URLs."
        )

    if re.search(
        r"\b(password|otp|one-time password)\b",
        combined
    ):

        indicators.append(
            "Email refers to sensitive authentication information."
        )

    if not indicators:

        indicators.append(
            "No predefined suspicious wording indicators detected."
        )

    return indicators
