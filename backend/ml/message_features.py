
import re
import unicodedata


def normalize_message(message: str) -> str:
    """
    Normalize message text for ML processing.
    """

    if not isinstance(message, str):
        raise ValueError("Message must be text.")

    message = unicodedata.normalize(
        "NFKC",
        message
    )

    # Remove control characters.
    message = "".join(
        char for char in message
        if char in "\n\t" or ord(char) >= 32
    )

    # Normalize whitespace.
    message = re.sub(
        r"\s+",
        " ",
        message
    ).strip()

    if not message:
        raise ValueError("Message cannot be empty.")

    if len(message) > 10000:
        raise ValueError(
            "Message exceeds the maximum length."
        )

    return message


def get_message_indicators(message: str) -> list[str]:
    """
    Detect basic suspicious message indicators.

    These are heuristics, not proof of phishing.
    """

    message = normalize_message(message)

    text = message.lower()

    indicators = []

    suspicious_phrases = [
        "account suspended",
        "verify your account",
        "claim your reward",
        "you have won",
        "urgent action required",
        "payment failed",
        "limited time offer",
        "update your kyc",
        "account blocked",
        "confirm your identity",
        "click here immediately",
        "your account will expire",
        "unusual transaction",
        "prize money",
    ]

    for phrase in suspicious_phrases:

        if phrase in text:

            indicators.append(
                f"Potentially suspicious wording detected: {phrase}."
            )

    # Detect URLs without visiting them.
    if re.search(
        r"https?://|www\.",
        text
    ):

        indicators.append(
            "Message contains a web link."
        )

    if re.search(
        r"\b(otp|one-time password|password|pin)\b",
        text
    ):

        indicators.append(
            "Message refers to sensitive authentication information."
        )

    if re.search(
        r"\b(urgent|immediately|act now|hurry)\b",
        text
    ):

        indicators.append(
            "Urgency-related wording detected."
        )

    if not indicators:

        indicators.append(
            "No predefined suspicious indicators detected."
        )

    return indicators
