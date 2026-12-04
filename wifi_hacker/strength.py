"""Password strength assessment + network hardening advice.

Used to fill the "7. final report" step: how resistant was the recovered
password, and what should the owner change.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

COMMON_PASSWORDS = {
    "password", "12345678", "123456789", "1234567890", "qwerty123", "iloveyou",
    "admin123", "welcome1", "letmein1", "password1", "password123", "sunshine",
    "princess", "football", "charlie", "monkey123", "dragon123", "master123",
    "1q2w3e4r", "abc12345", "qwertyuiop", "trustno1", "starwars1",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]


@dataclass
class Strength:
    score: int  # 0..4
    label: str
    entropy_bits: float
    findings: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "score_out_of_4": self.score,
            "label": self.label,
            "estimated_entropy_bits": round(self.entropy_bits, 1),
            "findings": self.findings,
            "recommendations": self.recommendations,
        }


def _charset_size(password: str) -> int:
    size = 0
    if re.search(r"[a-z]", password):
        size += 26
    if re.search(r"[A-Z]", password):
        size += 26
    if re.search(r"\d", password):
        size += 10
    if re.search(r"[^A-Za-z0-9]", password):
        size += 33
    return max(size, 1)


def _has_sequence(password: str) -> bool:
    low = password.lower()
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - 3):
            if row[i:i + 4] in low or row[i:i + 4][::-1] in low:
                return True
    for i in range(len(password) - 3):
        chunk = password[i:i + 4]
        if chunk.isdigit() and (int(chunk[1:]) == int(chunk[:-1]) + 111):
            return True
    return False


def _has_repeat(password: str) -> bool:
    return bool(re.search(r"(.)\1{2,}", password))


def assess(password: str | None, status: str | None = None) -> Strength:
    if not password:
        if status == "not_in_wordlist":
            finding = ("The supplied wordlist did not contain the password. This does "
                       "not measure its strength.")
        elif status == "no_handshake":
            finding = "No usable handshake was captured; no password test was run."
        else:
            finding = ("The offline audit did not complete, so no password verdict "
                       "is available.")
        return Strength(
            score=0,
            label="unknown (password not recovered)",
            entropy_bits=0.0,
            findings=[finding],
            recommendations=[
                "Use a long, unique passphrase (at least 16 random characters or a "
                "diceware-style phrase); a common-word wordlist result is not proof.",
                "Confirm the passphrase is not reused on other services.",
            ],
        )

    findings: list[str] = []
    recommendations: list[str] = []
    length = len(password)
    charset = _charset_size(password)
    entropy = length * math.log2(charset)

    if length < 8:
        findings.append("Shorter than the WPA2 minimum of 8 characters.")
    elif length < 12:
        findings.append("Only 8–11 characters long — crackable with a good wordlist.")
    else:
        findings.append("Length is at or above the recommended 12 characters.")

    if password.lower() in COMMON_PASSWORDS:
        findings.append("Appears in common-password lists (caught by any wordlist).")
        entropy *= 0.35
    if password.isdigit():
        findings.append("Digits only — search space is small.")
        entropy *= 0.6
    if password.isalpha():
        findings.append("Letters only — no digits or symbols.")
    if _has_repeat(password):
        findings.append("Contains a repeated run of characters (e.g. 'aaa', '111').")
        entropy *= 0.8
    if _has_sequence(password):
        findings.append("Contains a keyboard/number sequence (qwerty, 1234, ...).")
        entropy *= 0.75
    if re.search(r"(19|20)\d{2}", password):
        findings.append("Contains a year — a common suffix in Wi-Fi passwords.")
        entropy *= 0.7
    if re.search(r"[A-Z]", password) and re.search(r"[a-z]", password):
        pass
    else:
        findings.append("No mixed upper/lower case.")
    if not re.search(r"[^A-Za-z0-9]", password):
        findings.append("No symbols.")

    # Score
    if entropy < 28:
        score = 0
    elif entropy < 36:
        score = 1
    elif entropy < 60:
        score = 2
    elif entropy < 90:
        score = 3
    else:
        score = 4
    labels = ["very weak", "weak", "moderate", "strong", "very strong"]
    label = labels[score]

    # Recommendations
    if score <= 2:
        recommendations.append("Change the WPA2 passphrase to at least 12 random characters.")
        recommendations.append("Never reuse the SSID, address or birthday in the password.")
        recommendations.append("Generate the passphrase with a password manager or diceware.")
    else:
        recommendations.append("Passphrase length is good; keep it unique per network.")
    recommendations += [
        "Use WPA3-SAE if the router supports it, or WPA2/WPA3 mixed mode.",
        "Disable WPS — it is a separate, well-known weakness.",
        "Keep router firmware patched and change the admin panel password.",
        "Turn off remote administration and UPnP unless you need them.",
    ]
    return Strength(score=score, label=label, entropy_bits=entropy,
                    findings=findings, recommendations=recommendations)
