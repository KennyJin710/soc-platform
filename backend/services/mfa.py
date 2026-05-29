"""MFA / TOTP service — secret generation, QR code, verification, recovery codes."""

import base64
import io
import secrets

import pyotp
import qrcode


def generate_totp_secret() -> str:
    """Generate a new random TOTP secret (Base32)."""
    return pyotp.random_base32()


def get_totp_uri(secret: str, email: str, issuer: str = "SecOps Platform") -> str:
    """Build the otpauth:// URI for a TOTP secret."""
    return pyotp.totp(secret).provisioning_uri(name=email, issuer_name=issuer)


def generate_qr_code(secret: str, email: str) -> str:
    """Return a base64-encoded PNG QR code for the TOTP URI."""
    uri = get_totp_uri(secret, email)
    qr = qrcode.make(uri)
    buf = io.BytesIO()
    qr.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


def verify_totp(secret: str, code: str) -> bool:
    """Verify a TOTP code against the secret (±1 window)."""
    return pyotp.TOTP(secret).verify(code, valid_window=1)


def generate_recovery_codes(count: int = 10) -> list[str]:
    """Generate random recovery codes for MFA fallback."""
    return [secrets.token_hex(4).upper() for _ in range(count)]
