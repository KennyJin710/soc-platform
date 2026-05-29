"""Password policy enforcement for SOC Platform."""
import re
from fastapi import HTTPException, status


# ── Policy Configuration ────────────────────────────────────────────
MIN_LENGTH = 10
MAX_LENGTH = 128
UPPERCASE_REQUIRED = True
LOWERCASE_REQUIRED = True
DIGIT_REQUIRED = True
SPECIAL_REQUIRED = True  # at least one of: !@#$%^&*()_+-=[]{}|;:'\",.<>?/
FORBIDDEN_PATTERNS = ["password", "soc", "admin", "123456", "qwerty"]
COMMON_PASSWORDS = frozenset({
    "password", "12345678", "qwerty", "abc123", "monkey", "master",
    "dragon", "111111", "baseball", "iloveyou", "trustno1", "sunshine",
    "princess", "football", "shadow", "superman", "michael", "password1",
    "password123", "letmein", "welcome", "1234567890", "admin123",
    "p@ssw0rd", "passw0rd", "P@ssw0rd", "Admin@123",
})
# Min Levenshtein distance from old password (set 0 to disable)
MIN_CHANGE_FROM_OLD = 3


def validate_password(password: str, username: str = "", old_password: str = "") -> None:
    """Validate password against policy. Raises HTTPException on failure.

    Args:
        password: New password to validate.
        username: User's username (must not be contained in password).
        old_password: Current password (for change checks).
    """
    errors = []

    if not password or len(password) < MIN_LENGTH:
        errors.append(f"密码长度至少 {MIN_LENGTH} 位")
    elif len(password) > MAX_LENGTH:
        errors.append(f"密码长度不能超过 {MAX_LENGTH} 位")

    if UPPERCASE_REQUIRED and not re.search(r"[A-Z]", password):
        errors.append("密码必须包含至少一个大写字母")
    if LOWERCASE_REQUIRED and not re.search(r"[a-z]", password):
        errors.append("密码必须包含至少一个小写字母")
    if DIGIT_REQUIRED and not re.search(r"\d", password):
        errors.append("密码必须包含至少一个数字")
    if SPECIAL_REQUIRED and not re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:\'",.<>?/`~]', password):
        errors.append("密码必须包含至少一个特殊字符")

    if username and username.lower() in password.lower():
        errors.append("密码不能包含用户名")

    pwd_lower = password.lower()
    for pattern in FORBIDDEN_PATTERNS:
        if pattern in pwd_lower:
            errors.append(f"密码不能包含常见词语 '{pattern}'")

    if pwd_lower in COMMON_PASSWORDS:
        errors.append("密码过于常见，请选择更强的密码")

    if old_password and old_password != "":
        if password == old_password:
            errors.append("新密码不能与旧密码相同")
        # Check that new password differs enough from old
        diff = sum(1 for a, b in zip(password, old_password) if a != b)
        diff += abs(len(password) - len(old_password))
        if diff < MIN_CHANGE_FROM_OLD:
            errors.append(f"新密码与旧密码差异不足（至少需要 {MIN_CHANGE_FROM_OLD} 个字符不同）")

    if errors:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"message": "密码不符合安全策略", "errors": errors},
        )


def validate_password_or_none(password: str, username: str = "", old_password: str = "") -> bool:
    """Non-exception version for form validation. Returns True if valid."""
    try:
        validate_password(password, username, old_password)
        return True
    except HTTPException:
        return False
