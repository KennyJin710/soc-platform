"""Tests for core.password_policy — password validation logic."""
import pytest
from fastapi import HTTPException
from core.password_policy import (
    validate_password, validate_password_or_none,
    MIN_LENGTH, MAX_LENGTH, MIN_CHANGE_FROM_OLD, COMMON_PASSWORDS,
)


class TestValidatePasswordLength:
    def test_too_short(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("Ab1!")
        assert exc_info.value.status_code == 400

    def test_min_length_passes(self):
        # Exactly MIN_LENGTH chars, meeting all other requirements
        pwd = "A" + "b" * (MIN_LENGTH - 3) + "1!"
        validate_password(pwd)

    def test_max_length_ok(self):
        pwd = "A" + "b" * (MAX_LENGTH - 3) + "1!"
        validate_password(pwd)

    def test_exceeds_max_length(self):
        pwd = "A" + "b" * MAX_LENGTH + "1!"
        with pytest.raises(HTTPException) as exc_info:
            validate_password(pwd)
        assert "不能超过" in str(exc_info.value.detail)


class TestValidatePasswordComplexity:
    def test_no_uppercase(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("abcdefghi1!")
        assert "大写" in str(exc_info.value.detail)

    def test_no_lowercase(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("ABCDEFGHI1!")
        assert "小写" in str(exc_info.value.detail)

    def test_no_digit(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("Abcdefghij!")
        assert "数字" in str(exc_info.value.detail)

    def test_no_special_char(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("Abcdefghij1")
        assert "特殊字符" in str(exc_info.value.detail)


class TestValidatePasswordUsername:
    def test_contains_username(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("AdminSecure1!@", username="admin")
        assert "用户名" in str(exc_info.value.detail)

    def test_username_case_insensitive(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("MyADMINPass1!@", username="admin")
        assert "用户名" in str(exc_info.value.detail)

    def test_no_username_ok(self):
        validate_password("XecureQass1!@#", username="admin")


class TestValidatePasswordForbidden:
    def test_forbidden_password_pattern(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("Mypassword123!@")
        assert "password" in str(exc_info.value.detail).lower()

    def test_forbidden_soc(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("SocPlatform1!@")
        assert "soc" in str(exc_info.value.detail).lower()

    def test_forbidden_123456(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("Xxx123456yy!@A")
        assert "123456" in str(exc_info.value.detail).lower()


class TestValidatePasswordCommon:
    def test_common_password_rejected(self):
        # Test a few known common passwords - they should fail even with additions
        for pwd in ["password", "12345678", "qwerty", "letmein"]:
            with pytest.raises(HTTPException):
                validate_password(pwd + "A!")  # Even with additions

    def test_strong_password_accepted(self):
        validate_password("Tr0ub4dor&3xYz!")


class TestValidatePasswordChange:
    def test_same_as_old(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("OldPassword1!@", old_password="OldPassword1!@")
        assert "相同" in str(exc_info.value.detail)

    def test_too_similar(self):
        old = "OldPassword1!@"
        new = "OldPassword2!@"  # Only 1 char diff
        with pytest.raises(HTTPException) as exc_info:
            validate_password(new, old_password=old)
        assert "差异不足" in str(exc_info.value.detail)

    def test_different_enough(self):
        old = "OldPassword1!@"
        new = "CompletelyNew2!@"
        validate_password(new, old_password=old)

    def test_no_old_password_required(self):
        validate_password("NewXassword1!@")


class TestValidatePasswordOrNone:
    def test_valid_returns_true(self):
        assert validate_password_or_none("ValidPass1!@#") is True

    def test_invalid_returns_false(self):
        assert validate_password_or_none("short") is False


class TestMultipleErrors:
    def test_collects_all_errors(self):
        with pytest.raises(HTTPException) as exc_info:
            validate_password("abc", username="admin", old_password="abc")
        detail = exc_info.value.detail
        errors = detail.get("errors", []) if isinstance(detail, dict) else []
        assert len(errors) >= 2
