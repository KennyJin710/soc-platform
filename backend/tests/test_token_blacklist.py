"""Tests for services.token_blacklist — in-memory fallback path (no Redis)."""
import time
import jwt
import pytest
from unittest.mock import patch, MagicMock

from services.token_blacklist import blacklist_token, is_blacklisted, _fallback_blacklist


@pytest.fixture(autouse=True)
def use_fallback(mock_redis):
    """Ensure tests use in-memory fallback (no Redis)."""
    _fallback_blacklist.clear()
    yield
    _fallback_blacklist.clear()


def _make_token(jti="test-jti-1", exp_offset=3600, **extra):
    payload = {"sub": "user1", "jti": jti, "exp": int(time.time()) + exp_offset, **extra}
    return jwt.encode(payload, "test-secret", algorithm="HS256")


class TestBlacklistToken:
    def test_adds_token_to_fallback(self):
        token = _make_token(jti="tok-1")
        blacklist_token(token)
        assert is_blacklisted(token) is True

    def test_non_blacklisted_returns_false(self):
        token = _make_token(jti="tok-new")
        assert is_blacklisted(token) is False

    def test_blacklist_different_tokens_independently(self):
        t1 = _make_token(jti="t1")
        t2 = _make_token(jti="t2")
        blacklist_token(t1)
        assert is_blacklisted(t1) is True
        assert is_blacklisted(t2) is False

    def test_expired_token_cleanup(self):
        """Expired entries should be cleaned up on check."""
        token = _make_token(jti="exp-tok", exp_offset=-10)
        blacklist_token(token)
        # After expiry, is_blacklisted should clean up and return False
        assert is_blacklisted(token) is False
        assert "exp-tok" not in _fallback_blacklist

    def test_invalid_token_still_blacklisted(self):
        """Non-JWT tokens should be blacklisted by their raw value."""
        blacklist_token("not-a-jwt")
        assert is_blacklisted("not-a-jwt") is True

    def test_multiple_tokens(self):
        tokens = [_make_token(jti=f"batch-{i}") for i in range(5)]
        for t in tokens:
            blacklist_token(t)
        for t in tokens:
            assert is_blacklisted(t) is True
        assert is_blacklisted(_make_token(jti="not-added")) is False


class TestIsBlacklistedEdgeCases:
    def test_empty_string(self):
        assert is_blacklisted("") is False

    def test_different_jti_same_payload(self):
        t1 = _make_token(jti="same-a")
        t2 = _make_token(jti="same-b")
        blacklist_token(t1)
        assert is_blacklisted(t1) is True
        assert is_blacklisted(t2) is False
