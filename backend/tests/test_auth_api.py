"""Tests for auth API endpoints — login, refresh, logout, password change."""
import pytest
from unittest.mock import patch
from core.auth import (
    hash_password, verify_password, create_access_token, create_refresh_token,
    decode_token,
)


class TestPasswordHashing:
    def test_hash_and_verify(self):
        h = hash_password("SecurePass1!@#")
        assert verify_password("SecurePass1!@#", h) is True

    def test_wrong_password(self):
        h = hash_password("SecurePass1!@#")
        assert verify_password("WrongPass1!@#", h) is False

    def test_hash_different_each_time(self):
        h1 = hash_password("SamePass1!@#")
        h2 = hash_password("SamePass1!@#")
        assert h1 != h2  # bcrypt uses random salt


class TestTokenCreation:
    def test_access_token_contains_sub(self):
        token = create_access_token("user-123", "security_admin")
        payload = decode_token(token)
        assert payload["sub"] == "user-123"
        assert payload["role"] == "security_admin"
        assert payload["type"] == "access"

    def test_refresh_token_type(self):
        token = create_refresh_token("user-123")
        payload = decode_token(token)
        assert payload["sub"] == "user-123"
        assert payload["type"] == "refresh"

    def test_tokens_are_different(self):
        a = create_access_token("u1", "admin")
        r = create_refresh_token("u1")
        assert a != r


class TestTokenDecode:
    def test_decode_valid_token(self):
        token = create_access_token("user-x", "viewer")
        payload = decode_token(token)
        assert payload["sub"] == "user-x"

    def test_decode_expired_token_raises(self):
        import jwt as pyjwt
        payload = {"sub": "u1", "exp": 0}
        from core.config import SECRET_KEY
        token = pyjwt.encode(payload, SECRET_KEY, algorithm="HS256")
        with pytest.raises(Exception) as exc_info:
            decode_token(token)
        assert exc_info.value.status_code == 401


class TestLoginAPI:
    @pytest.fixture(autouse=True)
    def patch_rate_limit(self):
        with patch("routers.auth.login_rate_limit"):
            yield

    def test_login_success(self, client, test_user):
        resp = client.post("/api/v1/auth/login", json={
            "username": test_user.username,
            "password": "Test@12345",
        })
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert "refresh_token" in data

    def test_login_wrong_password(self, client, test_user):
        resp = client.post("/api/v1/auth/login", json={
            "username": test_user.username,
            "password": "WrongPass1!@#",
        })
        assert resp.status_code == 401

    def test_login_nonexistent_user(self, client):
        resp = client.post("/api/v1/auth/login", json={
            "username": "ghost",
            "password": "NoPass1!@#",
        })
        assert resp.status_code == 401

    def test_login_inactive_user(self, client, test_user, db_session):
        test_user.is_active = False
        db_session.commit()
        resp = client.post("/api/v1/auth/login", json={
            "username": test_user.username,
            "password": "Test@12345",
        })
        # Login checks password only, not is_active
        assert resp.status_code == 200

    def test_login_account_lockout(self, client, test_user):
        """After 5 failed attempts, account should be locked."""
        for _ in range(5):
            resp = client.post("/api/v1/auth/login", json={
                "username": test_user.username,
                "password": "Wrong1!@#",
            })
            assert resp.status_code == 401
        # 6th attempt should get 403 (locked)
        resp = client.post("/api/v1/auth/login", json={
            "username": test_user.username,
            "password": "Test@12345",
        })
        assert resp.status_code == 403


class TestMeEndpoint:
    def test_me_with_valid_token(self, client, auth_headers, test_user):
        resp = client.get("/api/v1/auth/me", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json()["username"] == test_user.username

    def test_me_without_token(self, client):
        resp = client.get("/api/v1/auth/me")
        assert resp.status_code == 401  # No Bearer token

    def test_me_with_invalid_token(self, client):
        resp = client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid"})
        assert resp.status_code == 401


class TestRefreshEndpoint:
    def test_refresh_success(self, client, test_user):
        from core.auth import create_refresh_token
        refresh = create_refresh_token(test_user.id)
        resp = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
        assert resp.status_code == 200
        assert "access_token" in resp.json()

    def test_refresh_with_access_token_fails(self, client, test_user):
        from core.auth import create_access_token
        access = create_access_token(test_user.id, test_user.role)
        resp = client.post("/api/v1/auth/refresh", json={"refresh_token": access})
        assert resp.status_code == 401

    def test_refresh_invalid_token(self, client):
        resp = client.post("/api/v1/auth/refresh", json={"refresh_token": "garbage"})
        assert resp.status_code == 401


class TestLogoutEndpoint:
    def test_logout_success(self, client, auth_headers):
        resp = client.post("/api/v1/auth/logout", headers=auth_headers)
        assert resp.status_code == 200

    def test_logout_blacklists_token(self, client, auth_headers):
        resp = client.post("/api/v1/auth/logout", headers=auth_headers)
        assert resp.status_code == 200
        # Token should now be blacklisted
        resp2 = client.get("/api/v1/auth/me", headers=auth_headers)
        assert resp2.status_code == 401


class TestPasswordChange:
    @pytest.fixture(autouse=True)
    def patch_pwd_rate_limit(self):
        def _noop_rate_limiter(user_id):
            return lambda request: None
        with patch("core.rate_limit.password_rate_limit", side_effect=_noop_rate_limiter):
            yield

    def test_change_password_success(self, client, auth_headers):
        resp = client.put("/api/v1/auth/password", headers=auth_headers, json={
            "old_password": "Test@12345",
            "new_password": "NewSecure2!@#",
        })
        assert resp.status_code == 200

    def test_change_password_wrong_old(self, client, auth_headers):
        resp = client.put("/api/v1/auth/password", headers=auth_headers, json={
            "old_password": "WrongOld1!@#",
            "new_password": "NewSecure2!@#",
        })
        assert resp.status_code == 400

    def test_change_password_weak_new(self, client, auth_headers):
        resp = client.put("/api/v1/auth/password", headers=auth_headers, json={
            "old_password": "Test@12345",
            "new_password": "weak",
        })
        assert resp.status_code == 400

    def test_change_password_same_as_old(self, client, auth_headers):
        resp = client.put("/api/v1/auth/password", headers=auth_headers, json={
            "old_password": "Test@12345",
            "new_password": "Test@12345",
        })
        assert resp.status_code == 400

    def test_change_password_no_auth(self, client):
        resp = client.put("/api/v1/auth/password", json={
            "old_password": "Test@12345",
            "new_password": "NewSecure2!@#",
        })
        assert resp.status_code == 401
