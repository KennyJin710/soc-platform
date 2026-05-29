"""Tests for core.audit — audit log creation and hash chain."""
import json
import pytest
from unittest.mock import MagicMock
from core.audit import (
    _compute_hash, get_last_hash, add_audit_log, _last_hash,
)


class TestComputeHash:
    def test_deterministic(self):
        h1 = _compute_hash("hello", "prev")
        h2 = _compute_hash("hello", "prev")
        assert h1 == h2

    def test_different_data_different_hash(self):
        h1 = _compute_hash("data1", "prev")
        h2 = _compute_hash("data2", "prev")
        assert h1 != h2

    def test_different_prev_different_hash(self):
        h1 = _compute_hash("data", "prev1")
        h2 = _compute_hash("data", "prev2")
        assert h1 != h2

    def test_sha256_length(self):
        h = _compute_hash("test", "")
        assert len(h) == 64  # SHA-256 hex digest

    def test_empty_data(self):
        h = _compute_hash("", "prev")
        assert len(h) == 64


class TestGetLastHash:
    def test_empty_db_returns_empty(self):
        db = MagicMock()
        db.query.return_value.order_by.return_value.first.return_value = None
        import core.audit as audit_mod
        audit_mod._last_hash = ""
        result = get_last_hash(db)
        assert result == ""

    def test_returns_stored_hash(self):
        mock_log = MagicMock()
        mock_log.hash = "abc123"
        db = MagicMock()
        db.query.return_value.order_by.return_value.first.return_value = mock_log
        import core.audit as audit_mod
        audit_mod._last_hash = ""
        result = get_last_hash(db)
        assert result == "abc123"

    def test_caches_hash(self):
        mock_log = MagicMock()
        mock_log.hash = "cached_hash"
        db = MagicMock()
        db.query.return_value.order_by.return_value.first.return_value = mock_log
        import core.audit as audit_mod
        audit_mod._last_hash = ""
        get_last_hash(db)
        get_last_hash(db)  # Second call should use cached value
        # Only one query call (cached after first)
        assert db.query.call_count == 1


class TestAddAuditLog:
    def test_creates_log_entry(self, db_session):
        log = add_audit_log(
            db_session, username="admin", action="login",
            resource_type="user", resource_id="user-1",
            ip_address="192.168.1.1",
        )
        assert log.username == "admin"
        assert log.action == "login"
        assert log.resource_type == "user"
        assert log.resource_id == "user-1"
        assert log.ip_address == "192.168.1.1"

    def test_hash_is_set(self, db_session):
        log = add_audit_log(db_session, username="admin", action="login")
        assert log.hash is not None
        assert len(log.hash) == 64

    def test_chain_integrity(self, db_session):
        log1 = add_audit_log(db_session, username="admin", action="login")
        log2 = add_audit_log(db_session, username="admin", action="logout")
        # log2's hash should incorporate log1's hash
        assert log1.hash != log2.hash

    def test_with_detail(self, db_session):
        detail = {"key": "value", "nested": {"a": 1}}
        log = add_audit_log(
            db_session, username="analyst", action="scan_start",
            detail=detail,
        )
        stored_detail = json.loads(log.detail)
        assert stored_detail == detail

    def test_default_detail_empty(self, db_session):
        log = add_audit_log(db_session, username="admin", action="login")
        stored_detail = json.loads(log.detail)
        assert stored_detail == {}

    def test_ip_address_stored(self, db_session):
        log = add_audit_log(
            db_session, username="admin", action="login",
            ip_address="10.0.0.1",
        )
        assert log.ip_address == "10.0.0.1"

    def test_empty_ip_ok(self, db_session):
        log = add_audit_log(db_session, username="admin", action="login")
        assert log.ip_address == ""
