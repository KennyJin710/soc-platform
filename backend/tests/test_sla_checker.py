"""Tests for services.sla_checker — SLA deadline and breach checking."""
import pytest
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch
from models.models import Vulnerability, AlertRule, Alert
from services.sla_checker import (
    cvss_to_severity, calculate_sla_deadline, recalc_sla, CVSS_SLA_DAYS,
)


def _make_vuln(**overrides):
    defaults = {
        "id": "vuln-1",
        "title": "Test Vuln",
        "severity": "high",
        "sla_priority": "medium",
        "sla_deadline": None,
        "status": "discovered",
        "risk_score": 50.0,
    }
    defaults.update(overrides)
    v = Vulnerability()
    for k, val in defaults.items():
        setattr(v, k, val)
    return v


class TestCvssToSeverity:
    def test_critical(self):
        assert cvss_to_severity(9.5) == "critical"

    def test_critical_boundary(self):
        assert cvss_to_severity(9.0) == "critical"
        assert cvss_to_severity(8.99) == "high"

    def test_high(self):
        assert cvss_to_severity(7.5) == "high"

    def test_high_boundary(self):
        assert cvss_to_severity(7.0) == "high"
        assert cvss_to_severity(6.99) == "medium"

    def test_medium(self):
        assert cvss_to_severity(5.0) == "medium"

    def test_medium_boundary(self):
        assert cvss_to_severity(4.0) == "medium"
        assert cvss_to_severity(3.99) == "low"

    def test_low(self):
        assert cvss_to_severity(1.0) == "low"

    def test_info(self):
        assert cvss_to_severity(0.0) == "info"
        assert cvss_to_severity(0.05) == "info"

    def test_info_boundary(self):
        assert cvss_to_severity(0.1) == "low"
        assert cvss_to_severity(0.09) == "info"


class TestCalculateSlaDeadline:
    def test_critical_default(self):
        deadline = calculate_sla_deadline("critical")
        expected = datetime.now(timezone.utc) + timedelta(days=CVSS_SLA_DAYS["critical"])
        assert abs((deadline - expected).total_seconds()) < 2

    def test_high_default(self):
        deadline = calculate_sla_deadline("high")
        expected = datetime.now(timezone.utc) + timedelta(days=CVSS_SLA_DAYS["high"])
        assert abs((deadline - expected).total_seconds()) < 2

    def test_medium_default(self):
        deadline = calculate_sla_deadline("medium")
        expected = datetime.now(timezone.utc) + timedelta(days=CVSS_SLA_DAYS["medium"])
        assert abs((deadline - expected).total_seconds()) < 2

    def test_low_default(self):
        deadline = calculate_sla_deadline("low")
        expected = datetime.now(timezone.utc) + timedelta(days=CVSS_SLA_DAYS["low"])
        assert abs((deadline - expected).total_seconds()) < 2

    def test_high_priority_reduces_days(self):
        base = calculate_sla_deadline("critical", "medium")
        high_p = calculate_sla_deadline("critical", "high")
        assert high_p < base

    def test_low_priority_increases_days(self):
        base = calculate_sla_deadline("critical", "medium")
        low_p = calculate_sla_deadline("critical", "low")
        assert low_p > base

    def test_unknown_severity_uses_default(self):
        deadline = calculate_sla_deadline("unknown")
        expected = datetime.now(timezone.utc) + timedelta(days=30)
        assert abs((deadline - expected).total_seconds()) < 2


class TestRecalcSla:
    def test_closed_vuln_clears_deadline(self):
        vuln = _make_vuln(status="closed", sla_deadline=datetime.now(timezone.utc) + timedelta(days=7))
        recalc_sla(vuln)
        assert vuln.sla_deadline is None

    def test_verified_vuln_clears_deadline(self):
        vuln = _make_vuln(status="verified", sla_deadline=datetime.now(timezone.utc) + timedelta(days=7))
        recalc_sla(vuln)
        assert vuln.sla_deadline is None

    def test_false_positive_clears_deadline(self):
        vuln = _make_vuln(status="false_positive", sla_deadline=datetime.now(timezone.utc) + timedelta(days=7))
        recalc_sla(vuln)
        assert vuln.sla_deadline is None

    def test_active_vuln_gets_deadline(self):
        vuln = _make_vuln(status="discovered", sla_deadline=None)
        recalc_sla(vuln)
        assert vuln.sla_deadline is not None

    def test_existing_future_deadline_max_preserved(self):
        future = datetime.now(timezone.utc) + timedelta(days=100)
        vuln = _make_vuln(status="discovered", sla_deadline=future)
        recalc_sla(vuln)
        # Should keep the later deadline
        assert vuln.sla_deadline >= future - timedelta(seconds=1)

    def test_existing_past_deadline_replaced(self):
        past = datetime.now(timezone.utc) - timedelta(days=10)
        vuln = _make_vuln(status="discovered", sla_deadline=past)
        recalc_sla(vuln)
        assert vuln.sla_deadline > datetime.now(timezone.utc)

    def test_new_severity_overrides(self):
        vuln = _make_vuln(severity="low", sla_deadline=None)
        recalc_sla(vuln, new_severity="critical")
        expected = CVSS_SLA_DAYS["critical"]
        diff = (vuln.sla_deadline.replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)).days
        assert abs(diff - expected) <= 1

    def test_new_priority_overrides(self):
        vuln = _make_vuln(sla_priority="medium", sla_deadline=None)
        recalc_sla(vuln, new_priority="high")
        assert vuln.sla_deadline is not None


class TestCheckSlaBreaches:
    def test_no_breaches_returns_early(self):
        from services.sla_checker import check_sla_breaches
        db = MagicMock()
        # No overdue vulns
        query_mock = MagicMock()
        query_mock.filter.return_value.all.return_value = []
        db.query.return_value = query_mock
        check_sla_breaches(db)
        db.add.assert_not_called()

    def test_creates_alerts_for_breached_vulns(self):
        from services.sla_checker import check_sla_breaches
        now = datetime.now(timezone.utc)
        vuln = _make_vuln(
            severity="critical",
            sla_deadline=now - timedelta(hours=5),
            risk_score=90,
            affected_asset="asset-1",
        )
        db = MagicMock()
        query_mock = MagicMock()
        query_mock.filter.return_value.all.return_value = [vuln]
        db.query.return_value = query_mock
        # No existing alert
        query_mock2 = MagicMock()
        query_mock2.filter.return_value.first.return_value = None
        # Chain: first query for vulns, then for alert_rules, then for alerts
        db.query.side_effect = [query_mock, MagicMock(filter=MagicMock(return_value=MagicMock(first=MagicMock(return_value=None)))), query_mock2]
        check_sla_breaches(db)
        assert db.add.called
