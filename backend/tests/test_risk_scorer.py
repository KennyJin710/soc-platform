"""Tests for services.risk_scorer — risk score calculation logic."""
import pytest
from unittest.mock import MagicMock
from models.models import Vulnerability, Asset
from services.risk_scorer import calculate_risk_score, SEVERITY_WEIGHT, SLA_WEIGHT, CRITICALITY_WEIGHT


def _make_vuln(**overrides):
    defaults = {
        "id": "vuln-1",
        "title": "Test Vuln",
        "cvss_score": 7.5,
        "severity": "high",
        "sla_priority": "medium",
        "affected_asset": None,
        "remediation": "",
    }
    defaults.update(overrides)
    v = Vulnerability()
    for k, val in defaults.items():
        setattr(v, k, val)
    return v


def _mock_db(assets=None):
    db = MagicMock()
    query_result = MagicMock()
    if assets:
        query_result.filter.return_value.first.return_value = assets[0] if assets else None
    else:
        query_result.filter.return_value.first.return_value = None
    db.query.return_value = query_result
    return db


class TestCalculateRiskScore:
    def test_critical_severity(self):
        vuln = _make_vuln(severity="critical", cvss_score=9.5, sla_priority="high")
        score = calculate_risk_score(vuln, _mock_db())
        assert 0 <= score <= 100

    def test_high_severity(self):
        vuln = _make_vuln(severity="high", cvss_score=7.5)
        score = calculate_risk_score(vuln, _mock_db())
        assert 0 <= score <= 100

    def test_medium_severity(self):
        vuln = _make_vuln(severity="medium", cvss_score=5.0)
        score = calculate_risk_score(vuln, _mock_db())
        assert 0 <= score <= 100

    def test_low_severity(self):
        vuln = _make_vuln(severity="low", cvss_score=2.5)
        score = calculate_risk_score(vuln, _mock_db())
        assert 0 <= score <= 100

    def test_info_severity(self):
        vuln = _make_vuln(severity="info", cvss_score=0.0)
        score = calculate_risk_score(vuln, _mock_db())
        assert 0 <= score <= 100

    def test_with_remediation_reduces_score(self):
        vuln_no_remed = _make_vuln(remediation="")
        vuln_with_remed = _make_vuln(remediation="Apply patch XYZ")
        db = _mock_db()
        score_no = calculate_risk_score(vuln_no_remed, db)
        score_yes = calculate_risk_score(vuln_with_remed, db)
        assert score_yes < score_no

    def test_critical_asset_increases_score(self):
        asset = Asset(criticality="critical")
        vuln = _make_vuln(affected_asset="asset-1")
        db = _mock_db(assets=[asset])
        score_crit = calculate_risk_score(vuln, db)

        vuln2 = _make_vuln(affected_asset="asset-2")
        db2 = _mock_db(assets=[Asset(criticality="low")])
        score_low = calculate_risk_score(vuln2, db2)
        assert score_crit > score_low

    def test_cvss_zero(self):
        vuln = _make_vuln(cvss_score=0)
        score = calculate_risk_score(vuln, _mock_db())
        assert score >= 0

    def test_cvss_capped_at_10(self):
        vuln = _make_vuln(cvss_score=15.0)
        db = _mock_db()
        # CVSS should be capped at 10 internally
        score = calculate_risk_score(vuln, db)
        # The cvss_weight uses min(cvss, 10) so score should be consistent
        vuln2 = _make_vuln(cvss_score=10.0)
        score2 = calculate_risk_score(vuln2, db)
        assert score == score2

    def test_no_asset(self):
        vuln = _make_vuln(affected_asset=None)
        score = calculate_risk_score(vuln, _mock_db())
        assert 0 <= score <= 100

    def test_unknown_severity(self):
        vuln = _make_vuln(severity="unknown")
        score = calculate_risk_score(vuln, _mock_db())
        # Unknown severity gets weight 0
        assert 0 <= score <= 100

    def test_score_never_negative(self):
        vuln = _make_vuln(severity="info", cvss_score=0, remediation="some fix")
        score = calculate_risk_score(vuln, _mock_db())
        assert score >= 0


class TestRecalculateAll:
    def test_updates_all_vulnerabilities(self):
        from services.risk_scorer import recalculate_all
        v1 = _make_vuln(id="v1", severity="high", cvss_score=8.0)
        v2 = _make_vuln(id="v2", severity="low", cvss_score=3.0)
        db = MagicMock()
        db.query.return_value.all.return_value = [v1, v2]
        recalculate_all(db)
        assert v1.risk_score > 0
        assert v2.risk_score > 0
        db.commit.assert_called_once()
