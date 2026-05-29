"""Tests for services.threat_intel — IOC parsing and correlation logic."""
import pytest
import json
from unittest.mock import MagicMock, patch, AsyncMock
from datetime import datetime, timezone, timedelta

from services.threat_intel import ThreatIntelService


def _make_service(db=None):
    db = db or MagicMock()
    with patch("services.threat_intel.get_redis_client") as mock_redis:
        mock_redis.return_value = MagicMock()
        svc = ThreatIntelService(db)
    return svc


class TestParseApiResponse:
    def test_standard_items(self):
        svc = _make_service()
        data = {
            "items": [
                {"value": "1.2.3.4", "ioc_type": "ipv4", "threat_type": "scanner", "confidence_score": 0.9},
                {"value": "evil.com", "ioc_type": "domain", "threat_type": "phishing"},
            ]
        }
        results = svc._parse_api_response(data, {"items_key": "items"})
        assert len(results) == 2
        assert results[0]["value"] == "1.2.3.4"
        assert results[0]["severity"] == "medium"  # default

    def test_missing_value_skipped(self):
        svc = _make_service()
        data = {"items": [{"ioc_type": "ipv4"}]}
        results = svc._parse_api_response(data, {"items_key": "items"})
        assert len(results) == 0

    def test_missing_type_skipped(self):
        svc = _make_service()
        data = {"items": [{"value": "1.2.3.4"}]}
        results = svc._parse_api_response(data, {"items_key": "items"})
        assert len(results) == 0

    def test_empty_items(self):
        svc = _make_service()
        data = {"items": []}
        results = svc._parse_api_response(data, {"items_key": "items"})
        assert results == []

    def test_custom_keys(self):
        svc = _make_service()
        data = {"data": [{"indicator": "192.168.1.1", "kind": "ip"}]}
        config = {"items_key": "data", "value_key": "indicator", "type_key": "kind"}
        results = svc._parse_api_response(data, config)
        assert len(results) == 1
        assert results[0]["value"] == "192.168.1.1"


class TestParseCsvContent:
    def test_standard_csv(self):
        svc = _make_service()
        csv = "value,type,threat_type\n1.2.3.4,ipv4,scanner\nevil.com,domain,phishing\n"
        results = svc._parse_csv_content(csv)
        assert len(results) == 2
        assert results[0]["value"] == "1.2.3.4"

    def test_csv_with_ioc_column(self):
        svc = _make_service()
        csv = "ioc,ioc_type\nabc123def456,file_hash_md5\n"
        results = svc._parse_csv_content(csv)
        assert len(results) == 1

    def test_csv_empty(self):
        svc = _make_service()
        results = svc._parse_csv_content("value,type\n")
        assert results == []

    def test_csv_missing_required(self):
        svc = _make_service()
        csv = "description\nsome text\n"
        results = svc._parse_csv_content(csv)
        assert results == []

    def test_csv_with_single_tag(self):
        svc = _make_service()
        csv = "value,type,tags\n1.2.3.4,ipv4,malware\n"
        results = svc._parse_csv_content(csv)
        assert results[0]["tags"] == ["malware"]


class TestParseJsonContent:
    def test_dict_with_iocs_key(self):
        svc = _make_service()
        content = json.dumps({
            "iocs": [
                {"value": "1.2.3.4", "ioc_type": "ipv4"},
            ]
        })
        results = svc._parse_json_content(content)
        assert len(results) == 1

    def test_list_format(self):
        svc = _make_service()
        content = json.dumps([{"value": "evil.com", "ioc_type": "domain"}])
        results = svc._parse_json_content(content)
        assert len(results) == 1

    def test_single_object(self):
        svc = _make_service()
        content = json.dumps({"value": "1.2.3.4", "ioc_type": "ipv4"})
        results = svc._parse_json_content(content)
        assert len(results) == 1

    def test_empty_iocs_list(self):
        svc = _make_service()
        content = json.dumps({"iocs": []})
        results = svc._parse_json_content(content)
        assert results == []


class TestParseStixBundle:
    def test_md5_indicator(self):
        svc = _make_service()
        bundle = {
            "objects": [{
                "type": "indicator",
                "pattern": "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
                "labels": ["malware"]
            }]
        }
        results = svc._parse_stix_bundle(bundle)
        assert len(results) == 1
        assert results[0]["ioc_type"] == "file_hash_md5"

    def test_domain_indicator(self):
        svc = _make_service()
        bundle = {
            "objects": [{
                "type": "indicator",
                "pattern": "[domain-name:value = 'evil.example.com']",
                "labels": ["malware"]
            }]
        }
        results = svc._parse_stix_bundle(bundle)
        assert len(results) == 1
        assert results[0]["ioc_type"] == "domain"
        assert results[0]["value"] == "evil.example.com"

    def test_malware_object_with_aliases(self):
        svc = _make_service()
        bundle = {
            "objects": [{
                "type": "malware",
                "name": "Emotet",
                "family": "Emotet",
                "aliases": ["Heodo", "Geodo"]
            }]
        }
        results = svc._parse_stix_bundle(bundle)
        assert len(results) == 2

    def test_empty_bundle(self):
        svc = _make_service()
        results = svc._parse_stix_bundle({"objects": []})
        assert results == []

    def test_unknown_pattern(self):
        svc = _make_service()
        bundle = {
            "objects": [{
                "type": "indicator",
                "pattern": "[url:value = 'http://evil.com']",
                "labels": ["malware"]
            }]
        }
        results = svc._parse_stix_bundle(bundle)
        assert results == []


class TestExtractIocsFromAlert:
    def test_extracts_ipv4(self):
        svc = _make_service()
        alert = MagicMock()
        alert.title = "Suspicious from 192.168.1.100"
        alert.content = "Connection to 10.0.0.1"
        iocs = svc._extract_iocs_from_alert(alert)
        ipv4s = [i for i in iocs if i["type"] == "ipv4"]
        assert len(ipv4s) >= 2

    def test_extracts_domains(self):
        svc = _make_service()
        alert = MagicMock()
        alert.title = "Phishing alert"
        alert.content = "Access to evil.example.com detected"
        iocs = svc._extract_iocs_from_alert(alert)
        domains = [i for i in iocs if i["type"] == "domain"]
        assert len(domains) >= 1

    def test_extracts_md5(self):
        svc = _make_service()
        alert = MagicMock()
        alert.title = "Malware detected"
        alert.content = "Hash: d41d8cd98f00b204e9800998ecf8427e"
        iocs = svc._extract_iocs_from_alert(alert)
        hashes = [i for i in iocs if i["type"] == "file_hash_md5"]
        assert len(hashes) >= 1

    def test_empty_alert(self):
        svc = _make_service()
        alert = MagicMock()
        alert.title = ""
        alert.content = ""
        iocs = svc._extract_iocs_from_alert(alert)
        assert iocs == []


class TestCorrelationScore:
    def test_base_score(self):
        svc = _make_service()
        alert = MagicMock()
        ti_info = {"severity": "info", "confidence_score": 0}
        ioc_data = {"match_type": "exact"}
        score = svc._calculate_correlation_score(alert, ti_info, ioc_data)
        assert score > 0

    def test_critical_severity_higher(self):
        svc = _make_service()
        alert = MagicMock()
        crit = {"severity": "critical", "confidence_score": 0.9, "threat_actor": "APT1", "malware_family": "Emotet"}
        low = {"severity": "low", "confidence_score": 0.1}
        ioc = {"match_type": "exact"}
        score_crit = svc._calculate_correlation_score(alert, crit, ioc)
        score_low = svc._calculate_correlation_score(alert, low, ioc)
        assert score_crit > score_low

    def test_score_capped_at_100(self):
        svc = _make_service()
        alert = MagicMock()
        ti_info = {
            "severity": "critical", "confidence_score": 1.0,
            "threat_actor": "APT1", "malware_family": "Emotet",
        }
        ioc_data = {"match_type": "exact"}
        score = svc._calculate_correlation_score(alert, ti_info, ioc_data)
        assert score <= 100

    def test_regex_match_lower(self):
        svc = _make_service()
        alert = MagicMock()
        ti_info = {"severity": "medium", "confidence_score": 0.5}
        exact = {"match_type": "exact"}
        regex = {"match_type": "regex"}
        assert svc._calculate_correlation_score(alert, ti_info, exact) > svc._calculate_correlation_score(alert, ti_info, regex)


class TestCalculateNextUpdate:
    def test_every_6_hours(self):
        svc = _make_service()
        result = svc._calculate_next_update("0 */6 * * *")
        from datetime import datetime, timezone, timedelta
        expected = datetime.now(timezone.utc) + timedelta(hours=6)
        assert abs((result - expected).total_seconds()) < 2

    def test_every_12_hours(self):
        svc = _make_service()
        result = svc._calculate_next_update("0 */12 * * *")
        expected = datetime.now(timezone.utc) + timedelta(hours=12)
        assert abs((result - expected).total_seconds()) < 2

    def test_daily(self):
        svc = _make_service()
        result = svc._calculate_next_update("0 0 * * *")
        expected = datetime.now(timezone.utc) + timedelta(days=1)
        assert abs((result - expected).total_seconds()) < 2

    def test_empty_returns_24h(self):
        svc = _make_service()
        result = svc._calculate_next_update("")
        expected = datetime.now(timezone.utc) + timedelta(hours=24)
        assert abs((result - expected).total_seconds()) < 2

    def test_unknown_returns_24h(self):
        svc = _make_service()
        result = svc._calculate_next_update("* * * * *")
        expected = datetime.now(timezone.utc) + timedelta(hours=24)
        assert abs((result - expected).total_seconds()) < 2
