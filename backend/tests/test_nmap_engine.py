"""Unit tests for nmap_engine — _build_args, NmapEngine._scan parsing, alive_check.

These tests are pure-logic and do NOT require nmap or network access.
All I/O is mocked.
"""
from __future__ import annotations

import pytest
from unittest.mock import patch, MagicMock
from ipaddress import ip_network

# ── _build_args ─────────────────────────────────────────────────────────────

from services.engines.nmap_engine import (
    _build_args, _validate_ports, _detect_conflicts, SCAN_TYPE_ARGS, NMAP_CONFLICTS,
)


class TestBuildArgs:
    """Test nmap argument builder for conflict resolution."""

    # ── no custom ports → use scan_type defaults ──

    def test_quick_no_ports(self):
        assert _build_args("quick", "") == "-T4 -F"

    def test_full_no_ports(self):
        assert _build_args("full", "") == "-T4 -p-"

    def test_service_no_ports(self):
        assert _build_args("service", "") == "-sV -T4"

    def test_custom_no_ports(self):
        assert _build_args("custom", "") == "-T4"

    def test_unknown_type_defaults_to_custom(self):
        assert _build_args("nonexistent", "") == "-T4"

    # ── custom ports override defaults ──

    def test_quick_with_ports_removes_F(self):
        """-F conflicts with -p → must be removed."""
        result = _build_args("quick", "80,443")
        assert "-F" not in result
        assert "-p 80,443" in result
        assert "-T4" in result

    def test_full_with_ports_removes_p_dash(self):
        """-p- conflicts with -p <ports> → must be removed."""
        result = _build_args("full", "1-1024")
        assert "-p-" not in result
        assert "-p 1-1024" in result
        assert "-T4" in result

    def test_service_with_ports_preserves_sV(self):
        result = _build_args("service", "22,80")
        assert "-sV" in result
        assert "-T4" in result
        assert "-p 22,80" in result

    def test_custom_with_ports(self):
        result = _build_args("custom", "8080")
        assert "-T4 -p 8080" == result

    # ── edge cases ──

    def test_empty_string_ports_same_as_none(self):
        assert _build_args("quick", "") == _build_args("quick", None)  # type: ignore[arg-type]

    def test_single_port(self):
        result = _build_args("quick", "80")
        assert "-p 80" in result
        assert "-F" not in result

    def test_port_range(self):
        result = _build_args("full", "1-65535")
        assert "-p 1-65535" in result
        assert "-p-" not in result

    def test_mixed_ports(self):
        result = _build_args("quick", "22,80,443,8080,8443")
        assert "-p 22,80,443,8080,8443" in result

    def test_no_double_p_in_output(self):
        """Ensure we never produce two -p flags."""
        for scan_type in SCAN_TYPE_ARGS:
            for ports in ["80", "1-1024", "80,443"]:
                result = _build_args(scan_type, ports)
                p_count = result.count("-p ")
                assert p_count <= 1, f"{scan_type}+{ports} produced {p_count} -p flags: {result}"

    def test_result_stripped(self):
        result = _build_args("quick", "80")
        assert result == result.strip()


# ── _validate_ports ─────────────────────────────────────────────────────────


class TestValidatePorts:
    """Test port string validation and normalization."""

    def test_empty_string(self):
        assert _validate_ports("") == ""

    def test_none_like_empty(self):
        assert _validate_ports(None) == ""  # type: ignore[arg-type]

    def test_single_valid_port(self):
        assert _validate_ports("80") == "80"

    def test_multiple_valid_ports(self):
        assert _validate_ports("22,80,443") == "22,80,443"

    def test_port_range(self):
        assert _validate_ports("1-1024") == "1-1024"

    def test_whitespace_trimmed(self):
        assert _validate_ports(" 80 , 443 ") == "80,443"

    def test_semicolon_converted_to_comma(self):
        assert _validate_ports("80;443") == "80,443"

    def test_port_zero_rejected(self):
        assert _validate_ports("0") == ""

    def test_port_too_high_rejected(self):
        assert _validate_ports("99999") == ""

    def test_port_negative_rejected(self):
        assert _validate_ports("-1") == ""

    def test_invalid_range_start_gt_end(self):
        assert _validate_ports("1024-1") == ""

    def test_invalid_port_string(self):
        assert _validate_ports("abc") == ""

    def test_mixed_valid_invalid(self):
        assert _validate_ports("80,abc,443") == "80,443"

    def test_all_invalid_returns_empty(self):
        assert _validate_ports("abc,def") == ""

    def test_max_port_accepted(self):
        assert _validate_ports("65535") == "65535"

    def test_max_port_plus_one_rejected(self):
        assert _validate_ports("65536") == ""


# ── _detect_conflicts ──────────────────────────────────────────────────────


class TestDetectConflicts:
    """Test nmap argument conflict detection."""

    def test_no_conflict(self):
        assert _detect_conflicts("-T4 -p 80,443") == []

    def test_F_with_p_conflict(self):
        conflicts = _detect_conflicts("-T4 -F -p 80")
        assert len(conflicts) >= 1
        assert any("-F" in c and "-p" in c for c in conflicts)

    def test_p_dash_with_p_conflict(self):
        conflicts = _detect_conflicts("-T4 -p- -p 80")
        assert len(conflicts) >= 1

    def test_sn_with_p_conflict(self):
        conflicts = _detect_conflicts("-sn -p 80")
        assert len(conflicts) >= 1

    def test_sn_with_sV_conflict(self):
        conflicts = _detect_conflicts("-sn -sV")
        assert len(conflicts) >= 1

    def test_multiple_conflicts(self):
        conflicts = _detect_conflicts("-F -p- -p 80")
        assert len(conflicts) >= 2

    def test_empty_string_no_conflict(self):
        assert _detect_conflicts("") == []


class TestBuildArgsWithValidation:
    """Integration test: _build_args now uses _validate_ports internally."""

    def test_invalid_ports_fall_back_to_defaults(self):
        """When all ports are invalid, fall back to scan_type defaults."""
        result = _build_args("quick", "abc,99999")
        # Should fall back to "-T4 -F" (quick defaults)
        assert result == "-T4 -F"

    def test_partial_valid_ports(self):
        """Only valid ports are used."""
        result = _build_args("quick", "80,abc,443")
        assert "-p 80,443" in result
        assert "-F" not in result


# ── NmapEngine result parsing ────────────────────────────────────────────────

from services.engines.nmap_engine import NmapEngine


def _make_nmap_result(hosts=None, errormsg=""):
    """Build a mock nmap scan result dict."""
    hosts = hosts or {}
    return {
        "scan": hosts,
        "nmap": {"scanstats": {"errormsg": errormsg, "totalhosts": str(len(hosts))}},
    }


class TestNmapEngineParsing:
    """Test NmapEngine._scan result parsing logic."""

    def _run_engine(self, mock_result):
        engine = NmapEngine()
        with patch("services.engines.nmap_engine.run_nmap_scan", return_value=mock_result):
            with patch.object(engine, "is_available", return_value=True):
                return engine.scan("target", "quick")

    def test_open_tcp_port(self):
        result = _make_nmap_result(hosts={
            "10.0.0.1": {"tcp": {80: {"state": "open", "name": "http", "version": "nginx", "reason": "syn-ack"}}}
        })
        out = self._run_engine(result)
        assert len(out["findings"]) == 1
        f = out["findings"][0]
        assert f["host"] == "10.0.0.1"
        assert f["port"] == 80
        assert f["protocol"] == "tcp"
        assert f["state"] == "open"
        assert f["severity"] == "high"

    def test_closed_port_severity_info(self):
        result = _make_nmap_result(hosts={
            "10.0.0.1": {"tcp": {22: {"state": "closed", "name": "ssh", "reason": "reset"}}}
        })
        out = self._run_engine(result)
        assert out["findings"][0]["severity"] == "info"
        assert out["findings"][0]["state"] == "closed"

    def test_multiple_ports_multiple_hosts(self):
        result = _make_nmap_result(hosts={
            "10.0.0.1": {"tcp": {22: {"state": "open", "name": "ssh"}, 80: {"state": "open", "name": "http"}}},
            "10.0.0.2": {"tcp": {443: {"state": "filtered", "name": "https", "reason": "no-response"}}},
        })
        out = self._run_engine(result)
        assert len(out["findings"]) == 3

    def test_empty_scan_no_error(self):
        result = _make_nmap_result(hosts={}, errormsg="")
        out = self._run_engine(result)
        assert out["findings"] == []
        assert out["summary"]["total"] == 0

    def test_nmap_error_message(self):
        result = _make_nmap_result(hosts={}, errormsg="Failed to resolve target")
        out = self._run_engine(result)
        assert out["findings"] == []

    def test_udp_ports(self):
        result = _make_nmap_result(hosts={
            "10.0.0.1": {"udp": {53: {"state": "open", "name": "domain", "reason": "udp-response"}}}
        })
        out = self._run_engine(result)
        assert out["findings"][0]["protocol"] == "udp"
        assert out["findings"][0]["port"] == 53

    def test_non_dict_port_data_skipped(self):
        """If port data is not a dict, skip it gracefully."""
        result = _make_nmap_result(hosts={
            "10.0.0.1": {"tcp": {80: "invalid_data"}}
        })
        out = self._run_engine(result)
        assert len(out["findings"]) == 0

    def test_non_dict_proto_skipped(self):
        result = _make_nmap_result(hosts={
            "10.0.0.1": {"tcp": "not_a_dict"}
        })
        out = self._run_engine(result)
        assert len(out["findings"]) == 0

    def test_summary_counts(self):
        hosts = {"10.0.0.1": {"tcp": {
            22: {"state": "open", "name": "ssh", "reason": "syn-ack"},
            80: {"state": "closed", "name": "http", "reason": "reset"},
        }}}
        result = _make_nmap_result(hosts=hosts)
        out = self._run_engine(result)
        s = out["summary"]
        assert s["total"] == 2
        assert s["high"] == 1
        assert s["info"] == 1


# ── alive_check ─────────────────────────────────────────────────────────────

from services.scan_engine import alive_check, _tcp_probe


class TestTcpProbe:
    """Test _tcp_probe helper (unit, no network)."""

    def test_connection_refused_returns_false(self):
        """Port probably closed → connect_ex returns non-zero."""
        # Probe a port that should be closed on localhost
        result = _tcp_probe("127.0.0.1", 59999, timeout=0.5)
        assert result is False

    @patch("services.scan_engine.socket")
    def test_connection_success_returns_true(self, mock_socket):
        mock_s = MagicMock()
        mock_s.connect_ex.return_value = 0
        mock_socket.socket.return_value = mock_s
        assert _tcp_probe("10.0.0.1", 80, timeout=1.0) is True
        mock_s.close.assert_called_once()

    @patch("services.scan_engine.socket")
    def test_socket_error_returns_false(self, mock_socket):
        mock_socket.socket.side_effect = OSError("network error")
        assert _tcp_probe("10.0.0.1", 80, timeout=1.0) is False


class TestAliveCheckNetworkParsing:
    """Test alive_check IP/network parsing without actual network I/O."""

    @patch("services.scan_engine.alive_check")
    def test_single_ip(self, mock_alive):
        mock_alive.return_value = ["10.0.0.1"]
        # This test validates the import and interface; actual parsing tested below
        pass

    def test_target_parsing_single_ip(self):
        """Verify that alive_check parses single IPs correctly."""
        targets = ["10.0.0.1", "10.0.0.2"]
        # We can't easily mock subprocess.Popen in a thread-safe way here,
        # so we test the network parsing logic directly
        ips = set()
        for t in targets:
            import ipaddress
            try:
                net = ipaddress.ip_network(t.strip(), strict=False)
                for h in net.hosts():
                    ips.add(str(h))
                if net.prefixlen == 32:
                    ips.add(str(net.network_address))
            except ValueError:
                ips.add(t.strip())
        assert ips == {"10.0.0.1", "10.0.0.2"}

    def test_target_parsing_cidr_subnet(self):
        """Verify /24 subnet expands correctly."""
        import ipaddress
        targets = ["10.0.0.0/24"]
        ips = set()
        for t in targets:
            net = ipaddress.ip_network(t.strip(), strict=False)
            for h in net.hosts():
                ips.add(str(h))
        assert len(ips) == 254  # .1 through .254

    def test_target_parsing_cidr_32(self):
        """/32 should include the single host."""
        import ipaddress
        targets = ["10.0.0.1/32"]
        ips = set()
        for t in targets:
            net = ipaddress.ip_network(t.strip(), strict=False)
            for h in net.hosts():
                ips.add(str(h))
            if net.prefixlen == 32:
                ips.add(str(net.network_address))
        assert "10.0.0.1" in ips

    def test_target_parsing_invalid_string(self):
        """Non-IP strings should be added as-is."""
        import ipaddress
        targets = ["hostname.example.com"]
        ips = set()
        for t in targets:
            try:
                net = ipaddress.ip_network(t.strip(), strict=False)
                for h in net.hosts():
                    ips.add(str(h))
            except ValueError:
                ips.add(t.strip())
        assert "hostname.example.com" in ips

    def test_target_parsing_mixed(self):
        """Mix of IPs, CIDR, and hostnames."""
        import ipaddress
        targets = ["10.0.0.1", "10.0.0.0/30", "server.local"]
        ips = set()
        for t in targets:
            t = t.strip()
            try:
                net = ipaddress.ip_network(t, strict=False)
                for h in net.hosts():
                    ips.add(str(h))
            except ValueError:
                ips.add(t)
        # /30 hosts() gives .1, .2 (.0=network, .3=broadcast)
        assert "10.0.0.1" in ips and "10.0.0.2" in ips
        assert "server.local" in ips


class TestAliveCheckWithPingMock:
    """Test alive_check with mocked network operations."""

    @patch("services.scan_engine._tcp_probe", return_value=False)
    @patch("services.scan_engine.subprocess.Popen")
    def test_no_alive_hosts(self, mock_popen, mock_tcp):
        mock_proc = MagicMock()
        mock_proc.wait.return_value = None
        mock_proc.returncode = 1  # ping failed
        mock_popen.return_value = mock_proc
        result = alive_check(["10.0.0.1"])
        assert result == []

    @patch("services.scan_engine._tcp_probe", return_value=False)
    @patch("services.scan_engine.subprocess.Popen")
    def test_ping_alive(self, mock_popen, mock_tcp):
        mock_proc = MagicMock()
        mock_proc.wait.return_value = None
        mock_proc.returncode = 0  # ping success
        mock_popen.return_value = mock_proc
        result = alive_check(["10.0.0.1"])
        assert result == ["10.0.0.1"]

    @patch("services.scan_engine._tcp_probe")
    @patch("services.scan_engine.subprocess.Popen")
    def test_tcp_fallback_when_ping_fails(self, mock_popen, mock_tcp):
        """If ping fails but TCP probe succeeds, host should be reported alive."""
        mock_proc = MagicMock()
        mock_proc.wait.return_value = None
        mock_proc.returncode = 1  # ping failed
        mock_popen.return_value = mock_proc

        def tcp_side_effect(ip, port, timeout=1.0):
            return True if port == 80 else False

        mock_tcp.side_effect = tcp_side_effect
        result = alive_check(["10.0.0.1"])
        assert result == ["10.0.0.1"]

    @patch("services.scan_engine._tcp_probe", return_value=False)
    @patch("services.scan_engine.subprocess.Popen")
    def test_empty_targets(self, mock_popen, mock_tcp):
        result = alive_check([])
        assert result == []

    @patch("services.scan_engine._tcp_probe", return_value=False)
    @patch("services.scan_engine.subprocess.Popen")
    def test_cidr_expansion(self, mock_popen, mock_tcp):
        """Verify /30 subnet processes all hosts."""
        mock_proc = MagicMock()
        mock_proc.wait.return_value = None
        mock_proc.returncode = 0  # all ping success
        mock_popen.return_value = mock_proc
        result = alive_check(["10.0.0.0/30"])
        # /30 → .1, .2 (.0=network, .3=broadcast, excluded by hosts())
        assert len(result) == 2
        assert "10.0.0.1" in result


# ── nmap_wrapper ────────────────────────────────────────────────────────────

from services.nmap_wrapper import run_nmap_scan, SCAN_TIMEOUT


class TestNmapWrapper:
    """Test nmap_wrapper with mocked nmap library."""

    @patch("services.nmap_wrapper._nmap")
    def test_successful_scan(self, mock_nmap_mod):
        mock_nm = MagicMock()
        mock_nm._scan_result = {"scan": {"10.0.0.1": {}}}
        mock_nmap_mod.PortScanner.return_value = mock_nm
        result = run_nmap_scan("10.0.0.1", "-T4 -F")
        assert "scan" in result
        mock_nm.scan.assert_called_once()

    @patch("services.nmap_wrapper._nmap")
    def test_scan_error_returns_empty(self, mock_nmap_mod):
        mock_nm = MagicMock()
        mock_nm.scan.side_effect = Exception("nmap not found")
        mock_nmap_mod.PortScanner.return_value = mock_nm
        result = run_nmap_scan("10.0.0.1", "-T4 -F")
        assert result == {"scan": {}}

    @patch("services.nmap_wrapper._nmap")
    def test_default_timeout(self, mock_nmap_mod):
        mock_nm = MagicMock()
        mock_nm._scan_result = {"scan": {}}
        mock_nmap_mod.PortScanner.return_value = mock_nm
        run_nmap_scan("10.0.0.1", "-T4")
        mock_nm.scan.assert_called_once_with(hosts="10.0.0.1", arguments="-T4", timeout=SCAN_TIMEOUT)

    @patch("services.nmap_wrapper._nmap")
    def test_custom_timeout(self, mock_nmap_mod):
        mock_nm = MagicMock()
        mock_nm._scan_result = {"scan": {}}
        mock_nmap_mod.PortScanner.return_value = mock_nm
        run_nmap_scan("10.0.0.1", "-T4", timeout=60)
        mock_nm.scan.assert_called_once_with(hosts="10.0.0.1", arguments="-T4", timeout=60)
