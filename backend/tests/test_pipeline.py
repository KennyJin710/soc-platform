"""Tests for MasscanEngine and Pipeline orchestrator."""
import json
import pytest
from unittest.mock import patch, MagicMock, mock_open


class TestMasscanEngine:
    """MasscanEngine unit tests."""

    def test_engine_name(self):
        from services.engines.masscan_engine import MasscanEngine
        assert MasscanEngine.name == "masscan"
        assert MasscanEngine.engine_type == "network"

    def test_is_available_binary_missing(self):
        from services.engines.masscan_engine import MasscanEngine, _masscan_available
        with patch("subprocess.run", side_effect=FileNotFoundError):
            assert _masscan_available() is False

    def test_is_available_binary_present(self):
        from services.engines.masscan_engine import _masscan_available
        mock_result = MagicMock(returncode=0, stderr="")
        with patch("subprocess.run", return_value=mock_result):
            assert _masscan_available() is True

    def test_scan_success(self, tmp_path):
        from services.engines.masscan_engine import MasscanEngine
        engine = MasscanEngine()

        # Mock masscan output
        output_lines = [
            "[\n",
            json.dumps({"ip": "192.168.1.1", "port": 80, "proto": "tcp", "status": "open"}) + ",\n",
            json.dumps({"ip": "192.168.1.1", "port": 443, "proto": "tcp", "status": "open"}) + ",\n",
            json.dumps({"ip": "192.168.1.2", "port": 22, "proto": "tcp", "status": "open"}) + ",\n",
            "]\n",
        ]

        mock_file = mock_open(read_data="".join(output_lines))
        # Mock is_available to bypass binary check
        with patch.object(engine, "is_available", return_value=True):
            with patch("subprocess.run", return_value=MagicMock(returncode=0, stderr="")):
                with patch("services.engines.masscan_engine.tempfile.mktemp", return_value="/tmp/test_masscan.json"):
                    with patch("builtins.open", mock_file):
                        with patch("os.path.exists", return_value=True):
                            with patch("os.unlink"):
                                result = engine.scan("192.168.1.0/24", "quick")

        assert result["summary"]["alive_hosts"] == 2
        assert result["summary"]["total"] == 3  # 3 open ports
        assert len(result["findings"]) == 3
        assert result["summary"]["alive_host_list"] == ["192.168.1.1", "192.168.1.2"]

    def test_scan_empty_target(self):
        from services.engines.masscan_engine import MasscanEngine
        engine = MasscanEngine()
        with patch.object(engine, "is_available", return_value=True):
            with patch("subprocess.run", return_value=MagicMock(returncode=1, stderr="error")):
                with patch("os.path.exists", return_value=False):
                    result = engine.scan("10.0.0.1", "quick")
        assert result["findings"] == []
        assert result["summary"]["total"] == 0

    def test_rate_presets(self):
        from services.engines.masscan_engine import RATE_PRESETS
        assert "store" in RATE_PRESETS
        assert "office" in RATE_PRESETS
        assert "idc" in RATE_PRESETS
        assert int(RATE_PRESETS["idc"]) > int(RATE_PRESETS["store"])

    def test_environment_type_passed(self):
        from services.engines.masscan_engine import MasscanEngine
        engine = MasscanEngine()
        called_cmd = []
        def capture_run(cmd, **kw):
            called_cmd.append(cmd)
            return MagicMock(returncode=0, stderr="")
        with patch.object(engine, "is_available", return_value=True):
            with patch("subprocess.run", side_effect=capture_run):
                with patch("services.engines.masscan_engine.tempfile.mktemp", return_value="/tmp/test.json"):
                    with patch("os.path.exists", return_value=True):
                        with patch("builtins.open", mock_open(read_data="[]\n")):
                            with patch("os.unlink"):
                                engine.scan("10.0.0.0/24", "quick", rate="5000", environment_type="idc")
        # Find the actual masscan scan command (not --version check)
        scan_cmd = [c for c in called_cmd if "--rate" in c]
        assert len(scan_cmd) == 1
        assert "5000" in scan_cmd[0]


class TestPipelineOrchestrator:
    """Pipeline stage definition and orchestration tests."""

    def test_pipeline_stages_discovery(self):
        from tasks.scan_tasks import PIPELINE_STAGES
        discovery = PIPELINE_STAGES["discovery"]
        assert len(discovery) == 2
        assert discovery[0]["name"] == "host_discovery"
        assert discovery[0]["engine"] == "masscan"
        assert discovery[1]["name"] == "service_scan"
        assert discovery[1]["engine"] == "nmap"

    def test_pipeline_stages_assessment(self):
        from tasks.scan_tasks import PIPELINE_STAGES
        assessment = PIPELINE_STAGES["assessment"]
        assert len(assessment) == 3
        assert assessment[2]["name"] == "vuln_scan"
        assert assessment[2]["engine"] == "nuclei"

    def test_pipeline_stages_penetration(self):
        from tasks.scan_tasks import PIPELINE_STAGES
        pentest = PIPELINE_STAGES["penetration"]
        assert len(pentest) == 5
        assert pentest[3]["name"] == "weak_password"
        assert pentest[4]["enabled"] is False  # exploit disabled (Phase 3)

    def test_fallback_config(self):
        from tasks.scan_tasks import PIPELINE_STAGES
        discovery = PIPELINE_STAGES["discovery"]
        assert discovery[0]["fallback"] == "nmap"

    def test_required_fields(self):
        from tasks.scan_tasks import PIPELINE_STAGES
        for mode, stages in PIPELINE_STAGES.items():
            for stage in stages:
                assert "name" in stage, f"{mode}/{stage} missing name"
                assert "engine" in stage, f"{mode}/{stage} missing engine"
                assert "required" in stage, f"{mode}/{stage} missing required"


class TestEngineRegistry:
    """Verify MasscanEngine is properly registered."""

    def test_masscan_in_all_engines(self):
        from services.engines import ALL_ENGINES, ENGINE_MAP
        names = [e.name for e in ALL_ENGINES]
        assert "masscan" in names
        assert "masscan" in ENGINE_MAP

    def test_masscan_is_first(self):
        from services.engines import ALL_ENGINES
        assert ALL_ENGINES[0].name == "masscan"

    def test_engine_map_count(self):
        from services.engines import ENGINE_MAP
        assert len(ENGINE_MAP) == 11  # 10 original + masscan


class TestScanCreateSchema:
    """Test extended ScanCreate with mode/stages."""

    def test_mode_validation_valid(self):
        from routers.scans import ScanCreate
        for mode in ["discovery", "assessment", "penetration"]:
            s = ScanCreate(name="test", target="10.0.0.1", mode=mode)
            assert s.mode == mode

    def test_mode_validation_invalid(self):
        from routers.scans import ScanCreate
        from pydantic import ValidationError
        with pytest.raises(ValidationError):
            ScanCreate(name="test", target="10.0.0.1", mode="invalid")

    def test_mode_defaults_discovery(self):
        from routers.scans import ScanCreate
        s = ScanCreate(name="test", target="10.0.0.1")
        assert s.mode is None  # 不传 mode 默认 None，走单引擎模式

    def test_environment_type(self):
        from routers.scans import ScanCreate
        s = ScanCreate(name="test", target="10.0.0.1", environment_type="office")
        assert s.environment_type == "office"

    def test_stages_optional(self):
        from routers.scans import ScanCreate
        s = ScanCreate(name="test", target="10.0.0.1", stages=[
            {"name": "disco", "engine": "masscan", "config": {}}
        ])
        assert len(s.stages) == 1
