from pathlib import Path
import re

import pytest
import yaml

from tests import test_integration_dvwa, test_integration_juiceshop, test_integration_supabase


def test_vulnerable_lab_images_are_pinned_and_ports_bind_loopback():
    compose = yaml.safe_load((Path(__file__).resolve().parents[1] / "docker-compose.integration.yml").read_text())
    assert compose["services"]
    for name, service in compose["services"].items():
        assert re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", service["image"]), name
        assert service.get("network_mode") != "host", name
        for port in service.get("ports", []):
            assert port.startswith("127.0.0.1:"), (name, port)


@pytest.mark.parametrize("module", [test_integration_dvwa, test_integration_juiceshop, test_integration_supabase])
def test_lab_nuclei_default_is_conservative(monkeypatch, module):
    monkeypatch.delenv("SUPABASH_NUCLEI_RATE", raising=False)
    assert module._nuclei_rate_limit() == 20
    monkeypatch.setenv("SUPABASH_NUCLEI_RATE", "bad")
    assert module._nuclei_rate_limit() == 20
    monkeypatch.setenv("SUPABASH_NUCLEI_RATE", "-1")
    assert module._nuclei_rate_limit() == 1
    monkeypatch.setenv("SUPABASH_NUCLEI_RATE", "5")
    assert module._nuclei_rate_limit() == 5
