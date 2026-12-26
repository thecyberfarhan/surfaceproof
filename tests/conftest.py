"""Shared fixtures: a real binary testbed APK built once, and helpers to run the
audit against the simulated device the way the CLI would."""
import pytest

from surfaceproof.apk import open_apk
from surfaceproof.audit import Audit
from testbed import build_apk
from testbed.fake_device import FakeDevice


@pytest.fixture(scope="session")
def vuln_apk_path(tmp_path_factory):
    path = tmp_path_factory.mktemp("apk") / "vulnerable.apk"
    build_apk.build(str(path))
    return str(path)


@pytest.fixture(scope="session")
def hardened_apk_path(tmp_path_factory):
    path = tmp_path_factory.mktemp("apk") / "hardened.apk"
    build_apk.build(str(path), hardened=True)
    return str(path)


@pytest.fixture
def vuln_apk(vuln_apk_path):
    return open_apk(vuln_apk_path)


@pytest.fixture
def run(vuln_apk_path):
    """Run the full audit against the simulated device; returns (findings, coverage)."""
    def _run(allow_writes=True, transport="fake"):
        tp = FakeDevice() if transport == "fake" else transport
        return Audit(open_apk(vuln_apk_path), transport=tp, allow_writes=allow_writes).run()
    return _run


def verdict_map(findings, ftype=None):
    out = {}
    for f in findings:
        if ftype and f["type"] != ftype:
            continue
        out.setdefault(f["component"], set()).add(f["verdict"])
    return out


def find(findings, ftype=None, component_contains=None, verdict=None):
    out = []
    for f in findings:
        if ftype and f["type"] != ftype:
            continue
        if component_contains and component_contains not in f["component"]:
            continue
        if verdict and f["verdict"] != verdict:
            continue
        out.append(f)
    return out
