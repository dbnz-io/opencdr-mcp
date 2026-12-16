"""Offline checks using a pinned synthetic release and the actual ocdr rule inspector."""

import hashlib
import inspect
import io
import json
import zipfile
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
from botocore.credentials import Credentials
from opencdr_deploy import catalogue_publish, core_api, detection_packages
from opencdr_deploy.detection_activation import digest

from opencdr_mcp import management, release_tools
from opencdr_mcp import package_tools as tools

OWNER = {"account_id": "111111111111", "home_region": "us-east-1", "stage": "test"}
PRIVATE = "NEVER_ECHO_PROVIDER_CONTENT"
RULE = {
    "rule_id": "signin",
    "rule_kind": "signal",
    "version": 2,
    "enabled": True,
    "notify": True,
    "severity": "HIGH",
    "conditions": [
        {"field": "source", "op": "equals", "value": "cloudtrail"},
        {"field": "name", "op": "equals", "value": PRIVATE},
    ],
}
catalog = tools.opencdr_detection_packages_catalog
status = tools.opencdr_detection_packages_status
coverage = tools.opencdr_detection_packages_coverage


def _seal(doc):
    return {**doc, "sha256": digest(doc)}


def _release(root, product="opencdr"):
    raw = json.dumps(RULE)
    pin = {
        "rule_id": "signin",
        "source_version": 2,
        "source_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "native_document_sha256": digest(RULE),
    }
    package = _seal(
        {
            "id": "essential",
            "title": "Essential",
            "version": "1",
            "rule_count": 1,
            "rule_ids": ["signin"],
            "rule_pins": [pin],
            "telemetry_requirements": [
                {"rule_id": "signin", "telemetry": ["cloudtrail-management-events"]}
            ],
        }
    )
    bundle = _seal(
        {
            "schema": detection_packages.SCHEMA,
            "profiles": [package],
            "rules": [{**pin, "document": RULE, "source_json": raw}],
        }
    )
    with zipfile.ZipFile(root / "runtime.zip", "w") as archive:
        archive.writestr(detection_packages.ASSET, json.dumps(bundle))
    params = (
        "Stage",
        "ArtifactBucket",
        "ArtifactKey",
        "LegacyApiEnabled",
        "ManagementPrincipalArns",
        "PreserveRoleNames",
    )
    (root / "template.json").write_text(json.dumps({"Parameters": dict.fromkeys(params, {})}))
    manifest = {
        "schema": "opencdr.deployment/1",
        "product": product,
        "version": "1.4.0",
        "management_contract_major": 2 if product == "opencdr" else 1,
        "files": {
            name: hashlib.sha256((root / name).read_bytes()).hexdigest()
            for name in ("runtime.zip", "template.json")
        },
    }
    data = json.dumps(manifest).encode()
    (root / "release.json").write_bytes(data)
    return hashlib.sha256(data).hexdigest()


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    for name in ("OPENCDR_CORE_RELEASE_DIR", "OPENCDR_CORE_RELEASE_SHA256"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", str(tmp_path / "missing.json"))
    monkeypatch.setenv("OPENCDR_CONNECTION_MODE", "core")

    def unexpected(*args, **kwargs):
        pytest.fail("Unexpected AWS session")

    monkeypatch.setattr(core_api, "open_session", unexpected)
    monkeypatch.setattr(management, "FleetClient", unexpected)


@pytest.fixture
def release(monkeypatch, tmp_path):
    pin = _release(tmp_path)
    monkeypatch.setenv("OPENCDR_CORE_RELEASE_DIR", str(tmp_path))
    monkeypatch.setenv("OPENCDR_CORE_RELEASE_SHA256", pin)
    return pin


class ReadOnlyCore:
    def __init__(self):
        self.config = {"deployment": OWNER}
        self.rows = [{**RULE, "rev": 3, "created_by": PRIVATE}]
        self.unavailable = set()
        self.generation = "rev-3"

    def verify(self):
        return {
            "deployment": OWNER,
            "configuration": {"supported": True, "writing": False, "generation": self.generation},
        }

    def request(self, method, path, body=None):
        if method != "GET" or body is not None:
            pytest.fail("Unexpected write")
        request = urlsplit(path)
        if request.path in self.unavailable:
            return 403, {"message": PRIVATE}
        if request.path == "/rules":
            kind = parse_qs(request.query)["rule_kind"][0]
            return 200, {
                "query": {"rule_kind": kind},
                "items": [row for row in self.rows if row["rule_kind"] == kind],
                "has_next": False,
            }
        if request.path == "/settings/global":
            return 200, {
                "setting_id": "global",
                "notifications_enabled": True,
                "channels": {
                    "slack": {"enabled": True, "destination_ref": PRIVATE, "severities": ["HIGH"]}
                },
            }
        if request.path != "/rules/runtime-status":
            pytest.fail("Unexpected endpoint")
        sample = {
            "account_id": OWNER["account_id"],
            "region": OWNER["home_region"],
            "scope": "latest_processor_invocation_sample",
            "identity_matches": True,
            "source": "cloudtrail-management",
            "outcome": "parsed",
            "missing_fields": [],
            "observed_at": "2025-06-10T00:00:00Z",
            "original_event": PRIVATE,
        }
        return 200, {
            "generation": "catalog-1",
            "evidence": {
                "stable": True,
                "generation": "catalog-1",
                "deployment": OWNER,
                "schema_version": "1.0.0",
                "sources": [sample, {**sample, "observed_at": "2025-06-09T00:00:00Z"}],
                "sources_complete": True,
                # No stored or evaluator evidence. A source sample cannot establish either.
            },
        }


@pytest.fixture
def core(monkeypatch):
    api = ReadOnlyCore()
    target = SimpleNamespace(
        mode="core", account=OWNER["account_id"], region=OWNER["home_region"], stage=OWNER["stage"]
    )
    api.connect = Mock(return_value=(target, api))
    monkeypatch.setattr(management, "core_connection", api.connect)
    return api


def test_local_comparison_and_selection(release, tmp_path):
    assert list(inspect.signature(catalog).parameters) == ["package_id"]
    overview = catalog()
    assert overview["reference"]["manifest_sha256"] == release
    assert "rules" not in overview
    summary = overview["packages"][0]
    assert summary["enabled_rule_count"] == summary["notify_rule_count"] == 1
    assert summary["sources"] == ["cloudtrail-management-events"]
    result = catalog("essential")
    assert result["rules"][0]["rule_id"] == "signin"
    assert all(key not in json.dumps(result) for key in (PRIVATE, "conditions", str(tmp_path)))
    with pytest.raises(ValueError, match="Unknown package"):
        catalog("../runtime.zip")


@pytest.mark.parametrize("invalid", ["directory", "digest", "tampered", "wrong_product"])
def test_bad_explicit_configuration_does_not_fall_back(invalid, release, monkeypatch, tmp_path):
    monkeypatch.setattr(tools, "_cached_release", lambda: pytest.fail("Unexpected fallback"))
    if invalid == "directory":
        monkeypatch.delenv("OPENCDR_CORE_RELEASE_DIR")
    elif invalid == "digest":
        monkeypatch.setenv("OPENCDR_CORE_RELEASE_SHA256", "0" * 64)
    elif invalid == "tampered":
        (tmp_path / "runtime.zip").write_bytes(b"changed")
    else:
        pin = _release(tmp_path, "opencdr-fleet-manager")
        monkeypatch.setenv("OPENCDR_CORE_RELEASE_SHA256", pin)
    ref = catalog()["reference"]
    assert ref["state"] == "unverified"
    assert "OPENCDR_CORE_RELEASE_SHA256" in ref["next_step"]
    assert str(tmp_path) not in json.dumps(ref)


@pytest.mark.parametrize("owner", ["dbnz-io", "opencdr-io"])
def test_official_cache_checks_current_signature_and_exact_head(tmp_path, monkeypatch, owner):
    home = tmp_path / ".config" / "opencdr"
    cache = home / "official-releases"
    cache.mkdir(parents=True)
    pin = _release(tmp_path)
    root = cache / f"core-{pin}"
    root.mkdir()
    for name in ("runtime.zip", "template.json", "release.json"):
        (tmp_path / name).rename(root / name)
    entry = {
        "url": f"https://github.com/{owner}/opencdr/releases/download/v1.4.0/release.json",
        "manifest_sha256": pin,
    }
    verified = Mock(return_value={"releases": {"core": [entry]}})
    monkeypatch.setattr(release_tools, "current_catalogue", verified)
    check = Mock()
    monkeypatch.setattr(catalogue_publish, "verify_component", check)
    assert catalog()["reference"]["source"] == "official_cache"
    check.assert_called_once_with(root, "core", pin, "1.4.0")
    verified.side_effect = RuntimeError(PRIVATE)
    result = catalog()
    assert result["reference"]["state"] == "unverified" and PRIVATE not in json.dumps(result)
    assert check.call_count == 1


def test_core_status_and_coverage_do_not_equate_storage_sampling_and_runtime(core, release):
    info = status()
    assert info["counts"] == {"stored": 1, "enabled": 1, "observed": 0}
    assert info["packages"][0]["state"] == "stored"
    assert info["runtime"] == "unknown"
    assert "ocdr rules install --mode core --dry-run" in info["next_step"]
    result = coverage()
    row = result["rules"][0]
    assert row["match"] == "exact" and row["evaluator"] == "unknown"
    assert row["source_status"] == "sampled"
    assert row["notification"] == "eligible" and row["channels"] == ["slack"]
    assert len(result["latest_samples"]) == 1
    assert result["latest_samples"][0]["observed_at"].startswith("2025-06-10")
    assert PRIVATE not in json.dumps([info, result])


def test_missing_reference_leaves_authorized_inventory_readable(core):
    result = coverage()
    assert result["reference"]["state"] == "unavailable"
    assert "ocdr rules packages" in result["reference"]["next_step"]
    assert result["rules"][0]["match"] == "unknown"
    assert result["counts"]["stored"] == 1


def test_missing_inventory_is_distinct_from_zero(core, release):
    core.rows.clear()
    assert status()["counts"]["stored"] == 0
    core.unavailable.update({"/rules", "/settings/global"})
    result = coverage()
    assert result["counts"] is None and result["rules"] is None
    assert result["packages"][0]["state"] == "unknown"
    assert result["core_notifications"]["state"] == "unknown"
    assert "ocdr rules status" in result["next_step"] and PRIVATE not in json.dumps(result)


def test_fleet_requires_one_explicit_agent_and_never_retries_directly(core, monkeypatch):
    monkeypatch.setenv("OPENCDR_CONNECTION_MODE", "fleet")
    core.connect.return_value[0].mode = "fleet"
    with pytest.raises(ValueError, match="agent_id"):
        coverage()
    with pytest.raises(RuntimeError, match="Agent IDs"):
        status("../agent")
    core.connect.assert_not_called()
    result = coverage("agent-1")
    assert result["agent_id"] == "agent-1" and result["fleet_routing"] == "not_checked"
    assert "--mode fleet --agent agent-1" in result["next_step"]
    core.connect.reset_mock()
    core.connect.side_effect = RuntimeError(PRIVATE)
    with pytest.raises(RuntimeError, match="IAM") as err:
        status("agent-1")
    assert PRIVATE not in str(err.value)
    core.connect.assert_called_once_with("agent-1")


def test_reject_mixed_scope_and_unverified_deployment(core):
    with pytest.raises(ValueError, match="standalone"):
        status("agent-1")
    core.connect.assert_not_called()
    core.verify = lambda: {"deployment": {**OWNER, "account_id": "222222222222"}}
    with pytest.raises(RuntimeError, match="Could not verify"):
        coverage()


def test_registration_mismatch_and_revision_change_stop_the_check(core):
    core.connect.return_value[0].account = "333333333333"
    core.verify = Mock()
    with pytest.raises(RuntimeError, match="Could not verify"):
        status()
    core.verify.assert_not_called()
    core.connect.return_value[0].account = OWNER["account_id"]
    before = ReadOnlyCore().verify()
    after = {**before, "configuration": {**before["configuration"], "generation": "rev-4"}}
    core.verify.side_effect = [before, after]
    with pytest.raises(RuntimeError, match="Could not verify"):
        coverage()


def test_coverage_is_bounded_and_respects_actual_edits(core, release):
    core.rows[0]["notify"] = False
    core.rows.append({**RULE, "rule_id": "z-custom"})
    first = coverage(limit=1)
    assert first["rules"][0]["match"] == "changed"
    assert first["rules"][0]["notification"] == "rule-off"
    second = coverage(offset=first["next_offset"], limit=1)
    assert second["rules"][0]["match"] == "custom"
    assert second["next_offset"] is None
    for params in ({"limit": 0}, {"limit": 51}, {"offset": -1}, {"limit": True}):
        with pytest.raises(ValueError):
            coverage(**params)


@pytest.mark.parametrize("tool", [status, coverage])
def test_iam_standalone_with_actual_transport_signing(tool, release, tmp_path, monkeypatch):
    # Only the AWS credential source and HTTP wire are synthetic.
    endpoint = "https://example.execute-api.us-east-1.amazonaws.com/test"
    config = {
        "url": endpoint,
        "auth_mode": "iam",
        "aws_profile": "member",
        "deployment": OWNER,
        "access": "observer",
        "key": PRIVATE,
    }
    path = tmp_path / "iam.json"
    path.write_text(json.dumps(config))
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", str(path))
    session = Mock()
    session.get_credentials.return_value = Credentials("test-id", "secret", "test-session")
    factory = Mock(return_value=session)
    monkeypatch.setattr(core_api, "open_session", factory)
    service = ReadOnlyCore()
    requests = []

    def wire(req, timeout):
        requests.append(req)
        route = req.full_url.removeprefix(endpoint + "/management/observer")
        if route == "/status":
            code = 200
            body = {
                **service.verify(),
                "product": "OpenCDR Core",
                "management_contract_version": "2.0.0",
                "capabilities": {"iam_management": True},
            }
        else:
            code, body = service.request(req.method, route, req.data)
            if route == "/rules/runtime-status":
                current = {"current": True, "generation": body["generation"]}
                signal = {
                    "domain": "opencdr.runtime-document/1",
                    "kind": "signal",
                    "runtime_id": RULE["rule_id"],
                    "enabled": True,
                    "sha256": digest(RULE),
                }
                loaded = {
                    **current,
                    "complete": True,
                    "scope": "one_evaluator_cache_load",
                    "observed_at": "2025-06-10T00:01:00Z",
                }
                body.update(
                    status="verified", signal_evaluator=current, correlation_evaluator=current
                )
                body["evidence"].update(
                    stored={"complete": True, "rules": [signal]},
                    evaluators={
                        "signal": {**loaded, "rules": [signal]},
                        "correlation": {**loaded, "rules": []},
                    },
                )
        response = io.BytesIO(json.dumps(body).encode())
        response.code = code
        return response

    monkeypatch.setattr(core_api, "open_request", wire)
    report = tool()
    factory.assert_called_once_with(profile_name="member", region_name="us-east-1")
    assert report["deployment"] == OWNER and report["runtime"] == "observed"
    assert report["counts"]["observed"] == 1
    if tool == coverage:
        assert report["rules"][0]["evaluator"] == "observed"
    assert PRIVATE not in json.dumps(report)
    routes = [urlsplit(r.full_url).path.rsplit("/", 1)[-1] for r in requests]
    assert routes == ["status", "rules", "rules", "runtime-status", "global", "status"]
    for request in requests:
        assert request.full_url.startswith(endpoint + "/management/observer/")
        assert request.method == "GET" and request.data is None
        assert request.headers["Authorization"].startswith("AWS4-HMAC-SHA256")
        assert "x-api-key" not in {h.lower() for h in request.headers}
