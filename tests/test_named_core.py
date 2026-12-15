"""Read the selected adopted Core through Deploy's local registry contract."""

import io
import json
from unittest.mock import Mock

import pytest
from botocore.credentials import Credentials
from opencdr_deploy import core_api

from opencdr_mcp import client, management, server

NAME = "audited-member"
URL = "https://abc.execute-api.us-east-1.amazonaws.com/dev"
OWNER = {"account_id": "123456789012", "home_region": "us-east-1", "stage": "dev"}
IDENTITY = {"issuer": "local", "subject": "reader", "tenant": "example"}
STACK = (
    "arn:aws:cloudformation:us-east-1:123456789012:stack/"
    "StackSet-opencdr-dev-123/12345678-1234-1234-1234-123456789abc"
)
ROW = {
    "prebuilt": {
        "plan_sha256": "a" * 64,
        "release_sha256": "b" * 64,
        "template_sha256": "c" * 64,
        "stack_id": STACK,
    },
    "auth_mode": "iam",
    "expected_account_id": OWNER["account_id"],
    "api_url": URL,
    "aws_profile": "restricted",
    "access": "observer",
    "region": "us-east-1",
    "stage": "dev",
    "parameters": {},
}


def registry(row):
    return {
        "version": 1,
        "deployments": {NAME: row, "other": {**ROW, "access": "administrator"}},
        "fleet_managers": {"ignored": {"aws_profile": "unused"}},
    }


@pytest.fixture
def selected(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    for key in (
        "OPENCDR_CONFIG_FILE",
        "OPENCDR_FLEET_NAME",
        "OPENCDR_CONNECTION_MODE",
        "OPENCDR_DEPLOY_REGISTRY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OPENCDR_CORE_NAME", NAME)
    monkeypatch.setenv("OPENCDR_API_URL", "https://ambient.invalid")
    monkeypatch.setenv("OPENCDR_API_KEY", "never-send")
    monkeypatch.setattr(client.requests, "request", Mock(side_effect=AssertionError("legacy")))
    monkeypatch.setattr(core_api, "open_session", Mock(side_effect=AssertionError("session")))
    path = tmp_path / ".config" / "opencdr" / "deployments.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(registry(ROW)))
    path.chmod(0o600)
    return path


def test_adopted_member_uses_one_exact_profile_and_saved_access(selected, monkeypatch):
    selected.with_name("mcp.json").write_text(
        json.dumps({"url": "https://ignored.invalid", "key": "ignored"})
    )
    assert client._load_config() == {
        "mode": "core",
        "auth_mode": "iam",
        "url": URL,
        "deployment": OWNER,
        "aws_profile": "restricted",
        "access": "observer",
    }
    factory = Mock()
    monkeypatch.setattr(core_api, "open_session", factory)
    target, _ = management.connection()
    assert target.access == "observer" and target.account == OWNER["account_id"]
    factory.assert_called_once_with(profile_name="restricted", region_name="us-east-1")


def response(body):
    stream = io.BytesIO(json.dumps(body).encode())
    stream.code = 200
    return stream


def test_custom_registry_keeps_delegated_identity_for_the_actual_request(selected, monkeypatch):
    path = selected.with_name("alternate.json")
    path.write_text(json.dumps(registry({**ROW, "identity": IDENTITY})))
    path.chmod(0o600)
    monkeypatch.setenv("OPENCDR_DEPLOY_REGISTRY", str(path))
    monkeypatch.setenv("OPENCDR_CONNECTION_MODE", "core")
    session = Mock()
    session.get_credentials.return_value = Credentials("id", "secret", "session")
    monkeypatch.setattr(core_api, "open_session", Mock(return_value=session))
    send = Mock(
        side_effect=[
            response(
                {
                    "product": "OpenCDR Core",
                    "deployment": OWNER,
                    "management_contract_version": "2.0.0",
                    "capabilities": {"iam_management": True},
                }
            ),
            response({"items": []}),
        ]
    )
    monkeypatch.setattr(core_api, "open_request", send)
    url, api = server._resolve_api()
    assert url == URL
    assert api.request("GET", "/rules") == (200, {"items": []})
    probe, delegated = [item.args[0] for item in send.call_args_list]
    assert probe.full_url == URL + "/management/observer/status"
    assert delegated.full_url == URL + "/management/observer/delegated"
    assert delegated.method == "POST"
    assert "x-api-key" not in {key.lower() for key in delegated.headers}
    body = json.loads(delegated.data)
    assert body["operation"]["method"] == "GET"
    assert body["identity"]["audience"] == OWNER
    assert all(body["identity"][key] == value for key, value in IDENTITY.items())


@pytest.mark.parametrize(
    "change",
    [
        {"auth_mode": "legacy-api-key"},
        {"api_url": None},
        {"expected_account_id": "999999999999"},
        {"prebuilt": {**ROW["prebuilt"], "plan_sha256": ""}},
        {"access": None},
        {"observed_stack_id": STACK + "extra"},
        {"identity": {"subject": "alice"}},
        {"identity": None},
        {"name": "other"},
        {"aws_profile": ""},
    ],
)
def test_invalid_named_core_never_downgrades_to_ambient_keys(selected, change):
    selected.write_text(json.dumps(registry({**ROW, **change})))
    with pytest.raises(ValueError, match="named Core"):
        server._resolve_api()


@pytest.mark.parametrize(
    "reason", ["permissions", "symlink", "missing", "version", "duplicate", "source"]
)
def test_untrusted_registry_or_missing_prebuilt_evidence_fails_closed(selected, reason):
    if reason == "permissions":
        selected.chmod(0o622)
    elif reason == "symlink":
        selected.symlink_to(selected.rename(selected.with_name("other.json")))
    elif reason == "missing":
        selected.unlink()
    elif reason == "version":
        selected.write_text(json.dumps({**registry(ROW), "version": True}))
    elif reason == "duplicate":
        selected.write_text(selected.read_text().replace('{"version":', '{"version":1,"version":'))
    else:
        selected.write_text(json.dumps(registry({k: v for k, v in ROW.items() if k != "prebuilt"})))
    with pytest.raises(ValueError, match="named Core"):
        server._resolve_api()


@pytest.mark.parametrize(
    "key,value",
    [
        ("OPENCDR_CONFIG_FILE", "another.json"),
        ("OPENCDR_FLEET_NAME", "fleet"),
        ("OPENCDR_CONNECTION_MODE", "fleet"),
        ("OPENCDR_CORE_NAME", "missing"),
        ("OPENCDR_CORE_NAME", ""),
        ("OPENCDR_CORE_NAME", "../other"),
    ],
)
def test_ambiguous_selection_does_not_guess_another_target(selected, monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    with pytest.raises(ValueError, match="OPENCDR_CORE_NAME"):
        server._resolve_api()


def test_no_selectors_leaves_old_explicit_file_flow_unchanged(selected, monkeypatch):
    monkeypatch.delenv("OPENCDR_CORE_NAME")
    path = selected.with_name("explicit.json")
    original = {
        "mode": "core",
        "auth_mode": "iam",
        "url": URL,
        "deployment": OWNER,
        "access": "triage",
        "aws_profile": "example",
    }
    path.write_text(json.dumps(original))
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", str(path))
    assert client._load_config() == original


def test_missing_explicit_file_cannot_fall_back_to_ambient_keys(selected, monkeypatch):
    monkeypatch.delenv("OPENCDR_CORE_NAME")
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", str(selected.with_name("missing.json")))
    monkeypatch.setenv("OPENCDR_CONNECTION_MODE", "core")
    assert client.connection_mode() == "core"
    with pytest.raises(ValueError, match="connection file"):
        server._resolve_api()


@pytest.mark.parametrize(
    "config",
    [
        {"auth_mode": "IAM", "url": URL},
        {"auth_mode": None, "key": "never-send"},
        {"auth_mode": ["iam"], "url": URL},
        {"url": URL, "aws_profile": "member", "deployment": OWNER},
        {"url": URL, "identity": IDENTITY},
        {"auth_mode": "legacy-api-key", "url": URL, "access": "observer"},
        {"schema": "opencdr.fleet-installation/v1", "fleet": {}, "plan_sha256": "a" * 64},
        {"version": 1, "roleArn": "role", "endpoint": URL},
        {"schema": "opencdr.deployment/1", "url": URL},
        {"mode": "core", "auth_mode": "iam", "key": "never-send"},
        registry(ROW),
        {},
    ],
)
def test_unknown_auth_and_receipts_do_not_authorize_legacy_transport(selected, monkeypatch, config):
    monkeypatch.delenv("OPENCDR_CORE_NAME")
    selected.write_text(json.dumps(config))
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", str(selected))
    with pytest.raises(ValueError, match="auth_mode|connection"):
        server._resolve_api()


def test_duplicate_auth_mode_is_not_a_legacy_downgrade(selected, monkeypatch):
    monkeypatch.delenv("OPENCDR_CORE_NAME")
    selected.write_text('{"url":"https://example.invalid","auth_mode":"iam","auth_mode":"api_key"}')
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", str(selected))
    with pytest.raises(ValueError, match="connection"):
        server._resolve_api()


@pytest.mark.parametrize("auth", ["legacy-api-key", "api_key", None])
def test_legacy_url_and_key_file_still_accept_environment_overrides(selected, monkeypatch, auth):
    monkeypatch.delenv("OPENCDR_CORE_NAME")
    config = {"url": "https://file.invalid", "key": "legacy"}
    if auth:
        config["auth_mode"] = auth
    selected.write_text(json.dumps(config))
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", str(selected))
    assert server._resolve_api() == ("https://ambient.invalid", "never-send")
    monkeypatch.delenv("OPENCDR_API_URL")
    monkeypatch.delenv("OPENCDR_API_KEY")
    assert server._resolve_api() == ("https://file.invalid", "legacy")


def test_legacy_environment_only_keeps_working_without_default_file(selected, monkeypatch):
    monkeypatch.delenv("OPENCDR_CORE_NAME")
    assert server._resolve_api() == ("https://ambient.invalid", "never-send")


def test_empty_explicit_file_is_not_permission_to_use_ambient_keys(selected, monkeypatch):
    monkeypatch.delenv("OPENCDR_CORE_NAME")
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", "")
    with pytest.raises(ValueError, match="connection file"):
        server._resolve_api()
