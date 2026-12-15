import io
import json
from unittest.mock import Mock

import pytest
from botocore.credentials import Credentials
from opencdr_deploy import core_api

from opencdr_mcp.core import CoreTarget
from opencdr_mcp.fleet import FleetError

URL = "https://example.execute-api.us-east-1.amazonaws.com/dev"
OWNER = {"account_id": "123456789012", "home_region": "us-east-1", "stage": "dev"}
CONFIG = {
    "url": URL,
    "deployment": OWNER,
    "access": "operator",
    "auth_mode": "iam",
    "aws_profile": "member",
    "key": "ignored",
}
STATUS = {
    "product": "OpenCDR Core",
    "deployment": OWNER,
    "management_contract_version": "2.0.0",
    "capabilities": {"iam_management": True},
}


def response(data, code=200):
    stream = io.BytesIO(data if isinstance(data, bytes) else json.dumps(data).encode())
    stream.code = code
    return stream


def target(monkeypatch, *responses):
    session = Mock()
    session.get_credentials.return_value = Credentials("id", "secret", "session")
    factory = Mock(return_value=session)
    transport = Mock(side_effect=responses)
    monkeypatch.setattr(core_api, "open_session", factory)
    monkeypatch.setattr(core_api, "open_request", transport)
    client = CoreTarget(CONFIG)
    assert isinstance(client.client, core_api.CoreAPI)
    assert "key" not in client.client.config
    factory.assert_called_once_with(profile_name="member", region_name="us-east-1")
    return client, transport


def test_core_iam_checks_identity_then_preserves_partial_conflict(monkeypatch):
    client, transport = target(
        monkeypatch, response(STATUS), response({"completed": ["first"]}, 409)
    )
    result = client.request("POST", "/rule-releases/apply", json={"expected_plan_digest": "review"})
    assert result == (409, {"completed": ["first"]})
    assert client.report == STATUS
    status, mutation = [call.args[0] for call in transport.call_args_list]
    assert status.method == "GET" and status.full_url == URL + "/management/operator/status"
    assert mutation.method == "POST"
    assert mutation.full_url == URL + "/management/operator/rule-releases/apply"
    assert json.loads(mutation.data) == {"expected_plan_digest": "review"}
    assert mutation.headers["Authorization"].startswith("AWS4-HMAC-SHA256")
    assert "x-api-key" not in {k.lower() for k in mutation.headers}


@pytest.mark.parametrize(
    "override",
    [
        {"deployment": {"account_id": "999999999999"}},
        {"management_contract_version": "1.0.0"},
        {"capabilities": {}},
        {"capabilities": None},
    ],
)
def test_core_iam_refuses_unknown_identity_or_contract_before_writing(monkeypatch, override):
    client, transport = target(monkeypatch, response({**STATUS, **override}))
    with pytest.raises(FleetError, match="identity or IAM contract|capability report"):
        client.request("PUT", "/rules/test", json={})
    transport.assert_called_once()
    assert transport.call_args.args[0].method == "GET"
    assert client.report is None


def test_core_delete_and_query_remain_bound_to_verified_request(monkeypatch):
    client, transport = target(monkeypatch, response(STATUS), response({}), response({}))
    client.request("DELETE", "/rules/a%2Fb?rule_kind=signal", params={"expected_rev": 7})
    client.request("GET", "/alerts", params={"next": "a+b/c=", "ignored": None})
    _, deletion, read = [call.args[0] for call in transport.call_args_list]
    assert deletion.method == "DELETE" and deletion.data is None
    assert (
        deletion.full_url
        == URL + "/management/operator/rules/a%2Fb?rule_kind=signal&expected_rev=7"
    )
    assert read.full_url == URL + "/management/operator/alerts?next=a%2Bb%2Fc%3D"


def test_core_limits_and_lost_response(monkeypatch):
    client, transport = target(
        monkeypatch, response(STATUS), response(b"x" * 2_000_001), TimeoutError()
    )
    with pytest.raises(FleetError, match="2 MB"):
        client.request("POST", "/cases", json={"x": "x" * 2_000_000})
    with pytest.raises(FleetError, match="2 MB"):
        client.request("GET", "/cases")
    with pytest.raises(FleetError, match="outcome unknown"):
        client.request("POST", "/cases", json={})
    assert transport.call_count == 3


@pytest.mark.parametrize(
    "change",
    [
        {"aws_profile": ""},
        {"access": "integration"},
        {"url": "http://example/dev"},
        {"deployment": None},
        {"deployment": {**OWNER, "stage": "prod"}},
        {"identity": {"subject": "alone"}},
    ],
)
def test_core_rejects_invalid_config_before_session(monkeypatch, change):
    factory = Mock(side_effect=AssertionError("unexpected AWS session"))
    monkeypatch.setattr(core_api, "open_session", factory)
    with pytest.raises(FleetError):
        CoreTarget({**CONFIG, **change})
    factory.assert_not_called()


@pytest.mark.parametrize("path", ["//attacker", "///attacker", "/%2e%2e/status", "/foo#fragment"])
def test_core_unsafe_path_fails_before_probe(monkeypatch, path):
    client, transport = target(monkeypatch)
    with pytest.raises(FleetError):
        client.request("GET", path)
    transport.assert_not_called()
