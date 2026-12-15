"""Exercise both shared clients at their last offline boundary."""

import io
import json
from unittest.mock import Mock

import pytest
from botocore.credentials import Credentials
from opencdr_deploy import core_api, delegation, fleet_api

from opencdr_mcp.core import CoreTarget
from opencdr_mcp.delegation import delegated_request
from opencdr_mcp.fleet import FleetClient, FleetConnection, FleetError

IDENTITY = {"issuer": "opencdr-saas", "tenant": "org-a", "subject": "user-a"}
OWNER = {"account_id": "123456789012", "home_region": "us-east-1", "stage": "dev"}
URL = "https://abc.execute-api.us-east-1.amazonaws.com/dev"


def request_route(monkeypatch, prefix):
    session = Mock()
    session.get_credentials.return_value = Credentials("id", "secret", "session")
    if prefix:
        monkeypatch.setattr(fleet_api, "aws_session", Mock(return_value=session))
        client = FleetClient(
            FleetConnection(URL, "reader", "123456789012", "us-east-1", "dev", "triage", IDENTITY)
        )
        return client.request
    monkeypatch.setattr(core_api, "open_session", Mock(return_value=session))
    core = CoreTarget(
        {
            "url": URL,
            "aws_profile": "reader",
            "deployment": OWNER,
            "identity": IDENTITY,
            "access": "triage",
        }
    )

    def request(method, path, *, params=None, json_body=None):
        return core.request(method, path, params=params, json=json_body)

    return request


def response(status, body):
    stream = io.BytesIO(json.dumps(body).encode())
    stream.code = status
    return stream


def core_status():
    return response(
        200,
        {
            "product": "OpenCDR Core",
            "management_contract_version": "2.0.0",
            "capabilities": {"iam_management": True},
            "deployment": OWNER,
        },
    )


@pytest.mark.parametrize("prefix", ["/v1", ""])
@pytest.mark.parametrize("method", ["GET", "DELETE"])
def test_mcp_signs_human_scope_and_never_retries_or_downgrades(monkeypatch, prefix, method):
    assert delegated_request is delegation.delegated_request
    request = request_route(monkeypatch, prefix)
    results = [] if prefix else [core_status()]
    results.extend([response(403, {"code": "identity_denied"}), TimeoutError("lost")])
    send = Mock(side_effect=results)
    monkeypatch.setattr(fleet_api if prefix else core_api, "open_request", send)
    monkeypatch.setattr(delegation.time, "time", lambda: 1000)
    assert request(method, prefix + "/detections?rev=7", params={"agent_ids": "a,b"}) == (
        403,
        {"code": "identity_denied"},
    )
    assert send.call_count == (1 if prefix else 2)
    if not prefix:
        probe = send.call_args_list[0].args[0]
        assert probe.method == "GET" and probe.full_url == URL + "/management/triage/status"
    sent = send.call_args.args[0]
    assert (
        sent.method == "POST"
        and sent.full_url == URL + "/management/triage" + prefix + "/delegated"
    )
    assert sent.headers["Authorization"].startswith("AWS4-HMAC-SHA256")
    assert "x-api-key" not in {k.lower() for k in sent.headers}
    assert json.loads(sent.data) == {
        "identity": {**IDENTITY, "audience": OWNER, "issued_at": 1000, "expires_at": 1060},
        "operation": {
            "method": method,
            "path": prefix + "/detections",
            "query": {"rev": "7", "agent_ids": "a,b"},
            "body": {},
        },
    }
    send.reset_mock()
    with pytest.raises(FleetError, match="unknown"):
        request("POST", prefix + "/cases", json_body={"request_id": "a" * 32})
    send.assert_called_once()


@pytest.mark.parametrize("prefix", ["/v1", ""])
def test_mcp_envelope_size_and_ambiguous_queries_fail_before_operation(monkeypatch, prefix):
    send = Mock(side_effect=[] if prefix else [core_status()])
    monkeypatch.setattr(fleet_api if prefix else core_api, "open_request", send)
    request = request_route(monkeypatch, prefix)
    with pytest.raises(FleetError, match="2 MB"):
        request("POST", prefix + "/cases", json_body={"data": "a" * 1_999_980})
    with pytest.raises(FleetError, match="Duplicate"):
        request("GET", prefix + "/cases?status=open", params={"status": "closed"})
    with pytest.raises(FleetError, match="Nested"):
        request("POST", prefix + "/delegated", json_body={})
    assert send.call_count == (0 if prefix else 1)
