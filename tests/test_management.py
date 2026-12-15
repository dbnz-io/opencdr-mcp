"""Fleet reads exercise deployment validation, signing and the real ocdr rule proxy."""

import io
import json
import os
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

import pytest
from botocore.credentials import Credentials
from opencdr_deploy import fleet_api

from opencdr_mcp import management, server

REGION = "us-east-1"
HOST = f"manager.execute-api.{REGION}.amazonaws.com"
OWNER = {"account_id": "100000000000", "home_region": REGION, "stage": "prod"}
DEPLOYMENT = {"account_id": "200000000000", "home_region": REGION, "stage": "prod"}
MANAGER = {
    "product": "OpenCDR Fleet Manager",
    "fleet_contract_version": "1.0.0",
    "deployment": OWNER,
}
CORE = {
    "product": "OpenCDR Core",
    "deployment": DEPLOYMENT,
    "management_contract_version": "2.1.0",
    "capabilities": {"iam_management": True},
    "configuration": {"generation": "revision-1", "supported": True, "writing": False},
}
MEMBER = {
    "agent_id": "selected",
    "account_id": DEPLOYMENT["account_id"],
    "region": REGION,
    "stage": "prod",
    "api_url": f"https://member.execute-api.{REGION}.amazonaws.com/prod",
    "enabled": True,
    "auth_mode": "iam",
    "allow_writes": True,
    "rev": 42,
}


@pytest.fixture
def fleet(monkeypatch, tmp_path):
    for key in tuple(os.environ):
        if key.startswith("OPENCDR_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("HOME", str(tmp_path))
    config = tmp_path / "fleet.json"
    config.write_text(
        json.dumps(
            {
                "mode": "fleet",
                "fleet": {
                    "url": f"https://{HOST}/prod",
                    "aws_profile": "observer-test",
                    "security_account_id": OWNER["account_id"],
                    "access": "observer",
                    "region": REGION,
                    "stage": "prod",
                },
            }
        )
    )
    monkeypatch.setenv("OPENCDR_CONFIG_FILE", str(config))
    monkeypatch.setenv("OPENCDR_API_KEY", "unrelated")
    session = Mock()
    session.get_credentials.return_value = Credentials("example", "secret")
    monkeypatch.setattr(fleet_api, "aws_session", lambda config: session)
    state = {"requests": [], "agent": dict(MEMBER), "status": dict(CORE)}

    def send(request, **kwargs):
        url = urlsplit(request.full_url)
        assert url.hostname == HOST and url.path.startswith("/prod/management/observer/v1/")
        assert request.get_method() == "GET" and request.data is None
        assert request.get_header("Authorization").startswith("AWS4-HMAC-SHA256 ")
        path = url.path.removeprefix("/prod/management/observer/v1")
        state["requests"].append(path)
        if path == "/status":
            body = MANAGER
        elif path == "/agents/selected":
            body = {"agent": state["agent"]}
        else:
            assert path.startswith("/agents/selected/api/")
            route = path.removeprefix("/agents/selected/api")
            if route == "/status":
                result = state["status"]
            elif route == "/rules":
                kind = parse_qs(url.query)["rule_kind"][0]
                result = {"items": [], "has_next": False, "query": {"rule_kind": kind}}
            else:
                assert route in ("/rules/runtime-status", "/settings/global")
                result = {}
            body = {
                "agent_id": "selected",
                "attempted": True,
                "status_code": 200,
                "body": result,
            }
            if state.get("change_after_read"):
                state["agent"]["rev"] += 1
        response = io.BytesIO(json.dumps(body).encode())
        response.code = 200
        return response

    monkeypatch.setattr(fleet_api, "open_request", send)
    return state


def test_fleet_package_status_stays_on_selected_registration(fleet):
    result = server.opencdr_detection_packages_status("selected")
    assert result["deployment"] == DEPLOYMENT
    assert result["agent_id"] == "selected" and result["fleet_routing"] == "not_checked"
    assert result["inventory_state"] == "read" and result["counts"]["stored"] == 0
    assert result["generation"] == "revision-1"
    paths = fleet["requests"]
    assert paths.count("/agents/selected/api/status") >= 2
    for index, route in enumerate(paths):
        if "/api/" in route:
            assert paths[index - 1] == paths[index + 1] == "/agents/selected"


@pytest.mark.parametrize("agent", [None, "invalid/path", ""])
def test_agent_required_before_io(fleet, agent):
    with pytest.raises((ValueError, fleet_api.FleetManagerError)):
        server.opencdr_detection_packages_status(agent)
    assert not fleet["requests"]


@pytest.mark.parametrize(
    "update",
    [
        {"agent_id": "other"},
        {"enabled": False},
        {"auth_mode": "key"},
        {"rev": 0},
        {"api_url": "https://other.example/prod"},
    ],
)
def test_unusable_registrations_never_reach_a_core(fleet, update):
    fleet["agent"].update(update)
    with pytest.raises(RuntimeError, match="Could not verify"):
        server.opencdr_detection_packages_coverage("selected")
    assert not any("/api/" in route for route in fleet["requests"])


@pytest.mark.parametrize("failure", ["switched_after_proxy_read", "wrong_core"])
def test_registration_and_core_identity_checked(fleet, failure):
    if failure == "switched_after_proxy_read":
        fleet["change_after_read"] = True
    else:
        fleet["status"]["deployment"] = OWNER
    with pytest.raises(RuntimeError, match="Could not verify"):
        server.opencdr_detection_packages_status("selected")
    assert fleet["requests"].count("/agents/selected/api/status") == 1


def test_reader_rejects_writes_and_get_bodies_before_transport(fleet):
    _, api = management.core_connection("selected")
    calls = len(fleet["requests"])
    for method, data in [("GET", {}), ("POST", {}), ("DELETE", None)]:
        with pytest.raises(fleet_api.FleetManagerError, match="only supports reads"):
            api.request(method, "/rules", data)
    assert len(fleet["requests"]) == calls
