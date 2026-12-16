"""Exercise the installer signature verifier offline with ephemeral fixture keys."""

import json
import shutil
import subprocess
import time

import pytest
from opencdr_deploy import catalogue_client, signed_catalogue

from opencdr_mcp import release_tools, server


@pytest.fixture
def cache(tmp_path, monkeypatch):
    root = tmp_path / "private"
    root.mkdir(mode=0o700)
    monkeypatch.setattr(release_tools, "home_directory", lambda: root)
    monkeypatch.setattr(signed_catalogue, "TRUST", tmp_path / "signers")
    monkeypatch.setattr(catalogue_client, "_download", lambda: pytest.fail("network refresh"))
    return root / catalogue_client.CACHE


def test_missing_signer_and_empty_cache_are_distinct(cache):
    assert server.opencdr_releases_list()["state"] == "unconfigured"
    signed_catalogue.TRUST.touch()
    assert server.opencdr_releases_list() == {
        "state": "missing",
        "next_step": "Run ocdr release sync --official.",
    }
    assert not cache.exists()


@pytest.fixture(params=["dbnz-io", "opencdr-io"])
def verified(cache, request):
    keygen = shutil.which("ssh-keygen")
    if not keygen:
        pytest.skip("OpenSSH signing tools unavailable")
    private = cache.parent / "fixture"
    subprocess.run([keygen, "-q", "-t", "ed25519", "-N", "", "-f", str(private)], check=True)
    signer = private.with_suffix(".pub").read_text()
    signed_catalogue.TRUST.write_text(f"{signed_catalogue.SIGNER} {signer}")
    now = int(time.time())
    payload = signed_catalogue.serialize(
        {
            "schema": signed_catalogue.SCHEMA,
            "installer_contract": signed_catalogue.CONTRACT,
            "sequence": 7,
            "issued_at": now,
            "expires_at": now + 300,
            "releases": {
                part: [
                    {
                        "url": (
                            f"https://github.com/{request.param}/{product}/releases/"
                            "download/v1.0.0/release.json"
                        ),
                        "manifest_sha256": character * 64,
                    }
                ]
                for part, product, character in [
                    ("core", "opencdr", "a"),
                    ("fleet", "opencdr-fleet-manager", "b"),
                ]
            },
        }
    )
    signature = subprocess.run(
        [keygen, "-Y", "sign", "-f", str(private), "-n", signed_catalogue.NAMESPACE],
        check=True,
        input=payload,
        capture_output=True,
    ).stdout
    cache.write_bytes(signed_catalogue.pack(payload, signature))
    cache.chmod(0o600)
    return cache


def test_local_catalogue_has_only_authenticated_versions(verified):
    original = verified.read_bytes()
    report = server.opencdr_releases_list()
    assert report["state"] == "verified" and report["sequence"] == 7
    assert report["source"] == "local_official_catalogue"
    assert report["releases"] == {
        "core": [{"version": "1.0.0", "manifest_sha256": "a" * 64}],
        "fleet": [{"version": "1.0.0", "manifest_sha256": "b" * 64}],
    }
    assert verified.read_bytes() == original


@pytest.mark.parametrize("condition", ["tampered", "expired", "permissions", "signer_missing"])
def test_untrusted_cache_does_not_disclose_entries(verified, condition, monkeypatch):
    if condition == "tampered":
        payload, signature = signed_catalogue.unpack(verified.read_bytes())
        verified.write_bytes(signed_catalogue.pack(payload.replace(b"1.0.0", b"9.9.9"), signature))
    elif condition == "expired":
        later = time.time() + 400
        monkeypatch.setattr(signed_catalogue.time, "time", lambda: later)
    elif condition == "permissions":
        verified.chmod(0o644)
    else:
        monkeypatch.setattr(signed_catalogue, "TRUST", verified.parent / "missing")
    report = server.opencdr_releases_list()
    assert report["state"] == "unverified" and "releases" not in report
    assert str(verified.parent) not in json.dumps(report)
