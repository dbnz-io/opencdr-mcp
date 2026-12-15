"""Read notification settings and guide private changes through the ocdr terminal."""

from typing import Any, Literal, get_args

from opencdr_deploy import notification_api as service
from opencdr_deploy import notification_support as support

from . import management

Action = Literal["setup", "test", "remove", "resume"]
Channel = Literal["slack", "discord", "email", "securityhub", "jira", "webhook"]


def _snapshot() -> dict:
    try:
        target, api = management.connection()
    except Exception:
        raise RuntimeError("Check the configured IAM account and AWS session.") from None
    if (
        target.mode not in ("fleet", "core")
        or target.access != "administrator"
        or target.identity is not None
    ):
        raise RuntimeError("Notification settings require a direct IAM administrator.")
    try:
        available, version = support.advertised(target.mode, api.verify())
    except Exception:
        raise RuntimeError("Could not verify notification support. Check IAM access.") from None
    if not available:
        raise RuntimeError(support.remedy(target.mode, version, live=True))
    try:
        return service.inventory(target, api)
    except service.Rejected:
        raise RuntimeError(
            "The service refused access. Check direct administrator access."
        ) from None
    except service.ReadUnavailable:
        raise RuntimeError(
            "Cannot read notifications. Check the service and AWS session."
        ) from None
    except Exception:
        raise RuntimeError(
            "Could not verify the notification inventory for this deployment."
        ) from None


def opencdr_notifications_list() -> dict[str, Any]:
    """Read redacted destinations, severity filters and latest test and delivery results.

    Requires a direct IAM administrator. A provider accepting a message does not confirm
    receipt by a person. This tool never sends a test or returns destination credentials.
    """
    info = _snapshot()
    return {
        **info,
        "receipt_note": (
            "Accepted means provider acceptance only. For an uncertain test or change, "
            "check the original request with ocdr notifications resume before retrying."
        ),
    }


def _blocked(info: dict, action: Action, channel: Channel | None) -> str | None:
    reason = support.blocker(info, action)
    if reason or action == "resume":
        # Only the original CLI installation can identify its pending requests.
        return reason
    if action == "setup":
        options = set(info["supported"]).difference(info.get("legacy_channels", []))
    else:
        options = {
            name
            for name, row in info["channels"].items()
            if action == "remove" or row.get("enabled", True)
        }
        if not options:
            if info["channels"]:
                return "Enable a destination before testing."
            return "Configure a destination first with ocdr notifications setup."
    if channel is not None and channel not in options:
        return "This channel is unavailable for that action. Check the notification inventory."
    return None


def opencdr_notifications_guide(action: Action, channel: Channel | None = None) -> dict[str, Any]:
    """Check availability and return an interactive ocdr command for a notification task.

    Requires a direct IAM administrator. This tool only reads settings. A person must run
    the command in their terminal to review changes, enter secrets privately, send a real
    test or check an earlier request. Never paste URLs, credentials or tokens into chat.
    """
    if action not in get_args(Action) or (channel is not None and channel not in get_args(Channel)):
        raise ValueError("Choose a supported notification action and channel.")
    info = _snapshot()
    mode = info["mode"]
    result = {
        "deployment": info["deployment"],
        "mode": mode,
        "revision": info["revision"],
        "action": action,
        "channel": channel,
    }
    reason = _blocked(info, action, channel)
    if reason:
        return {**result, "status": "blocked", "reason": reason}

    command = f"ocdr notifications {action} --mode {mode}"
    if channel:
        command += f" --channel {channel}"
    guidance = {
        "setup": (
            "Fleet alerts cover newly collected detections. Existing Core alerts continue, "
            "so shared destinations can receive duplicates."
            if mode == "fleet"
            else "This affects one Core. Existing rule settings and routes still apply."
        ),
        "test": (
            "The test bypasses severity filters and can send a real message, create a Jira "
            "issue or import a Security Hub finding."
        ),
        "remove": (
            "Review the destination before removal. Revoke unused credentials separately "
            "with the provider."
        ),
        "resume": (
            "Use the original CLI installation to check for a pending request. "
            "This tool cannot check the local request history."
        ),
    }
    return {
        **result,
        "status": "requires_terminal",
        "command": command,
        "instructions": (
            "Run in your terminal. Match the account, Region and stage before approving. "
            + guidance[action]
        ),
    }
