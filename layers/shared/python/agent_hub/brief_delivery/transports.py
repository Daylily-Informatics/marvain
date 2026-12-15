"""Private recipient transports. No integration-message history or general action queue."""

from __future__ import annotations

import base64
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any
from uuid import UUID

import boto3
import httpx
from botocore.exceptions import BotoCoreError, ClientError

from agent_hub.integrations.gmail import GmailCredentials, refresh_gmail_access_token
from agent_hub.integrations.store import get_integration_account
from agent_hub.provider_contracts import ProviderContractError, require_outbound_destination
from agent_hub.rds_data import RdsData

from .policy import Destination

_ACCOUNT_ACTION = {
    "slack": ("slack_post_message", "channel_id"),
    "email": ("gmail_send_message", "to"),
    "sms": ("twilio_send_sms", "to"),
}


class Unavailable(RuntimeError):
    """Safe reason codes only. Provider exceptions may contain private data."""


class Declined(RuntimeError):
    """A provider explicitly rejected this submission."""


@dataclass(frozen=True)
class Transport:
    channel: str
    destination: str = field(repr=False)
    base_url: str = field(repr=False)
    credentials: dict[str, Any] = field(repr=False)


def _secret(arn: str) -> dict[str, Any]:
    # These values include the revocable binding. Process-lifetime credential caching is unsafe here.
    try:
        value = boto3.client("secretsmanager").get_secret_value(SecretId=arn)
        return json.loads(value["SecretString"])
    except (BotoCoreError, ClientError, KeyError, ValueError, TypeError):
        raise Unavailable("recipient_secret_unavailable") from None


def _text(source: Mapping[str, Any], key: str) -> str:
    value = source.get(key)
    if not isinstance(value, str) or not value.strip() or value == "REPLACE_ME":
        raise Unavailable("destination_not_configured")
    return value


def _validate_credentials(channel: str, destination: str, credentials: dict[str, Any]) -> None:
    if channel == "slack":
        _text(credentials, "bot_token")
        if not re.fullmatch(r"D[A-Z0-9]+", destination):
            raise Unavailable("private_dm_required")
    elif channel == "email":
        for key in ("client_id", "client_secret", "refresh_token", "user_email"):
            _text(credentials, key)
        if not re.fullmatch(r"[A-Za-z0-9_.+%-]+@[A-Za-z0-9.-]+", destination):
            raise Unavailable("single_recipient_required")
    elif channel == "sms":
        _text(credentials, "auth_token")
        if not re.fullmatch(r"AC[a-fA-F0-9]{32}", _text(credentials, "account_sid")):
            raise Unavailable("invalid_twilio_sender")
        _text(credentials, "messaging_service_sid" if credentials.get("messaging_service_sid") else "from_number")
        if not re.fullmatch(r"\+[1-9][0-9]{1,14}", destination):
            raise Unavailable("single_recipient_required")
    elif channel == "push":
        region = re.escape(_text(os.environ, "AWS_REGION"))
        if not re.fullmatch(
            rf"arn:aws:sns:{region}:[0-9]{{12}}:endpoint/(APNS|APNS_SANDBOX|GCM)/[A-Za-z0-9_-]+/[a-f0-9-]+",
            destination,
        ):
            raise Unavailable("mobile_endpoint_required")
    else:
        raise Unavailable("unsupported_destination")


def prepare(
    db: RdsData,
    *,
    agent_id: str,
    principal: str,
    target: Destination,
    operation_id: UUID,
) -> Transport:
    channel = target.channel
    expected = {
        "agent_id": agent_id,
        "principal": principal,
        "channel": channel,
        "enrollment_id": str(target.enrollment_id),
        "state": "active",
    }
    if channel == "push":
        secret_arn = _text(os.environ, "MARVAIN_BRIEF_PUSH_SECRET_ARN")
        expected["destination"] = _text(os.environ, "MARVAIN_BRIEF_PUSH_ENDPOINT_ARN")
    else:
        account_id = str(target.integration_account_id)
        account = get_integration_account(db, integration_account_id=account_id)
        if not account or account.agent_id != agent_id or account.status != "active" or not account.default_space_id:
            raise Unavailable("account_unavailable")
        secret_arn = account.credentials_secret_arn
        expected.update(
            integration_account_id=account_id,
            space_id=account.default_space_id,
            public_base_url=_text(account.config, "public_base_url"),
        )

    credentials = _secret(secret_arn)
    binding = credentials.get("brief_recipient") if isinstance(credentials, dict) else None
    if not isinstance(binding, dict) or any(binding.get(key) != value for key, value in expected.items()):
        raise Unavailable("recipient_retired_or_unbound")
    if target.receive_full_copy and binding.get("allow_full_copy") is not True:
        raise Unavailable("full_copy_not_enrolled")
    base = _text(binding, "public_base_url")
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?:/[A-Za-z0-9_-]+)*", base):
        raise Unavailable("invalid_public_base_url")
    address = _text(binding, "destination")
    _validate_credentials(channel, address, credentials)
    if channel != "push":
        kind, field_name = _ACCOUNT_ACTION[channel]
        try:
            receipt = require_outbound_destination(
                db,
                action={
                    "kind": kind,
                    "agent_id": agent_id,
                    "space_id": expected["space_id"],
                    "action_id": str(operation_id),
                    "payload": {"integration_account_id": account_id, field_name: address},
                },
            )
        except ProviderContractError as exc:
            raise Unavailable(exc.code) from None
        if receipt is None:
            raise Unavailable("provider_contract_missing")
    return Transport(channel, address, base, credentials)


def _post(url: str, **kwargs: Any) -> dict[str, Any]:
    response = httpx.post(url, **kwargs)
    if 400 <= response.status_code < 500:
        raise Declined("provider_declined")
    response.raise_for_status()
    return response.json()


def _push(target: Transport, message: str, link: str) -> str:
    protocol = target.destination.split("/")[1]
    if protocol == "GCM":
        payload = {"fcmV1Message": {"message": {"notification": {"body": message}, "data": {"url": link}}}}
    else:
        payload = {"aps": {"alert": message}, "url": link}
    result = boto3.client("sns").publish(
        TargetArn=target.destination,
        MessageStructure="json",
        Message=json.dumps({"default": message, protocol: json.dumps(payload)}),
    )
    return result["MessageId"]


def send(target: Transport, *, message: str, agent_id: str, brief_id: str, full_copy: str | None) -> str:
    """Return the transport's acceptance identifier. Never return raw provider payloads."""
    # The URL fragment is for the authenticated client. It confers no authorization.
    link = f"{target.base_url}/briefs#agent={agent_id}&brief={brief_id}"
    credentials = target.credentials
    if full_copy is not None and target.channel not in {"slack", "email"}:
        raise Unavailable("full_copy_forbidden")
    if target.channel == "push":
        return _push(target, message, link)
    text = f"{message}\n{link}"
    if target.channel == "slack":
        blocks = {}
        if full_copy is not None:
            blocks["blocks"] = [
                {"type": "section", "text": {"type": "plain_text", "text": part}}
                for part in (text, full_copy)
            ]
        result = _post(
            "https://slack.com/api/chat.postMessage",
            headers={"Authorization": f"Bearer {credentials['bot_token']}"},
            json={
                "channel": target.destination,
                "text": text,
                "mrkdwn": False,
                "unfurl_links": False,
                "unfurl_media": False,
                **blocks,
            },
        )
        if not result["ok"]:
            raise Declined("provider_declined")
        return result["ts"]
    if target.channel == "sms":
        sid = credentials["account_sid"]
        sender = (
            {"MessagingServiceSid": credentials["messaging_service_sid"]}
            if credentials.get("messaging_service_sid")
            else {"From": credentials["from_number"]}
        )
        result = _post(
            f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json",
            auth=(sid, credentials["auth_token"]),
            data={"To": target.destination, "Body": text, **sender},
        )
        return result["sid"]
    if target.channel == "email":
        gmail = GmailCredentials(
            client_id=credentials["client_id"],
            client_secret=credentials["client_secret"],
            refresh_token=credentials["refresh_token"],
            user_email=credentials["user_email"],
        )
        email = EmailMessage()
        email["From"] = gmail.user_email
        email["To"] = target.destination
        email["Subject"] = "Marvain"
        email.set_content(text)
        if full_copy is not None:
            email.add_attachment(full_copy, subtype="plain", filename="brief.txt")
        token = refresh_gmail_access_token(gmail)
        result = _post(
            "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
            headers={"Authorization": f"Bearer {token}"},
            json={"raw": base64.urlsafe_b64encode(email.as_bytes()).decode("ascii")},
        )
        return result["id"]
    raise Unavailable("unsupported_destination")
