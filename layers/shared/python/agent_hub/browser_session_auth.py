"""Marvain's Hosted UI login and signed browser sessions."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

import boto3
from daylily_auth_cognito.browser import Cognito, Login, Transaction
from daylily_auth_cognito.errors import AccessDenied, Unavailable
from daylily_auth_cognito.runtime import VerifiedLogin
from daylily_auth_cognito.sessions import Session, SessionProfile, SignedCookieSessions, Subject
from daylily_auth_cognito.web import Browser
from fastapi import Request

from agent_hub.auth import AuthenticatedUser
from agent_hub.auth_policy import require_allowed_human_email
from agent_hub.cognito import token_verifier
from agent_hub.config import HubConfig


@dataclass(frozen=True)
class DynamoLoginTransactions:
    """Share one-use PKCE transactions across Lambda workers. DynamoDB TTL cleans abandoned logins."""

    client: Any
    table: str

    def put(self, key: str, transaction: Transaction) -> None:
        self.client.put_item(
            TableName=self.table,
            Item={
                "state": {"S": key},
                "expires_at": {"N": str(transaction.expires_at)},
                "payload": {"S": json.dumps(asdict(transaction))},
            },
            ConditionExpression="attribute_not_exists(#state)",
            ExpressionAttributeNames={"#state": "state"},
        )

    def take(self, key: str) -> Transaction | None:
        item = self.client.delete_item(
            TableName=self.table, Key={"state": {"S": key}}, ReturnValues="ALL_OLD"
        ).get("Attributes")
        if not item:
            return None
        data = json.loads(item["payload"]["S"])
        data["provider"] = tuple(data["provider"])
        data["scopes"] = tuple(data["scopes"])
        return Transaction(**data)


@dataclass(frozen=True)
class MarvainBrowser:
    browser: Browser
    login: Login
    public_base_url: str


def configure_browser(
    cfg: HubConfig, *, session_secret: str, transaction_table: str, ensure_user: Callable[..., str]
) -> MarvainBrowser:
    if not cfg.cognito_domain or not cfg.cognito_redirect_uri or not cfg.cognito_redirect_uri.endswith("/auth/callback"):
        raise RuntimeError("COGNITO_DOMAIN and an HTTPS COGNITO_REDIRECT_URI ending in /auth/callback are required")
    if not transaction_table:
        raise RuntimeError("MARVAIN_OAUTH_TRANSACTIONS_TABLE is required")
    if len(session_secret.encode()) < 32:
        raise RuntimeError("The session signing secret must contain at least 32 random bytes")

    def resolve(evidence: VerifiedLogin) -> SessionProfile:
        identity = evidence.identity
        try:
            email = require_allowed_human_email(
                email=identity.claims.get("email"),
                email_verified=identity.claims.get("email_verified"),
                allowed_domains=cfg.auth_allowed_email_domains,
            )
        except PermissionError as exc:
            raise AccessDenied("A verified email in an allowed domain is required") from exc
        try:
            user_id = ensure_user(cognito_sub=identity.subject, email=email)
        except Exception as exc:
            raise Unavailable("Marvain user registration unavailable") from exc
        return SessionProfile(
            subject=Subject(issuer=identity.issuer, subject=identity.subject),
            context={"user_id": user_id, "email": email, "email_verified": True},
        )

    def authorize(session: Session) -> bool:
        if session.identity.issuer != cfg.cognito_issuer or not session.context.get("user_id"):
            return False
        try:
            require_allowed_human_email(
                email=session.context.get("email"),
                email_verified=session.context.get("email_verified"),
                allowed_domains=cfg.auth_allowed_email_domains,
            )
        except PermissionError:
            return False
        return True

    provider = Cognito(
        verifier=token_verifier(cfg),
        domain=cfg.cognito_domain,
        client_secret=cfg.cognito_user_pool_client_secret,
        identity_provider=cfg.cognito_identity_provider or None,
    )
    login = Login(
        name=f"marvain-{cfg.stage}",
        provider=provider,
        callback_url=cfg.cognito_redirect_uri,
        transactions=DynamoLoginTransactions(
            client=boto3.client("dynamodb", region_name=cfg.cognito_region), table=transaction_table
        ),
        lifetime=600,
        scopes=("openid", "email", "profile", "aws.cognito.signin.user.admin"),
        resolve=resolve,
    )
    sessions = SignedCookieSessions(
        signing_key=hmac.digest(session_secret.encode(), b"marvain:cognito:browser:v4", "sha256"),
        scope=f"{login.name}:{cfg.cognito_issuer}:{provider.client_id}:{login.callback_url}",
        lifetime=8 * 3600,
        absolute_lifetime=8 * 3600,
        context_fields=frozenset({"user_id", "email", "email_verified"}),
        authorize=authorize,
    )
    return MarvainBrowser(
        browser=Browser(sessions=sessions, cookie="__Host-marvain-v4"),
        login=login,
        public_base_url=login.callback_url.removesuffix("/auth/callback"),
    )


def resolve_browser_session_user(request: Request) -> AuthenticatedUser:
    auth: MarvainBrowser = request.app.state.marvain_browser
    session = auth.browser.current(request)
    # SignedCookieSessions supplies a new nonce on each login.
    value = request.cookies[auth.browser.cookie]
    request.state.identity_check_binding = hashlib.sha256(b"session:" + value.encode()).hexdigest()
    return AuthenticatedUser(
        user_id=str(session.context["user_id"]),
        cognito_sub=session.identity.subject,
        email=str(session.context["email"]),
    )
