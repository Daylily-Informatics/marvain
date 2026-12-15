"""Operator-allowlisted web observations and transient, authorized first-party exports."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

import httpx

from .core import Intake, Page, SourceError, SourceItem, encode, extract, now, required, snapshot


def public_url(value: str) -> str:
    """Accept explicit public DNS names only. No credentials, fragments or ambiguous authorities."""
    try:
        parts = urlsplit(required(value, "url"))
        if (
            parts.scheme == "https"
            and parts.hostname
            and parts.netloc == parts.hostname
            and re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", parts.hostname)
            and not parts.fragment
            and not any(ch.isspace() or ord(ch) < 32 or ch == "\\" for ch in value)
        ):
            return parts.hostname
    except ValueError:
        pass
    raise SourceError("invalid_public_url")


def _public_address(host: str) -> str:
    try:
        entries = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        raise SourceError("source_dns_failed") from None
    addresses = [ipaddress.ip_address(row[4][0]) for row in entries]
    if not addresses or any(
        not addr.is_global or addr.is_multicast or addr.is_reserved or addr.is_link_local for addr in addresses
    ):
        raise SourceError("non_public_destination")
    return str(addresses[0])


def web(reader: Intake, state: dict) -> Page:
    allowed = reader.credentials.get("allowed_urls")
    urls = reader.scope["urls"]
    if not isinstance(allowed, list) or any(url not in allowed for url in urls):
        raise SourceError("url_not_authorized")
    index = state["index"] if state else 0
    url = urls[index]
    host = public_url(url)
    # Connect to the checked address with the original hostname for TLS and HTTP.
    target = httpx.URL(url).copy_with(host=_public_address(host))
    response = reader.request("GET", str(target), headers={"Host": host}, extensions={"sni_hostname": host})
    media = required(response.headers.get("content-type"), "media_type")
    data = response.content
    reader.items.append(SourceItem(url, snapshot(data), host, extract(data, media), data, media, url, now()))
    reader.gaps.append("web_current_response_only")
    return reader.page(more={"index": index + 1} if index + 1 < len(urls) else None)


def exports(reader: Intake, state: dict) -> Page:
    """The service passes one already-authorized export in memory. There is no export URL."""
    if reader.scope["collection_id"] != reader.credentials.get("collection_id"):
        raise SourceError("collection_not_authorized")
    version = reader.secret("export_version")
    if state and state["version"] != version:
        raise SourceError("export_version_changed")
    index = state["index"] if state else 0
    items = reader.credentials.get("items")
    if not isinstance(items, list) or index < 0 or (state and index >= len(items)):
        raise SourceError("invalid_export_items")
    if items:
        item = items[index]
        if not isinstance(item, dict) or set(item) - {
            "source_id", "revision", "title", "text", "uri", "observed_at", "deleted"
        }:
            raise SourceError("invalid_export_item")
        reader.items.append(
            SourceItem(
                source_id=item["source_id"],
                revision=item["revision"],
                title=item["title"],
                text=item["text"],
                content=encode(item),
                media_type="application/json",
                uri=item["uri"],
                observed_at=item["observed_at"],
                deleted=item.get("deleted", False),
            )
        )
    reader.gaps.append("export_supplied_items_only")
    return reader.page(more={"version": version, "index": index + 1} if index + 1 < len(items) else None)
