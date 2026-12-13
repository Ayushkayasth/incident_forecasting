"""Utilities for extracting clean text and outbound links from HTML and validating external URLs."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from html import unescape
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def parse_json_object(text: str) -> dict[str, Any]:
    """Parse a JSON object from LLM output, stripping markdown code fences if present."""
    cleaned = (text or "").strip()
    if cleaned.startswith("```"):
        cleaned = _CODE_FENCE_RE.sub("", cleaned).strip()
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                parsed = json.loads(cleaned[start : end + 1])
                return parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError:
                return {}
        return {}


class _ReadableHTMLParser(HTMLParser):
    """Lightweight stdlib HTML-to-text parser that skips script/style blocks and collects links."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "head"})
    _BLOCK_TAGS = frozenset({"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "article", "section"})

    def __init__(self, base_url: str | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = base_url
        self._skip_depth = 0
        self._chunks: list[str] = []
        self.links: list[str] = []
        self._seen_links: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if tag_l in self._BLOCK_TAGS:
            self._chunks.append("\n")
        if tag_l == "a":
            href = dict(attrs).get("href")
            if href:
                resolved = urljoin(self._base_url, href.strip()) if self._base_url else href.strip()
                if resolved.startswith(("http://", "https://")) and resolved not in self._seen_links:
                    self._seen_links.add(resolved)
                    self.links.append(resolved)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag_l in self._BLOCK_TAGS and self._skip_depth == 0:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._chunks.append(data)

    def get_text(self) -> str:
        raw = unescape("".join(self._chunks))
        raw = re.sub(r"[ \t\r\f\v]+", " ", raw)
        raw = re.sub(r"\n{3,}", "\n\n", raw)
        return raw.strip()


def html_to_text_and_links(html_content: str, base_url: str | None = None) -> tuple[str, list[str]]:
    """Extract readable plain text and HTTP(S) links from HTML content."""
    if not html_content:
        return "", []
    parser = _ReadableHTMLParser(base_url=base_url)
    parser.feed(html_content)
    parser.close()
    return parser.get_text(), parser.links


def validate_public_http_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate that a URL is a public HTTP(S) target and not a private/loopback SSRF address."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported or malformed URL: {url!r}")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".local"):
        raise ValueError(f"Blocked local hostname: {hostname!r}")

    def _check_ip(ip_str: str) -> None:
        ip = ipaddress.ip_address(ip_str)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"Blocked non-public IP address: {ip_str}")

    try:
        _check_ip(hostname)
        return url.strip()
    except ValueError as exc:
        if "Blocked non-public IP" in str(exc):
            raise

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(hostname, None)
            for info in infos:
                addr = info[4][0]
                _check_ip(addr)
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve hostname {hostname!r}: {exc}") from exc

    return url.strip()
