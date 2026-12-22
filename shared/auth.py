"""Shared API token authentication helper and CSV cell safety utilities."""

from __future__ import annotations

from datetime import datetime
import hmac
from typing import Any

from fastapi import HTTPException, Request

from shared.time_utils import to_ist


def require_api_auth(request: Request) -> None:
    """Enforce Bearer / X-API-Key authentication on mutating routes when api_auth_token is set."""
    expected = (request.app.state.settings.api_auth_token or "").strip()
    if not expected:
        return

    auth_header = request.headers.get("Authorization", "")
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    api_key = request.headers.get("X-API-Key", "").strip()
    supplied = bearer or api_key

    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API token (set Authorization: Bearer <token> or X-API-Key).",
        )


def safe_csv_cell(value: Any) -> str:
    """Serialize a CSV field while neutralizing spreadsheet formula injection."""
    if value is None:
        return ""
    text = str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def format_ist_csv(dt: datetime | None) -> str:
    ist = to_ist(dt)
    if ist is None:
        return ""
    return ist.strftime("%Y-%m-%d %H:%M:%S IST")
