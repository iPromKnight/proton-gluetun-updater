#!/usr/bin/env python3
"""
auth_helper.py — SRP + 2FA broker for the Go orchestrator.

Reads a single JSON object from stdin, performs the requested Proton auth
operation, and prints the result to stdout. Designed to be invoked once per
fetch by the Go binary via os/exec.

Stdin shape (one of):
    {"username": "...", "password": "..."}              — fresh login
    {"username": "...", "password": "...", "totp_code": "..."}  — login + 2FA
    {"session": {...}}                                  — reuse cached session

Exit codes:
    0  — success; stdout = {"server_list": <raw API response>, "session": {...}}
    1  — generic error;  stderr = {"error": "..."}
    2  — 2FA required;   stdout = {"need_2fa": true}
    3  — session expired (cached session no longer valid)

This file is invoked from the Go binary; it never runs as a long-lived
process and holds no shared state between invocations.
"""
from __future__ import annotations

import asyncio
import json
import sys
import traceback
from typing import Any

try:
    from proton.session import Session
    from proton.session.exceptions import (
        ProtonAPI2FANeeded,
        ProtonAPIAuthenticationNeeded,
    )
except Exception as e:  # pragma: no cover - import-time failure
    sys.stderr.write(json.dumps({"error": f"proton-core import failed: {e}"}))
    sys.exit(1)


APP_VERSION = "linux-vpn-cli@4.15.2"
USER_AGENT = "ProtonVPN/4.15.2 (Linux)"
LOGICALS_ENDPOINT = "/vpn/v1/logicals?SecureCoreFilter=all&WithIpV6=1"


def _err(msg: str) -> None:
    """Write a structured error payload to stderr and exit 1."""
    sys.stderr.write(json.dumps({"error": msg}))
    sys.exit(1)


def _session_dump(session: Session) -> dict[str, Any]:
    """Serialise the session to an opaque JSON-safe dict.

    proton-core's Session implements the pickle protocol via __getstate__ /
    __setstate__ rather than dump/load helpers. The state dict it returns is
    JSON-serialisable (strings/ints/lists/dicts only — no bytes, no objects).
    The Go side persists this verbatim and hands it back on the next call;
    _session_load is the inverse.

    Returns an empty dict if the session isn't authenticated yet (UID is
    None) — that's the same shape __getstate__ returns in that case.
    """
    try:
        state = session.__getstate__()
    except Exception as e:
        sys.stderr.write(json.dumps({"warn": f"session __getstate__ failed: {e}"}))
        return {}
    # __getstate__ already returns a JSON-friendly dict; round-trip through
    # json to surface any non-serialisable values early rather than leaving
    # them for the Go side to choke on.
    try:
        return json.loads(json.dumps(state))
    except (TypeError, ValueError) as e:
        sys.stderr.write(json.dumps({"warn": f"session state not JSON-safe: {e}"}))
        return {}


def _session_load(blob: dict[str, Any]) -> Session:
    """Reconstruct a Session from a previously dumped blob.

    proton-core uses __setstate__ rather than a public load() method. On any
    load failure we exit 3 ("session expired") so the Go side drops the
    cached file and re-auths from credentials.
    """
    session = Session(appversion=APP_VERSION, user_agent=USER_AGENT)
    if not blob:
        # Empty dict means "no session" — treat as expired.
        sys.exit(3)
    try:
        session.__setstate__(blob)
    except Exception as e:
        sys.stderr.write(json.dumps({"error": f"session load failed: {e}"}))
        sys.exit(3)
    # If the restored session has no UID, it wasn't actually authenticated.
    if getattr(session, "UID", None) is None:
        sys.exit(3)
    return session


async def _do_login(payload: dict[str, Any]) -> dict[str, Any]:
    """Run an end-to-end login flow with optional TOTP."""
    session = Session(appversion=APP_VERSION, user_agent=USER_AGENT)
    ok = await session.async_authenticate(payload["username"], payload["password"])
    if not ok:
        _err("Authentication failed — check credentials.")

    try:
        server_list = await session.async_api_request(LOGICALS_ENDPOINT)
    except ProtonAPI2FANeeded:
        # Validate that TOTP is actually enabled on the account. The
        # private attribute access mirrors the reference Python.
        tfa_info = getattr(session, "_Session__2FA", None) or {}
        enabled = tfa_info.get("Enabled", 0)
        if enabled and not (enabled & 1):
            _err(
                "2FA is required but TOTP is not enabled on this account "
                "(FIDO2 / hardware-key only). Only TOTP codes are supported."
            )

        totp = payload.get("totp_code")
        if not totp:
            # Signal to the Go side that we need a code.
            sys.stdout.write(json.dumps({"need_2fa": True}))
            sys.exit(2)

        success = await session.async_validate_2fa_code(totp)
        if not success:
            # Distinguish "invalid code" from other errors via exit code 2,
            # so the Go orchestrator can prompt for a fresh code.
            sys.stdout.write(json.dumps({"need_2fa": True, "invalid": True}))
            sys.exit(2)
        server_list = await session.async_api_request(LOGICALS_ENDPOINT)

    return {"server_list": server_list, "session": _session_dump(session)}


async def _do_reuse(payload: dict[str, Any]) -> dict[str, Any]:
    """Reuse a previously cached session to fetch the server list."""
    session = _session_load(payload["session"])
    try:
        server_list = await session.async_api_request(LOGICALS_ENDPOINT)
    except ProtonAPIAuthenticationNeeded:
        # Token has expired and refresh isn't available — let the Go side
        # know to drop the cache and start over with credentials.
        sys.exit(3)
    except ProtonAPI2FANeeded:
        # The cached session lost its 2FA validation — treat as expired so
        # the orchestrator can re-do the full credential + TOTP dance.
        sys.exit(3)
    return {"server_list": server_list, "session": _session_dump(session)}


async def _main() -> None:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw)
    except Exception as e:
        _err(f"Invalid stdin JSON: {e}")

    if "session" in payload and not payload.get("username"):
        result = await _do_reuse(payload)
    elif payload.get("username") and payload.get("password"):
        result = await _do_login(payload)
    else:
        _err("Need either {username,password} or {session} on stdin.")

    sys.stdout.write(json.dumps(result))


if __name__ == "__main__":
    try:
        asyncio.run(_main())
    except SystemExit:
        raise
    except Exception as e:
        sys.stderr.write(json.dumps({
            "error": f"{type(e).__name__}: {e}",
            "trace": traceback.format_exc(),
        }))
        sys.exit(1)
