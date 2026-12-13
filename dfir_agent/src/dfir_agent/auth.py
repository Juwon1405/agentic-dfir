from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)


_CREDENTIALS_CANDIDATES = [
    "~/.claude/.credentials.json",
    "~/.config/claude/credentials.json",
    "~/Library/Application Support/claude/.credentials.json",
]


def _find_credentials_file() -> Optional[Path]:
    env_path = os.environ.get("CLAUDE_CREDENTIALS_FILE")
    if env_path:
        p = Path(env_path).expanduser()
        if p.is_file():
            return p

    for candidate in _CREDENTIALS_CANDIDATES:
        p = Path(candidate).expanduser()
        if p.is_file():
            return p
    return None


def _parse_credentials(raw: dict) -> dict | None:
    if isinstance(raw.get("claudeAiOauth"), dict):
        d = raw["claudeAiOauth"]
        exp = d.get("expiresAt") or 0
        if exp > 10_000_000_000:
            exp = exp // 1000
        return {
            "access_token": d.get("accessToken") or "",
            "refresh_token": d.get("refreshToken"),
            "expires_at": int(exp),
        }

    if raw.get("access_token") or raw.get("accessToken"):
        access = raw.get("access_token") or raw.get("accessToken")
        refresh = raw.get("refresh_token") or raw.get("refreshToken")
        exp = raw.get("expires_at") or raw.get("expiresAt") or 0
        if exp > 10_000_000_000:
            exp = exp // 1000
        return {
            "access_token": access or "",
            "refresh_token": refresh,
            "expires_at": int(exp),
        }

    return None


def _load_from_keychain() -> dict | None:
    import sys

    if sys.platform != "darwin":
        return None
    try:
        r = subprocess.run(
            [
                "security",
                "find-generic-password",
                "-s",
                "Claude Code-credentials",
                "-w",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, Exception) as e:
        log.debug("Keychain lookup failed (%s)", type(e).__name__)
        return None
    if r.returncode != 0 or not r.stdout.strip():
        return None
    try:
        raw = json.loads(r.stdout.strip())
    except json.JSONDecodeError:
        log.warning("Failed to parse JSON returned by the Keychain lookup")
        return None
    parsed = _parse_credentials(raw)
    if parsed and parsed.get("access_token"):
        parsed["_path"] = "macOS Keychain (Claude Code-credentials)"
        log.debug("Loaded Claude Code credentials from the macOS Keychain")
        return parsed
    return None


def load_credentials() -> dict | None:
    candidates = []
    path = _find_credentials_file()
    if path:
        try:
            with path.open("r", encoding="utf-8") as f:
                raw = json.load(f)
            parsed = _parse_credentials(raw)
            if parsed and parsed.get("access_token"):
                parsed["_path"] = str(path)
                candidates.append(parsed)
        except (OSError, json.JSONDecodeError) as e:
            log.warning("Credential file read failed (%s)", type(e).__name__)
    kc = _load_from_keychain()
    if kc and kc.get("access_token"):
        kc["_path"] = "keychain"
        candidates.append(kc)
    if not candidates:
        return None
    return max(candidates, key=lambda c: c.get("expires_at", 0))


def is_expiring_soon(creds: dict, threshold_sec: int = 3600) -> bool:
    exp = int(creds.get("expires_at") or 0)
    if exp <= 0:
        return False
    return (exp - time.time()) < threshold_sec


def trigger_refresh(timeout: float = 30.0) -> bool:
    cmd_candidates = [
        ["claude", "--version"],
        ["claude", "--help"],
    ]
    for cmd in cmd_candidates:
        try:
            r = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if r.returncode == 0:
                log.info("claude CLI call succeeded (%s)", " ".join(cmd))
                return True
            log.debug("Sign-in helper exited with status %d", r.returncode)
        except FileNotFoundError:
            log.info("claude CLI not found. Ensure it is installed on PATH.")
            return False
        except subprocess.TimeoutExpired:
            log.warning("claude CLI did not respond within %ss", timeout)
            return False
        except Exception as e:
            log.warning("Sign-in helper failed (%s)", type(e).__name__)
    return False


_OAUTH_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
_OAUTH_TOKEN_URL = "https://console.anthropic.com/v1/oauth/token"


def refresh_oauth_token(timeout: float = 30.0) -> dict | None:
    creds = load_credentials()
    if not creds or not creds.get("refresh_token"):
        log.warning(
            "refresh_oauth_token: no refresh_token available — cannot refresh directly"
        )
        return None
    try:
        import requests

        r = requests.post(
            _OAUTH_TOKEN_URL,
            json={
                "grant_type": "refresh_token",
                "refresh_token": creds["refresh_token"],
                "client_id": _OAUTH_CLIENT_ID,
            },
            headers={"Content-Type": "application/json"},
            timeout=timeout,
        )
        if r.status_code != 200:
            log.warning("Local credential refresh returned HTTP %s", r.status_code)
            return None
        data = r.json()
        new_access = data.get("access_token")
        if not new_access:
            log.warning(
                "Local credential refresh response did not include access_token"
            )
            return None
        new_refresh = data.get("refresh_token") or creds["refresh_token"]
        expires_in = int(data.get("expires_in") or 0)
        new_exp = (
            int(time.time()) + expires_in if expires_in else creds.get("expires_at", 0)
        )
        new_creds = {
            "access_token": new_access,
            "refresh_token": new_refresh,
            "expires_at": new_exp,
        }
        _save_credentials(new_creds)
        log.info(
            "Local Claude token refreshed directly (expires in %.0fs)",
            new_exp - time.time(),
        )
        return new_creds
    except Exception as e:
        log.warning("Local credential refresh failed (%s)", type(e).__name__)
        return None


def _save_credentials(creds: dict) -> bool:
    payload = {
        "claudeAiOauth": {
            "accessToken": creds["access_token"],
            "refreshToken": creds.get("refresh_token"),
            "expiresAt": int(creds["expires_at"]) * 1000,
            "subscriptionType": "max",
        }
    }
    ok = False
    path = _find_credentials_file()
    if path:
        try:
            path.write_text(json.dumps(payload))
            try:
                os.chmod(path, 0o600)
            except Exception:
                pass
            log.info("Updated local credentials")
            ok = True
        except Exception as e:
            log.warning("Credential file update failed (%s)", type(e).__name__)
    import sys

    if sys.platform == "darwin":
        try:
            subprocess.run(
                [
                    "security",
                    "add-generic-password",
                    "-U",
                    "-s",
                    "Claude Code-credentials",
                    "-a",
                    os.environ.get("USER", "claude"),
                    "-w",
                    json.dumps(payload),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            log.info("Refreshed token written to the Keychain")
            ok = True
        except Exception as e:
            log.debug("Keychain update failed (%s)", type(e).__name__)
    return ok


def refresh_oauth_if_needed(threshold_sec: int = 7200) -> dict:
    creds = load_credentials()
    if not creds or not creds.get("access_token"):
        return {
            "state": "none",
            "detail": "no local credentials available",
            "expires_in_sec": 0,
        }
    exp = int(creds.get("expires_at") or 0)
    remain = (exp - time.time()) if exp else 0
    if exp and remain >= threshold_sec:
        return {
            "state": "fresh",
            "detail": "refresh not needed",
            "expires_in_sec": int(remain),
        }
    refreshed = refresh_oauth_token()
    if refreshed and refreshed.get("access_token"):
        nr = refreshed["expires_at"] - time.time()
        return {
            "state": "refreshed",
            "detail": "refreshed via refresh_token grant",
            "expires_in_sec": int(nr),
        }
    return {
        "state": "stale",
        "detail": "refresh failed — refresh_token may be expired",
        "expires_in_sec": int(remain),
    }


def get_access_token(refresh_threshold_sec: int = 3600) -> str | None:
    creds = load_credentials()
    if creds is None:
        return None

    if not is_expiring_soon(creds, threshold_sec=refresh_threshold_sec):
        return creds["access_token"]

    log.info(
        "access_token close to expiry (expires_at=%d, %ds remaining); attempting refresh.",
        creds["expires_at"],
        int(creds["expires_at"] - time.time()),
    )
    refreshed = refresh_oauth_token()
    if refreshed and refreshed.get("access_token"):
        return refreshed["access_token"]
    log.info("Direct token refresh failed; trying CLI fallback")
    if not trigger_refresh():
        log.warning("CLI invocation also failed; returning the about-to-expire token")
        return creds["access_token"]
    creds2 = load_credentials()
    if creds2 is None:
        return creds["access_token"]
    if creds2["access_token"] != creds["access_token"]:
        log.info("Token refreshed (new expires_at=%d)", creds2["expires_at"])
    return creds2["access_token"]


def resolve_auth_mode(model: str | None = None) -> str | None:
    have_api = bool(os.environ.get("ANTHROPIC_API_KEY"))
    creds = load_credentials()
    have_oauth = bool(creds and creds.get("access_token"))
    short = model.split("-")[1] if model and "-" in model else (model or "?")
    prefer_oauth = short == "haiku"
    if prefer_oauth:
        if have_oauth:
            return "oauth"
        if have_api:
            return "api"
    else:
        if have_api:
            return "api"
    return None


def build_anthropic_client(
    model: str | None = None, timeout: float = 600.0, max_retries: int = 4
):
    try:
        import anthropic
    except ImportError:
        return None, None

    mode = resolve_auth_mode(model)
    short = model.split("-")[1] if model and "-" in model else (model or "?")

    if mode == "oauth":
        creds = load_credentials()
        try:
            if is_expiring_soon(creds, threshold_sec=3600):
                refreshed = refresh_oauth_token()
                if refreshed and refreshed.get("access_token"):
                    creds = refreshed
        except Exception as e:
            log.debug("Local authentication failed (%s)", type(e).__name__)
        log.info("Using local OAuth for %s", short)
        return (
            anthropic.Anthropic(
                auth_token=creds["access_token"],
                timeout=timeout,
                max_retries=max_retries,
            ),
            "oauth",
        )

    if mode == "api":
        log.info("[dfir-auth] %s → ANTHROPIC_API_KEY (api)", short)
        return (anthropic.Anthropic(timeout=timeout, max_retries=max_retries), "api")

    log.warning("[dfir-auth] no credential source available; client cannot be built")
    return None, None


def has_any_credentials() -> bool:
    if os.environ.get("ANTHROPIC_API_KEY"):
        return True
    creds = load_credentials()
    return bool(creds and creds.get("access_token"))


def print_status():
    print(
        "API key configured"
        if os.environ.get("ANTHROPIC_API_KEY")
        else "API key unavailable"
    )
    creds = load_credentials()
    if creds:
        minutes = int((creds.get("expires_at", 0) - time.time()) // 60)
        if minutes >= 0:
            print(f"Local sign-in expires in {minutes} minutes")
        else:
            print("Local sign-in expired")
    else:
        print("Local sign-in unavailable")
    for label, model in (
        ("Haiku", "claude-haiku-4-5-20251001"),
        ("Sonnet and Opus", "claude-sonnet-4-6"),
    ):
        print(f"{label} uses {resolve_auth_mode(model) or 'no configured credentials'}")


if __name__ == "__main__":
    print_status()
