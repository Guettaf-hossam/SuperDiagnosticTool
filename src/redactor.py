"""Outbound PII pseudonymizer and shared secret scrubber.

* ``scrub_secrets()`` runs on BOTH outbound payloads and local HTML reports /
  surfaced exception strings.
* ``redact_payload()`` performs a non-mutating recursive walk over dicts, lists,
  and strings before ``json.dumps()`` using one shared session table across
  ``user_problem`` and telemetry.
"""

import os
import re
import socket
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

_REDACTED_SECRET = "<REDACTED_SECRET>"

_SECRET_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"AIza[0-9A-Za-z\-_]{35,}"),
    re.compile(r"\bAQ\.[0-9A-Za-z\-_.]{20,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
)
_KV_SECRET_PATTERN: re.Pattern[str] = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|token|secret|api_key|client_secret)\b\s*[:=]\s*)"
    r"([\"']?)([^\s\"',;&}]+)(\2)"
)

_PRESERVED_PROFILES: FrozenSet[str] = frozenset({
    "public",
    "default",
    "default user",
    "all users",
})
_PRESERVED_IPS: FrozenSet[str] = frozenset({
    "127.0.0.1",
    "::1",
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
})
_STOPWORDS: FrozenSet[str] = frozenset({
    "admin",
    "administrator",
    "user",
    "owner",
    "home",
    "test",
    "work",
    "temp",
    "desktop",
    "laptop",
    "system",
    "local",
    "windows",
    "error",
    "info",
    "network",
    "service",
    "pc",
    "hp",
    "dell",
    "intel",
    "amd",
    "nvidia",
})
_VERSION_KEYS: FrozenSet[str] = frozenset({
    "os",
    "os_version",
    "driverversion",
    "productversion",
    "fileversion",
    "app_version",
    "version",
})

_USERS_PATH_RE = re.compile(r"""(?i)([A-Za-z]:[/\\]+Users[/\\]+)([^\\/:*?"<>|\r\n]+)""")
_DOMAIN_USER_RE = re.compile(r"(?i)\b([A-Za-z0-9_.\-]{2,32}\\)([A-Za-z0-9_.\-]{1,64})\b")
_UNC_RE = re.compile(r"\\\\(?![?.]\\)([A-Za-z0-9_.\-]+\\[^\s\"'<>|,;]+)")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_IPV4_RE = re.compile(
    r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)"
)
_IPV6_RE = re.compile(
    r"(?<![A-Fa-f0-9:])(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{0,4}(?:%[A-Za-z0-9_.\-]+)?(?![A-Fa-f0-9:])"
)


def scrub_secrets(text: str) -> str:
    """Scrub credential/token patterns from ``text`` using safe lambda replacement."""
    if not text:
        return text
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub(lambda _m: _REDACTED_SECRET, out)
    out = _KV_SECRET_PATTERN.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{_REDACTED_SECRET}{m.group(4)}",
        out,
    )
    return out


class Redactor:
    """Session-scoped deterministic PII pseudonymizer."""

    def __init__(
        self,
        *,
        active_userprofile: Optional[str] = None,
        active_username: Optional[str] = None,
        hostname: Optional[str] = None,
    ) -> None:
        raw_profile = active_userprofile if active_userprofile is not None else os.environ.get("USERPROFILE", "")
        self._active_userprofile = raw_profile.rstrip("\\/")
        inferred_user = os.path.basename(self._active_userprofile) if self._active_userprofile else ""
        self._active_username = (
            active_username if active_username is not None else (inferred_user or os.environ.get("USERNAME", ""))
        )
        self._hostname = hostname if hostname is not None else socket.gethostname()

        self._user_map: Dict[str, str] = {}
        self._unc_map: Dict[str, str] = {}
        self._email_map: Dict[str, str] = {}
        self._mac_map: Dict[str, str] = {}
        self._ip_map: Dict[str, str] = {}

        if self._active_username and self._active_username.lower() not in _PRESERVED_PROFILES:
            self._user_map[self._active_username.lower()] = "<USER_1>"

    def _token(self, table: Dict[str, str], prefix: str, value: str) -> str:
        key = value.lower()
        existing = table.get(key)
        if existing is not None:
            return existing
        token = f"<{prefix}_{len(table) + 1}>"
        table[key] = token
        return token

    def _token_user(self, name: str) -> str:
        norm = name.strip().lower()
        if norm in _PRESERVED_PROFILES:
            return name
        existing = self._user_map.get(norm)
        if existing is not None:
            return existing
        token = f"<USER_{len(self._user_map) + 1}>"
        self._user_map[norm] = token
        return token

    def redact_text(self, text: str, *, key_name: str = "") -> str:
        if not text:
            return text
        out = scrub_secrets(text)

        # 1. Replace full active USERPROFILE first (handles usernames with spaces).
        if self._active_userprofile:
            drive_prefix = self._active_userprofile.split("\\")[0] if "\\" in self._active_userprofile else "C:"
            prof_escaped = re.escape(self._active_userprofile).replace(r"\\", r"[/\\]+")
            user_tok = self._token_user(self._active_username) if self._active_username else "<USER_1>"
            replacement = f"{drive_prefix}\\Users\\{user_tok}"
            out = re.sub(rf"(?i){prof_escaped}", lambda _m: replacement, out)

        # 2. Replace any remaining <drive>:\Users\<name> paths across all drives.
        def _replace_users_path(m: re.Match[str]) -> str:
            prefix, profile = m.group(1), m.group(2)
            if profile.strip().lower() in _PRESERVED_PROFILES:
                return m.group(0)
            return f"{prefix}{self._token_user(profile)}"

        out = _USERS_PATH_RE.sub(_replace_users_path, out)

        # 3. Always replace DOMAIN\<active_username> when active username is known.
        if self._active_username:
            active_lower = self._active_username.lower()
            if active_lower not in _PRESERVED_PROFILES:
                def _replace_domain_user(m: re.Match[str]) -> str:
                    dom, usr = m.group(1), m.group(2)
                    if usr.lower() == active_lower:
                        return f"{dom}{self._token_user(usr)}"
                    return m.group(0)

                out = _DOMAIN_USER_RE.sub(_replace_domain_user, out)

        # 4. Replace UNC paths (excluding \\?\ and \\.\ device prefixes).
        out = _UNC_RE.sub(lambda m: self._token(self._unc_map, "UNC", m.group(0)), out)

        # 5. Replace email and MAC addresses.
        out = _EMAIL_RE.sub(lambda m: self._token(self._email_map, "EMAIL", m.group(0)), out)
        out = _MAC_RE.sub(lambda m: self._token(self._mac_map, "MAC", m.group(0)), out)

        # 6. Replace IPv4/IPv6 unless preserved or inside a version field.
        if key_name.lower() not in _VERSION_KEYS:
            def _replace_ip(m: re.Match[str]) -> str:
                addr = m.group(0)
                if addr.lower() in _PRESERVED_IPS:
                    return addr
                return self._token(self._ip_map, "IP", addr)

            out = _IPV4_RE.sub(_replace_ip, out)
            out = _IPV6_RE.sub(
                lambda m: m.group(0) if m.group(0).lower() in _PRESERVED_IPS else (
                    self._token(self._ip_map, "IP", m.group(0)) if ":" in m.group(0) else m.group(0)
                ),
                out,
            )

        # 7. Gated standalone active username and hostname (len >= 4, non-stopword).
        if (
            self._active_username
            and len(self._active_username) >= 4
            and self._active_username.lower() not in _STOPWORDS
            and self._active_username.lower() not in _PRESERVED_PROFILES
        ):
            u_tok = self._token_user(self._active_username)
            out = re.sub(
                rf"(?i)\b{re.escape(self._active_username)}\b",
                lambda _m: u_tok,
                out,
            )

        if (
            self._hostname
            and len(self._hostname) >= 4
            and self._hostname.lower() not in _STOPWORDS
        ):
            out = re.sub(
                rf"(?i)\b{re.escape(self._hostname)}\b",
                lambda _m: "<HOST_1>",
                out,
            )

        return out

    def redact_obj(self, obj: Any, *, key_name: str = "") -> Any:
        if isinstance(obj, str):
            return self.redact_text(obj, key_name=key_name)
        if isinstance(obj, list):
            return [self.redact_obj(item, key_name=key_name) for item in obj]
        if isinstance(obj, tuple):
            return [self.redact_obj(item, key_name=key_name) for item in obj]
        if isinstance(obj, dict):
            return {
                str(k): self.redact_obj(v, key_name=str(k))
                for k, v in obj.items()
            }
        return obj


def redact_payload(
    data: Any,
    user_problem: str,
    *,
    active_userprofile: Optional[str] = None,
    active_username: Optional[str] = None,
    hostname: Optional[str] = None,
) -> Tuple[Any, str]:
    """Return non-mutating redacted copies of ``(data, user_problem)``."""
    redactor = Redactor(
        active_userprofile=active_userprofile,
        active_username=active_username,
        hostname=hostname,
    )
    redacted_problem = redactor.redact_text(user_problem, key_name="user_problem")
    redacted_data = redactor.redact_obj(data)
    return redacted_data, redacted_problem
