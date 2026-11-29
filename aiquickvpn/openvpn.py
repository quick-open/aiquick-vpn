r"""The OpenVPN engine behind AIQuick VPN.

Split into pure, testable layers so almost everything works with no root, no
``openvpn`` binary and — crucially — **without ever touching the network**:

* **Config parsing** — :func:`parse_config` turns the text of an ``.ovpn`` file
  into a structured :class:`ConfigInfo` (remotes, protocol, device, cipher,
  whether it needs a username/password, which inline blocks it carries).  Pure.
* **Profile store** — :func:`import_profile`, :func:`list_profiles`,
  :func:`profile_path`, :func:`read_profile`, :func:`remove_profile`.  Imported
  ``.ovpn`` files live under :func:`aiquickvpn.config.profiles_dir`.  Nothing is
  fetched or connected on import.
* **Argument builder** — :func:`build_connect_args` produces the exact
  ``openvpn`` argument vector.  Pure, so the CLI and GUI share one source of
  truth and it can be unit-tested by asserting on the produced args.
* **Availability** — :func:`openvpn_available` / :func:`openvpn_version`.  On a
  host with no ``openvpn`` binary the module still imports and every entry point
  degrades with a clear message instead of crashing.
* **Connection** — :class:`VPNConnection` spawns and supervises the ``openvpn``
  process, classifying its log with the pure :func:`parse_state_event`.  The one
  and only place we actually launch ``openvpn`` is :func:`_spawn`, the single
  seam tests monkeypatch — so the state machine is exercised end-to-end with a
  fake process and **no real VPN is ever dialed in the test-suite**.

The app never connects on its own: importing this package, listing/inspecting
profiles and reading status all stay completely offline.  A tunnel is
established only when the user explicitly calls :func:`VPNConnection.start` /
:func:`connect_blocking`.  Every failure raises :class:`AIQuickVPNError`.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from . import config as appconfig
from .errors import AIQuickVPNError
from .management import (MGMT_STATE_MAP, DynamicChallenge, Endpoint,
                         ManagementClient, StaticChallenge,
                         parse_password_line, parse_state_line,
                         static_challenge_password)

# --------------------------------------------------------------------------- #
# Connection states
# --------------------------------------------------------------------------- #
DISCONNECTED = "disconnected"
CONNECTING = "connecting"
CONNECTED = "connected"
RECONNECTING = "reconnecting"
DISCONNECTING = "disconnecting"
ERROR = "error"

STATES = (DISCONNECTED, CONNECTING, CONNECTED, RECONNECTING, DISCONNECTING, ERROR)

PROFILE_SUFFIX = ".ovpn"
# Client directives that, when present, mark a file as a usable OpenVPN profile.
_CLIENT_MARKERS = ("remote", "client", "<connection>", "tls-client", "pull")


# --------------------------------------------------------------------------- #
# Structured config
# --------------------------------------------------------------------------- #
@dataclass
class Remote:
    """A single ``remote`` server entry from a profile."""

    host: str
    port: int = 1194
    proto: str = "udp"

    def describe(self) -> str:
        return f"{self.host}:{self.port}/{self.proto}"


@dataclass
class ConfigInfo:
    """A parsed, structured view of an ``.ovpn`` profile (no secrets kept)."""

    remotes: List[Remote] = field(default_factory=list)
    proto: str = "udp"
    dev: str = "tun"
    cipher: Optional[str] = None
    auth: Optional[str] = None
    auth_user_pass: bool = False        # needs an interactive username/password?
    inline_blocks: List[str] = field(default_factory=list)  # ca, cert, key, tls-auth…
    directives: int = 0
    warnings: List[str] = field(default_factory=list)
    auth_user_pass_file: Optional[str] = None   # auth-user-pass <file>
    static_challenge: Optional[StaticChallenge] = None
    key_encrypted: bool = False          # inline key needs a passphrase
    scripts: List[str] = field(default_factory=list)   # up/down/plugin...
    script_security: int = 1

    @property
    def runs_root_commands(self) -> bool:
        """True if connecting would run profile-supplied code as root.

        ``plugin`` always loads (as root); ``up``/``down``-style scripts
        run only with ``script-security 2`` or higher.
        """
        return "plugin" in self.scripts or (
            self.script_security >= 2 and bool(self.scripts))

    @property
    def has_inline_ca(self) -> bool:
        return "ca" in self.inline_blocks

    def as_dict(self):
        return {
            "remotes": [r.describe() for r in self.remotes],
            "proto": self.proto,
            "dev": self.dev,
            "cipher": self.cipher,
            "auth": self.auth,
            "auth_user_pass": self.auth_user_pass,
            "inline_blocks": list(self.inline_blocks),
            "warnings": list(self.warnings),
            "static_challenge": (
                {"text": self.static_challenge.text,
                 "echo": self.static_challenge.echo,
                 "concat": self.static_challenge.concat}
                if self.static_challenge else None),
            "key_encrypted": self.key_encrypted,
            "scripts": list(self.scripts),
        }


# --------------------------------------------------------------------------- #
# Config parsing (pure — no I/O, no network)
# --------------------------------------------------------------------------- #
def _norm_proto(tok: str) -> str:
    tok = (tok or "").strip().lower()
    if tok in ("tcp", "tcp-client", "tcp4", "tcp4-client", "tcp6", "tcp6-client"):
        return "tcp"
    return "udp"


def looks_like_ovpn(text: str) -> bool:
    """Heuristic: does *text* look like an OpenVPN client profile?

    True if any recognizable client directive or inline block is present.  Used
    to reject obviously-wrong imports early (a clear message beats a cryptic
    ``openvpn`` failure later).
    """
    if not text:
        return False
    low = text.lower()
    return any(m in low for m in _CLIENT_MARKERS)


def parse_config(text: str) -> ConfigInfo:
    """Parse the text of an ``.ovpn`` file into a :class:`ConfigInfo`.

    Tolerant and pure: unknown directives are ignored, inline ``<tag>…</tag>``
    blocks are recorded by name (their bodies are never inspected or retained),
    and an empty/None input yields an empty info with a warning (never raises).
    """
    info = ConfigInfo()
    if not text:
        info.warnings.append("empty configuration")
        return info

    global_port: Optional[int] = None
    global_proto: Optional[str] = None
    in_block: Optional[str] = None

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue

        # inline <tag> … </tag> blocks (ca/cert/key/tls-auth/tls-crypt…)
        if in_block:
            if line.lower() == f"</{in_block}>":
                in_block = None
            elif in_block in ("key", "pkcs12") and "ENCRYPTED" in line:
                info.key_encrypted = True
            continue
        m = re.match(r"^<([a-zA-Z0-9_-]+)>$", line)
        if m:
            in_block = m.group(1).lower()
            if in_block not in info.inline_blocks:
                info.inline_blocks.append(in_block)
            continue

        parts = _split_directive(line)
        if not parts:
            continue
        key = parts[0].lower().lstrip("-")
        args = parts[1:]
        info.directives += 1

        if key == "remote" and args:
            host = args[0]
            port = 1194
            proto = None
            if len(args) >= 2 and args[1].isdigit():
                port = int(args[1])
            if len(args) >= 3:
                proto = _norm_proto(args[2])
            info.remotes.append(Remote(host=host, port=port,
                                       proto=proto or "udp"))
        elif key == "port" and args and args[0].isdigit():
            global_port = int(args[0])
        elif key == "proto" and args:
            global_proto = _norm_proto(args[0])
        elif key == "dev" and args:
            info.dev = args[0].lower()
        elif key in ("cipher", "data-ciphers") and args:
            info.cipher = args[0]
        elif key == "auth" and args:
            info.auth = args[0]
        elif key == "auth-user-pass":
            # No file argument -> credentials are prompted interactively.
            info.auth_user_pass = not bool(args)
            info.auth_user_pass_file = args[0] if args else None
        elif key == "static-challenge" and args:
            echo = len(args) > 1 and args[1].strip() == "1"
            fmt = args[2].lower() if len(args) > 2 else "scrv1"
            info.static_challenge = StaticChallenge(
                text=args[0], echo=echo, concat=(fmt == "concat"))
        elif key == "askpass" and not args:
            info.key_encrypted = True
        elif key == "script-security" and args and args[0].isdigit():
            info.script_security = int(args[0])
        elif key in _SCRIPT_DIRECTIVES and args:
            if key not in info.scripts:
                info.scripts.append(key)

    # Apply global proto/port to remotes that did not specify their own.
    if global_proto:
        info.proto = global_proto
    elif info.remotes:
        info.proto = info.remotes[0].proto
    for r in info.remotes:
        # A remote line that omitted its port inherits a global 'port N'.
        if global_port and r.port == 1194:
            r.port = global_port

    if not info.remotes:
        info.warnings.append("no 'remote' server line found")
    if info.static_challenge and not info.auth_user_pass and \
            not info.auth_user_pass_file:
        info.warnings.append("static-challenge without auth-user-pass is "
                             "ignored by openvpn")
    if info.runs_root_commands:
        info.warnings.append(
            "this profile runs its own commands as root when it connects ("
            + ", ".join(info.scripts) + ") — only use profiles you trust")
    return info


# directives that make openvpn execute or load something from the profile
_SCRIPT_DIRECTIVES = ("up", "down", "route-up", "route-pre-down", "ipchange",
                      "plugin", "tls-verify", "learn-address",
                      "client-connect", "client-disconnect",
                      "auth-user-pass-verify", "tls-crypt-v2-verify")


def _split_directive(line: str) -> List[str]:
    """Split a config line like openvpn does (quotes, backslash escapes)."""
    try:
        return shlex.split(line, comments=False, posix=True)
    except ValueError:
        return line.split()


# --------------------------------------------------------------------------- #
# Argument builder (pure)
# --------------------------------------------------------------------------- #
def build_connect_args(
    profile_file: str,
    *,
    auth_file: Optional[str] = None,
    writepid: Optional[str] = None,
    log_file: Optional[str] = None,
    mgmt_port: Optional[int] = None,
    verb: int = 3,
    management: Optional[Endpoint] = None,
    mgmt_password_file: Optional[str] = None,
    mgmt_client_user: Optional[str] = None,
    query_passwords: bool = False,
    hold: bool = False,
    auth_retry: Optional[str] = None,
) -> List[str]:
    """Build the ``openvpn`` argument vector (no leading ``openvpn``).

    ``--config`` comes first so any later flag (e.g. an ``--auth-user-pass``
    credentials file) deliberately overrides the profile's own directive::

        build_connect_args("/cfg/office.ovpn", writepid="/run/x.pid")
            -> ["--config", "/cfg/office.ovpn", "--nobind",
                "--writepid", "/run/x.pid", "--verb", "3"]

    *management* adds the management interface: a unix socket restricted to
    *mgmt_client_user*, or ``127.0.0.1:<port>`` with *mgmt_password_file*.
    No secret ever appears in the argument vector -- only file paths.
    """
    if not profile_file:
        raise AIQuickVPNError("no profile file given")
    args: List[str] = ["--config", profile_file, "--nobind"]
    if auth_file:
        args += ["--auth-user-pass", auth_file]
    if writepid:
        args += ["--writepid", writepid]
    if log_file:
        args += ["--log", log_file]
    if management is not None:
        if management.path:
            args += ["--management", management.path, "unix"]
            if mgmt_client_user:
                args += ["--management-client-user", mgmt_client_user]
        else:
            args += ["--management", management.host, str(int(management.port))]
            if mgmt_password_file:
                args.append(mgmt_password_file)
    elif mgmt_port:
        args += ["--management", "127.0.0.1", str(int(mgmt_port))]
    if query_passwords:
        args.append("--management-query-passwords")
    if hold:
        args.append("--management-hold")
    if auth_retry:
        args += ["--auth-retry", auth_retry]
    args += ["--verb", str(int(verb))]
    return args


# --------------------------------------------------------------------------- #
# Log-line classification (pure)
# --------------------------------------------------------------------------- #
# Ordered (pattern, state) — first match wins.
_STATE_PATTERNS = (
    (re.compile(r"Initialization Sequence Completed", re.I), CONNECTED),
    (re.compile(r"AUTH_FAILED|auth-failure|authenticate/Deferred", re.I), ERROR),
    (re.compile(r"Cannot resolve host address|RESOLVE:", re.I), ERROR),
    (re.compile(r"TLS Error|TLS handshake failed|TLS key negotiation failed", re.I), ERROR),
    (re.compile(r"Connection reset|Restart pause|SIGUSR1|reconnecting", re.I), RECONNECTING),
    (re.compile(r"process exiting|SIGTERM.*exiting|Closing TUN/TAP", re.I), DISCONNECTED),
    (re.compile(r"Attempting to establish|TCP/UDP: Preparing|Connecting to|"
                r"TLS: Initial packet", re.I), CONNECTING),
)


def parse_state_event(line: str) -> Optional[str]:
    """Classify one ``openvpn`` log line into a state, or ``None`` if unrelated."""
    if not line:
        return None
    for pat, state in _STATE_PATTERNS:
        if pat.search(line):
            return state
    return None


# --------------------------------------------------------------------------- #
# Profile store
# --------------------------------------------------------------------------- #
_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_name(name: str) -> str:
    """Turn an arbitrary label into a safe profile stem (no path separators)."""
    name = (name or "").strip()
    if name.lower().endswith(PROFILE_SUFFIX):
        name = name[: -len(PROFILE_SUFFIX)]
    name = os.path.basename(name)               # strip any directory part
    name = _NAME_RE.sub("-", name).strip("-.")
    if not name:
        raise AIQuickVPNError("please give the profile a name")
    return name


def profile_path(name: str) -> str:
    """Absolute path a profile named *name* would live at (may not exist)."""
    return os.path.join(appconfig.profiles_dir(), sanitize_name(name) + PROFILE_SUFFIX)


def list_profiles() -> List[str]:
    """Sorted names of imported profiles (``[]`` if none)."""
    d = appconfig.profiles_dir()
    if not os.path.isdir(d):
        return []
    names = []
    for fn in os.listdir(d):
        if fn.lower().endswith(PROFILE_SUFFIX):
            names.append(fn[: -len(PROFILE_SUFFIX)])
    return sorted(names, key=str.lower)


def read_profile(name: str) -> str:
    """Return the text of an imported profile (raises if it is missing)."""
    p = profile_path(name)
    if not os.path.exists(p):
        raise AIQuickVPNError(f"no profile named {sanitize_name(name)!r}")
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        raise AIQuickVPNError(f"could not read profile {name!r}: {exc}")


def profile_info(name: str) -> ConfigInfo:
    """Parsed :class:`ConfigInfo` for an imported profile."""
    return parse_config(read_profile(name))


def import_profile(source: str, name: Optional[str] = None,
                   *, is_text: bool = False, overwrite: bool = False) -> str:
    """Import an ``.ovpn`` profile and return its stored name.

    *source* is a filesystem path to a ``.ovpn`` file, or the config text itself
    when ``is_text=True``.  The content is validated as an OpenVPN profile and
    copied into the per-OS profiles directory — **nothing is connected**.  If
    *name* is omitted it is derived from the source filename.
    """
    if is_text:
        text = source or ""
        base = name or "profile"
    else:
        if not source or not os.path.isfile(source):
            raise AIQuickVPNError(f"file not found: {source!r}")
        try:
            with open(source, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            raise AIQuickVPNError(f"could not read {source!r}: {exc}")
        base = name or os.path.basename(source)

    if not looks_like_ovpn(text):
        raise AIQuickVPNError(
            "that does not look like an OpenVPN profile "
            "(no 'remote'/'client' directive found)")

    stem = sanitize_name(base)
    appconfig.ensure_dirs()
    dest = os.path.join(appconfig.profiles_dir(), stem + PROFILE_SUFFIX)
    if os.path.exists(dest) and not overwrite:
        raise AIQuickVPNError(
            f"a profile named {stem!r} already exists (use overwrite to replace)")
    try:
        tmp = dest + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, dest)
    except OSError as exc:
        raise AIQuickVPNError(f"could not save profile: {exc}")
    return stem


def remove_profile(name: str) -> bool:
    """Delete an imported profile (raises if it is not present)."""
    p = profile_path(name)
    if not os.path.exists(p):
        raise AIQuickVPNError(f"no profile named {sanitize_name(name)!r} to remove")
    try:
        os.remove(p)
    except OSError as exc:
        raise AIQuickVPNError(f"could not remove profile: {exc}")
    return True


# --------------------------------------------------------------------------- #
# Availability / environment
# --------------------------------------------------------------------------- #
def openvpn_path() -> Optional[str]:
    """Absolute path to the ``openvpn`` binary, or ``None`` if not installed."""
    found = shutil.which("openvpn")
    if found:
        return found
    cands = [
        "/usr/sbin/openvpn", "/usr/bin/openvpn", "/sbin/openvpn",
        "/usr/local/sbin/openvpn", "/usr/local/bin/openvpn",
        "/opt/homebrew/sbin/openvpn",
    ]
    if os.name == "nt":
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        cands += [os.path.join(pf, "OpenVPN", "bin", "openvpn.exe")]
    for c in cands:
        if os.path.exists(c):
            return c
    return None


def openvpn_available() -> bool:
    """True only if an ``openvpn`` binary is present on this host.

    Every entry point checks this first, so with no binary installed the app
    stays importable and degrades with a clear message rather than raising deep
    in subprocess land.
    """
    return openvpn_path() is not None


def openvpn_version() -> Optional[str]:
    """Return the ``openvpn`` version string, or ``None`` if unavailable."""
    path = openvpn_path()
    if not path:
        return None
    try:
        proc = subprocess.run([path, "--version"], capture_output=True,
                              text=True, timeout=10, check=False)
    except Exception:
        return None
    line = (proc.stdout or proc.stderr or "").splitlines()
    if not line:
        return None
    m = re.search(r"OpenVPN\s+([0-9][0-9.]*)", line[0])
    return m.group(1) if m else line[0].strip()


def _privilege_prefix() -> List[str]:
    """Command prefix that gains root to bring a tunnel up (needs a tun device).

    Prefers ``pkexec`` (graphical polkit prompt, so the GUI needs no terminal);
    falls back to non-interactive ``sudo -n``; needs nothing when already root
    or on Windows (the service/installer handles elevation there).
    """
    if os.name == "nt":
        return []
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return []
    pkexec = shutil.which("pkexec")
    if pkexec:
        return [pkexec]
    sudo = shutil.which("sudo")
    if sudo:
        return [sudo, "-n"]
    return []


def unavailable_message() -> str:
    """The single friendly 'openvpn missing' message, shared by CLI and GUI."""
    if os.name == "nt":
        return ("OpenVPN is not installed. AIQuick VPN drives the OpenVPN "
                "client — install OpenVPN Community (openvpn.net) and reopen "
                "the app.")
    return ("OpenVPN is not installed. AIQuick VPN drives the OpenVPN client; "
            "install it with your package manager (e.g. 'sudo apt install "
            "openvpn') and try again.")


# --------------------------------------------------------------------------- #
# Private runtime directory (management socket / session record)
# --------------------------------------------------------------------------- #
RUNTIME_ENV = "AIQUICK_VPN_RUNTIME_DIR"
SESSION_FILE = "session.json"
SOCKET_NAME = "mgmt.sock"
PASSWORD_FILE = "mgmt.pw"


def runtime_dir(create: bool = True) -> str:
    """Private per-user directory for the management socket + session record.

    ``$AIQUICK_VPN_RUNTIME_DIR`` -> ``$XDG_RUNTIME_DIR/aiquick-vpn`` (Linux)
    -> ``<config dir>/run``.  Created ``0700``; on POSIX a directory that is
    not ours or is open to group/others is refused (the socket inside lets
    its user stop the tunnel and answer credential prompts).
    """
    d = os.environ.get(RUNTIME_ENV)
    if not d:
        xdg = os.environ.get("XDG_RUNTIME_DIR")
        if os.name != "nt" and xdg and os.path.isdir(xdg):
            d = os.path.join(xdg, "aiquick-vpn")
        else:
            d = os.path.join(appconfig.config_dir(), "run")
    if create:
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
        except OSError as exc:
            raise AIQuickVPNError(f"cannot create {d}: {exc}") from None
        if os.name != "nt":
            try:
                os.chmod(d, 0o700)
                st = os.stat(d)
                if hasattr(os, "getuid") and st.st_uid != os.getuid():
                    raise AIQuickVPNError(
                        f"{d} is not owned by you — refusing to use it")
            except OSError as exc:
                raise AIQuickVPNError(f"cannot secure {d}: {exc}") from None
    return d


def _rt(name: str) -> str:
    return os.path.join(runtime_dir(), name)


def read_session() -> Optional[dict]:
    """The record of a tunnel this app started (or ``None``)."""
    try:
        with open(os.path.join(runtime_dir(create=False), SESSION_FILE),
                  "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _write_session(data: dict) -> None:
    try:
        path = _rt(SESSION_FILE)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
    except (OSError, AIQuickVPNError):
        pass


def clear_session() -> None:
    """Remove the session record, socket and password file (best effort)."""
    d = runtime_dir(create=False)
    for name in (SESSION_FILE, SOCKET_NAME, PASSWORD_FILE):
        try:
            os.remove(os.path.join(d, name))
        except OSError:
            pass


def _current_user() -> Optional[str]:
    try:
        import pwd                                    # POSIX only
        return pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        try:
            import getpass
            return getpass.getuser()
        except Exception:
            return None


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
    finally:
        s.close()


_FORCE_TCP = False          # tests: exercise the Windows (TCP) endpoint


def _new_endpoint() -> Tuple[Endpoint, Optional[str]]:
    """A fresh management endpoint (+ password file path on Windows)."""
    d = runtime_dir()
    if os.name != "nt" and hasattr(socket, "AF_UNIX") and not _FORCE_TCP:
        path = os.path.join(d, SOCKET_NAME)
        if len(path.encode()) > 100:
            raise AIQuickVPNError(
                f"runtime path too long for a socket: {path} — set "
                f"{RUNTIME_ENV} to a shorter private directory")
        try:
            os.remove(path)                 # stale socket from a crash
        except OSError:
            pass
        return Endpoint(path=path), None
    password = secrets.token_urlsafe(24)
    pwfile = os.path.join(d, PASSWORD_FILE)
    fd = os.open(pwfile, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(password + "\n")
    return Endpoint(port=_free_port(), password=password), pwfile


# --------------------------------------------------------------------------- #
# Process helpers (verification + the privileged fallback)
# --------------------------------------------------------------------------- #
def pid_alive(pid: Optional[int]) -> bool:
    """True if process *pid* exists (even when it belongs to root)."""
    if not pid:
        return False
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            h = k32.OpenProcess(0x1000, False, int(pid))  # QUERY_LIMITED
            if not h:
                return False
            code = ctypes.c_ulong()
            k32.GetExitCodeProcess(h, ctypes.byref(code))
            k32.CloseHandle(h)
            return code.value == 259                     # STILL_ACTIVE
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass                        # exists, just not ours (root openvpn)
    except OSError:
        return False
    try:                            # a zombie has already exited
        with open(f"/proc/{int(pid)}/stat", "rb") as fh:
            return fh.read().rsplit(b")", 1)[1].split()[0] != b"Z"
    except (OSError, IndexError):
        return True


def pid_cmdline(pid: int) -> Optional[List[str]]:
    """argv of *pid* (Linux /proc, else ``ps``), or ``None`` if unknown."""
    try:
        with open(f"/proc/{int(pid)}/cmdline", "rb") as fh:
            raw = fh.read()
        return [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
    except OSError:
        pass
    if os.name == "nt":
        return None
    try:
        out = subprocess.run(["ps", "-o", "command=", "-p", str(int(pid))],
                             capture_output=True, text=True, timeout=5).stdout
        return out.split() or None
    except Exception:
        return None


def is_our_openvpn(pid: int, markers: List[str]) -> bool:
    """Does *pid* look like an openvpn this app started (by its arguments)?"""
    argv = pid_cmdline(pid)
    if not argv:
        return False
    if not any(os.path.basename(a).startswith("openvpn") for a in argv[:3]):
        return False
    return any(m and any(m in a for a in argv) for m in markers)


def find_orphans() -> List[int]:
    """openvpn processes running one of our profiles (Linux; else ``[]``).

    Catches tunnels from builds without a management interface (<= 1.0.6)
    or a session record that was lost.
    """
    if not os.path.isdir("/proc"):
        return []
    pdir = appconfig.profiles_dir()
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        if is_our_openvpn(int(entry), [pdir]):
            found.append(int(entry))
    return sorted(found)


def privileged_kill(pid: int) -> bool:
    """Ask *pid* to exit with SIGTERM, elevating if it belongs to root.

    The fallback for when the management interface is gone.  Callers must
    verify the PID first (:func:`is_our_openvpn`).
    """
    try:
        os.kill(int(pid), signal.SIGTERM)
        return True
    except ProcessLookupError:
        return True
    except PermissionError:
        pass
    except OSError:
        return False
    prefix = _privilege_prefix()
    kill = shutil.which("kill") or "/bin/kill"
    if not prefix or os.name == "nt":
        return False
    try:
        res = subprocess.run([*prefix, kill, "-TERM", str(int(pid))],
                             capture_output=True, text=True, timeout=180)
        return res.returncode == 0
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Subprocess boundary (the single seam tests monkeypatch)
# --------------------------------------------------------------------------- #
def _spawn(argv: List[str]):
    """Launch *argv* and return the process handle (stdout+stderr merged, text).

    The ONE place the GUI starts ``openvpn``.  Tests replace this with a fake
    process so the connection state machine is exercised without a real VPN.
    stdin is closed: credentials go through the management interface.
    """
    kw = {}
    if os.name == "nt":
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        return subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, text=True, bufsize=1, **kw)
    except FileNotFoundError as exc:
        raise AIQuickVPNError(f"could not launch openvpn: {exc}")
    except Exception as exc:  # pragma: no cover - defensive
        raise AIQuickVPNError(f"could not start openvpn: {exc}")


def _spawn_interactive(argv: List[str]):
    """CLI launch: stdin stays the terminal so openvpn's own prompts
    (username/password, static-challenge OTP, key passphrase) work."""
    try:
        return subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, bufsize=1)
    except FileNotFoundError as exc:
        raise AIQuickVPNError(f"could not launch openvpn: {exc}")
    except Exception as exc:  # pragma: no cover - defensive
        raise AIQuickVPNError(f"could not start openvpn: {exc}")


# --------------------------------------------------------------------------- #
# Credential prompts (management --management-query-passwords)
# --------------------------------------------------------------------------- #
@dataclass
class CredentialPrompt:
    """What openvpn is asking for; answer with :meth:`VPNConnection.answer`."""

    realm: str                                  # "Auth", "Private Key", ...
    need_username: bool = False
    static: Optional[StaticChallenge] = None
    dynamic: Optional[DynamicChallenge] = None
    error: Optional[str] = None                 # previous attempt failed

    @property
    def kind(self) -> str:
        if self.realm == "Private Key":
            return "passphrase"
        if self.dynamic is not None:
            return "challenge"
        if self.realm == "Auth":
            return "auth"
        return "other"


# --------------------------------------------------------------------------- #
# Connection supervisor
# --------------------------------------------------------------------------- #
class VPNConnection:
    """Supervises one ``openvpn`` process and tracks its live state.

    :meth:`start` launches openvpn with a **management interface** (a private
    unix socket, or password-guarded localhost TCP on Windows).  Through it

    * :meth:`stop` sends ``signal SIGTERM`` -- this works although pkexec
      runs openvpn as root, which is exactly where the old
      ``Popen.terminate()`` failed with EPERM (silently) and left the tunnel
      up.  Only if the interface is gone does it fall back to a verified,
      elevated ``kill`` of the exact openvpn PID, and it reports ERROR --
      never DISCONNECTED -- while the process is still alive;
    * credential prompts arrive as :class:`CredentialPrompt` via
      ``on_prompt(prompt)`` (from a worker thread) and are answered with
      :meth:`answer`: username/password, static-challenge OTP (SCRV1),
      CRV1 dynamic challenges and private-key passphrases.  Nothing secret
      touches the disk or the command line.

    ``on_state(state)``, ``on_log(line)`` and ``on_prompt(prompt)`` are
    invoked from background threads; a GUI marshals them (``self.after``).
    """

    def __init__(self, profile_name: str, *, on_state=None, on_log=None,
                 on_prompt=None, privileged: bool = True,
                 use_management: bool = True):
        self.profile_name = sanitize_name(profile_name)
        self._on_state = on_state
        self._on_log = on_log
        self._on_prompt = on_prompt
        self._privileged = privileged
        self._use_mgmt = use_management
        self._proc = None
        self._reader = None
        self._attacher = None
        self._mgmt: Optional[ManagementClient] = None
        self._endpoint: Optional[Endpoint] = None
        self._pwfile: Optional[str] = None
        self._elevated = False
        self._stopping = False
        self._ever_connected = False
        self._pending_dynamic: Optional[DynamicChallenge] = None
        self._auth_error: Optional[str] = None
        self._stop_lock = threading.Lock()
        self.attached = threading.Event()
        self.adopted = False
        self.pid: Optional[int] = None
        self.state = DISCONNECTED
        self.last_error: Optional[str] = None

    # -- lifecycle -------------------------------------------------------
    def start(self, *, auth_file: Optional[str] = None) -> None:
        """Bring the tunnel up for this connection's profile (explicit action).

        Raises :class:`AIQuickVPNError` if ``openvpn`` is missing or the profile
        does not exist.  Returns as soon as the process is launched; watch the
        ``on_state`` callback for the transition to :data:`CONNECTED`.
        """
        if self._proc is not None:
            raise AIQuickVPNError("this connection is already running")
        if not openvpn_available():
            raise AIQuickVPNError(unavailable_message())
        pfile = profile_path(self.profile_name)
        if not os.path.exists(pfile):
            raise AIQuickVPNError(f"no profile named {self.profile_name!r}")

        extra = {}
        if self._use_mgmt:
            self._endpoint, self._pwfile = _new_endpoint()
            extra = dict(management=self._endpoint,
                         mgmt_password_file=self._pwfile,
                         mgmt_client_user=(_current_user()
                                           if self._endpoint.path else None),
                         query_passwords=True, hold=True,
                         auth_retry="interact")
        args = build_connect_args(pfile, auth_file=auth_file, **extra)
        prefix = _privilege_prefix() if self._privileged else []
        self._elevated = bool(prefix)
        argv = [*prefix, openvpn_path(), *args]
        self._stopping = False
        self._ever_connected = False
        self.last_error = None
        self._set_state(CONNECTING)
        self._proc = _spawn(argv)
        self.pid = getattr(self._proc, "pid", None)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        if self._endpoint is not None:
            self._attacher = threading.Thread(target=self._attach_loop,
                                              daemon=True)
            self._attacher.start()

    # -- management --------------------------------------------------------
    def _attach_loop(self, deadline: float = 300.0):
        """Connect to the management interface once openvpn has opened it.

        The wait is long on purpose: pkexec may be showing its password
        dialog.  openvpn holds (``--management-hold``) until we release it,
        so nothing dials out before we are attached.
        """
        end = time.monotonic() + deadline
        while time.monotonic() < end and not self._stopping:
            if self._proc is not None and self._proc.poll() is not None:
                return
            try:
                client = ManagementClient(self._endpoint,
                                          on_notify=self._on_mgmt,
                                          on_close=self._on_mgmt_close)
                client.connect(timeout=2.0)
            except AIQuickVPNError:
                time.sleep(0.25)
                continue
            self._mgmt = client
            try:
                client.command("state on")
                pid = client.pid()
                if pid:
                    self.pid = pid
                _write_session({"profile": self.profile_name,
                                "pid": self.pid,
                                "socket": self._endpoint.path,
                                "port": self._endpoint.port,
                                "elevated": self._elevated,
                                "started": int(time.time())})
                self.attached.set()
                client.command("hold release")
            except AIQuickVPNError as exc:
                self._log(f"management: {exc}")
            return
        if not self._stopping and self._proc is not None \
                and self._proc.poll() is None:
            self.last_error = ("could not attach to openvpn's management "
                               "interface — stopping it")
            self._log(self.last_error)
            threading.Thread(target=self.stop, daemon=True).start()

    def _on_mgmt_close(self):
        self._log("management interface closed")

    def _on_mgmt(self, kind: str, body: str):
        if kind == "STATE":
            name, detail = parse_state_line(body)
            mapped = MGMT_STATE_MAP.get(name or "")
            if mapped == CONNECTED:
                self._ever_connected = True
                self._auth_error = None
            if mapped:
                self._set_state(mapped)
        elif kind == "PASSWORD":
            req = parse_password_line(body)
            if req.kind == "failed":
                if req.dynamic is not None:
                    self._pending_dynamic = req.dynamic
                    self._log("server asks for an additional code")
                else:
                    self._auth_error = ("authentication failed — check the "
                                        "username, password or code")
                    self.last_error = self._auth_error
                    self._log(self.last_error)
            elif req.kind == "need":
                prompt = CredentialPrompt(
                    realm=req.realm, need_username=req.need_username,
                    static=req.static,
                    dynamic=(self._pending_dynamic if req.realm == "Auth"
                             else None),
                    error=self._auth_error)
                if req.realm == "Auth":
                    self._pending_dynamic = None
                self._auth_error = None
                if self._on_prompt is None:
                    self.last_error = (f"openvpn needs input ({req.realm}) "
                                       "but nothing can answer it")
                    threading.Thread(target=self.stop, daemon=True).start()
                else:
                    try:
                        self._on_prompt(prompt)
                    except Exception:
                        pass
        elif kind == "FATAL":
            self.last_error = body.strip()
            self._log("fatal: " + body.strip())
        elif kind == "HOLD" and self.attached.is_set():
            # openvpn re-entered hold (e.g. after a restart) -- carry on
            threading.Thread(target=self._safe_command,
                             args=("hold release",), daemon=True).start()
        elif kind in ("INFO", "LOG"):
            pass

    def _safe_command(self, cmd):
        try:
            if self._mgmt is not None:
                self._mgmt.command(cmd)
        except AIQuickVPNError:
            pass

    def answer(self, prompt: CredentialPrompt, *, username: Optional[str] = None,
               password: str = "", response: Optional[str] = None) -> None:
        """Answer *prompt*; secrets go straight to openvpn over the socket."""
        if self._mgmt is None:
            raise AIQuickVPNError("not attached to openvpn")
        if prompt.dynamic is not None:
            user = prompt.dynamic.username or username or ""
            self._mgmt.send_credentials(prompt.realm, user,
                                        prompt.dynamic.password(response))
            return
        pw = password
        if prompt.static is not None:
            pw = static_challenge_password(password, response or "",
                                           prompt.static.concat)
        self._mgmt.send_credentials(
            prompt.realm, (username or "") if prompt.need_username else None,
            pw)

    # -- log reader ----------------------------------------------------------
    def _log(self, line):
        if self._on_log:
            try:
                self._on_log(line)
            except Exception:
                pass

    def _read_loop(self):
        proc = self._proc
        try:
            if proc.stdout is not None:
                for line in proc.stdout:
                    line = line.rstrip("\n")
                    self._log(line)
                    ev = parse_state_event(line)
                    if ev == ERROR:
                        self.last_error = line
                    if self._mgmt is not None:
                        continue        # the management states are exact
                    if ev == CONNECTED:
                        self._ever_connected = True
                    if ev is not None:
                        self._set_state(ev)
        except Exception:
            pass
        # process ended
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        if self._stopping:
            return                      # stop() reports the outcome
        if self.state == ERROR:
            return
        if self.last_error and not self._ever_connected:
            self._set_state(ERROR)
        else:
            self._set_state(DISCONNECTED)
        self._cleanup()

    def _set_state(self, state):
        if state not in STATES:
            return
        self.state = state
        if self._on_state:
            try:
                self._on_state(state)
            except Exception:
                pass

    # -- liveness ---------------------------------------------------------------
    def is_running(self) -> bool:
        proc = getattr(self, "_proc", None)
        if proc is not None:
            return proc.poll() is None
        if getattr(self, "adopted", False):
            mgmt = getattr(self, "_mgmt", None)
            if mgmt is not None and not mgmt.closed.is_set():
                return True
            return pid_alive(self.pid) if self.pid else False
        return False

    def reconcile(self) -> str:
        """Correct the reported state against the process that is really there.

        State is otherwise inferred from openvpn's output, so a tunnel that
        ends without saying so -- crashed, killed from outside, peer gone --
        would leave the UI claiming CONNECTED while nothing protects the
        user's traffic.  Returns the state after reconciling.
        """
        if self.state in (DISCONNECTED, ERROR):
            return self.state
        if not self.is_running():
            self._proc = None
            self._set_state(DISCONNECTED)
        return self.state

    def _wait_gone(self, timeout: float) -> bool:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if not self.is_running():
                return True
            time.sleep(0.1)
        return not self.is_running()

    def _markers(self) -> List[str]:
        out = [profile_path(self.profile_name)]
        ep = getattr(self, "_endpoint", None)
        if ep is not None and ep.path:
            out.append(ep.path)
        return out

    # -- stop ---------------------------------------------------------------------
    def stop(self, timeout: float = 15.0) -> bool:
        """Tear the tunnel down.  Returns True once openvpn is really gone.

        1. ``signal SIGTERM`` over the management interface (graceful: the
           server is told, routes/DNS are restored) -- no privileges needed.
        2. If that is unavailable or ignored: terminate our own unprivileged
           process, or SIGTERM the *verified* openvpn PID, elevating with
           pkexec/sudo when it belongs to root.
        3. Still alive -> state ERROR with an explanation (never a false
           "Not connected").  Never raises.
        """
        if not hasattr(self, "_stop_lock"):          # bare test doubles
            self._stop_lock = threading.Lock()
        with self._stop_lock:
            return self._stop(timeout)

    def _stop(self, timeout):
        self._stopping = True
        proc = getattr(self, "_proc", None)
        if not self.is_running():
            self._finish(DISCONNECTED)
            return True
        self._set_state(DISCONNECTING)
        mgmt = getattr(self, "_mgmt", None)
        if mgmt is not None and not mgmt.closed.is_set():
            try:
                mgmt.command("signal SIGTERM", timeout=5)
            except AIQuickVPNError:
                pass
            if self._wait_gone(timeout):
                self._finish(DISCONNECTED)
                return True
        # fallback
        elevated = getattr(self, "_elevated", self._privileged)
        if proc is not None and not elevated:
            try:
                proc.terminate()
            except Exception:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        else:
            if proc is not None:
                try:
                    proc.terminate()        # works for a sudo wrapper
                except Exception:
                    pass
            if not self._wait_gone(2.0):
                target = self.pid or getattr(proc, "pid", None)
                if target and is_our_openvpn(target, self._markers()):
                    self._log(f"stopping openvpn PID {target} with "
                              "administrator rights")
                    privileged_kill(target)
        if self._wait_gone(8.0):
            self._finish(DISCONNECTED)
            return True
        target = self.pid or getattr(proc, "pid", None)
        self.last_error = (
            f"openvpn (PID {target}) is still running and could not be "
            "stopped — approve the administrator prompt, or end it from a "
            "terminal")
        self._log(self.last_error)
        self._stopping = False
        self._set_state(ERROR)
        return False

    def _finish(self, state):
        self._cleanup()
        self._proc = None
        self._set_state(state)

    def _cleanup(self):
        mgmt = getattr(self, "_mgmt", None)
        if mgmt is not None:
            mgmt.close()
        self._mgmt = None
        if getattr(self, "_endpoint", None) is not None or \
                getattr(self, "adopted", False):
            clear_session()

    def detach(self) -> None:
        """Leave the tunnel running and drop our handles (app quit by choice).

        The session record stays, so the next app start reattaches.
        """
        mgmt = getattr(self, "_mgmt", None)
        if mgmt is not None:
            mgmt.close()
        self._mgmt = None

    # -- reattach -----------------------------------------------------------------
    @classmethod
    def attach_existing(cls, *, on_state=None, on_log=None, on_prompt=None):
        """Reattach to a tunnel a previous app run left running, or ``None``.

        Uses the session record + management interface in the private
        runtime directory.  A stale record (openvpn gone) is cleaned up.
        """
        sess = read_session()
        if not sess or not sess.get("profile"):
            return None
        d = runtime_dir(create=False)
        ep = None
        if sess.get("socket"):
            ep = Endpoint(path=sess["socket"])
        elif sess.get("port"):
            try:
                with open(os.path.join(d, PASSWORD_FILE), "r",
                          encoding="utf-8") as fh:
                    pw = fh.read().strip()
            except OSError:
                pw = None
            ep = Endpoint(port=int(sess["port"]), password=pw)
        if ep is None:
            clear_session()
            return None
        try:
            conn = cls(sess["profile"], on_state=on_state, on_log=on_log,
                       on_prompt=on_prompt,
                       privileged=bool(sess.get("elevated", True)))
        except AIQuickVPNError:
            clear_session()
            return None
        conn.adopted = True
        conn._endpoint = ep
        conn._elevated = bool(sess.get("elevated", True))
        client = ManagementClient(ep, on_notify=conn._on_mgmt,
                                  on_close=conn._on_mgmt_close)
        try:
            client.connect(timeout=1.5)
        except AIQuickVPNError:
            if sess.get("pid") and pid_alive(sess["pid"]) and \
                    is_our_openvpn(int(sess["pid"]), conn._markers()):
                conn.pid = int(sess["pid"])  # alive but unreachable
                conn.state = CONNECTED
                return conn
            clear_session()
            return None
        conn._mgmt = client
        conn.pid = client.pid() or sess.get("pid")
        name = client.current_state()
        try:
            client.command("state on")
        except AIQuickVPNError:
            pass
        conn.attached.set()
        conn.state = MGMT_STATE_MAP.get(name or "", CONNECTING)
        if conn.state == CONNECTED:
            conn._ever_connected = True
        if name is None:
            conn._safe_command("hold release")
        return conn


def stop_orphans(pids: List[int]) -> List[int]:
    """SIGTERM verified orphan openvpn PIDs; returns those still running."""
    markers = [appconfig.profiles_dir()]
    for pid in pids:
        if is_our_openvpn(pid, markers):
            privileged_kill(pid)
    end = time.monotonic() + 8
    left = list(pids)
    while left and time.monotonic() < end:
        left = [p for p in left if pid_alive(p)]
        if left:
            time.sleep(0.2)
    return left


def connect_blocking(profile_name: str, *, auth_file: Optional[str] = None,
                     privileged: bool = True, out=None) -> int:
    """Connect in the foreground, streaming ``openvpn`` output until it exits.

    Used by the CLI: it truly shells out to ``openvpn`` and blocks (Ctrl-C
    stops it -- the terminal delivers SIGINT to openvpn itself even when it
    runs as root).  stdin stays the terminal, so openvpn's own prompts for
    username/password, a static-challenge OTP or a key passphrase work.
    Returns the process exit code.  Raises :class:`AIQuickVPNError` before
    launching if ``openvpn`` or the profile is missing.
    """
    if out is None:
        out = sys.stdout
    if not openvpn_available():
        raise AIQuickVPNError(unavailable_message())
    pfile = profile_path(profile_name)
    if not os.path.exists(pfile):
        raise AIQuickVPNError(f"no profile named {sanitize_name(profile_name)!r}")
    args = build_connect_args(pfile, auth_file=auth_file)
    argv = [*_privilege_prefix(), openvpn_path(), *args] if privileged \
        else [openvpn_path(), *args]
    proc = _spawn_interactive(argv)
    try:
        if proc.stdout is not None:
            for line in proc.stdout:
                out.write(line if line.endswith("\n") else line + "\n")
                try:
                    out.flush()
                except Exception:
                    pass
        proc.wait()
    except KeyboardInterrupt:  # pragma: no cover - interactive
        try:
            proc.wait(timeout=10)       # openvpn got the SIGINT too
        except Exception:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                pass
        return 130
    return proc.returncode if proc.returncode is not None else 0
