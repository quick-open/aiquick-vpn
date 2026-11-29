r"""OpenVPN management-interface client + the challenge/response helpers.

AIQuick VPN starts ``openvpn`` with a management interface so it can

* **stop the tunnel without a root kill** -- ``signal SIGTERM`` over the
  socket works no matter which user openvpn runs as (pkexec makes it root,
  which is why the old ``Popen.terminate()`` silently failed);
* **answer credential prompts without writing secrets to disk** --
  ``--management-query-passwords`` makes openvpn ask *us* for the
  username/password, the static-challenge (OTP) response, a dynamic CRV1
  challenge response and private-key passphrases;
* **reattach** to a tunnel a previous app run left behind.

On Linux/macOS the interface is a unix socket inside a private ``0700``
runtime directory, further restricted with ``--management-client-user``;
on Windows (no unix sockets in openvpn) it is ``127.0.0.1:<port>`` guarded
by a random password file in the user's private app-data folder.

Everything protocol-shaped here is pure and unit-tested against a fake
management server; :class:`ManagementClient` is the only part with a socket.
"""

from __future__ import annotations

import base64
import queue
import re
import socket
import threading
import time
from dataclasses import dataclass
from typing import Callable, List, Optional

from .errors import AIQuickVPNError


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #
def quote(value: str) -> str:
    r"""Quote *value* for a management command (``"a \"b\" \\c"``).

    Newlines cannot be represented in the protocol, so they are refused.
    """
    value = "" if value is None else str(value)
    if "\n" in value or "\r" in value or "\0" in value:
        raise AIQuickVPNError("credentials cannot contain line breaks")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def scrv1(password: str, response: str) -> str:
    """Static-challenge answer: ``SCRV1:base64(password):base64(response)``."""
    b = lambda s: base64.b64encode((s or "").encode("utf-8")).decode("ascii")  # noqa: E731
    return f"SCRV1:{b(password)}:{b(response)}"


def static_challenge_password(password: str, response: str,
                              concat: bool = False) -> str:
    """What to send as the password for a static challenge.

    ``concat`` mode (``static-challenge ... concat``, OpenVPN 2.7) simply
    appends the response; the default is the SCRV1 envelope.
    """
    return (password or "") + (response or "") if concat else \
        scrv1(password, response)


@dataclass
class StaticChallenge:
    text: str
    echo: bool = False
    concat: bool = False


@dataclass
class DynamicChallenge:
    """A CRV1 dynamic challenge from ``AUTH_FAILED,CRV1:...``."""
    flags: str
    state_id: str
    username: str
    text: str

    @property
    def echo(self) -> bool:
        return "E" in self.flags.split(",")

    @property
    def response_required(self) -> bool:
        return "R" in self.flags.split(",")

    def password(self, response: str) -> str:
        return f"CRV1::{self.state_id}::{response or ''}"


_CRV1_RE = re.compile(r"CRV1:([^:]*):([^:]*):([^:]*):(.*)")


def parse_crv1(text: str) -> Optional[DynamicChallenge]:
    """Parse ``CRV1:<flags>:<state_id>:<base64 username>:<text>``."""
    m = _CRV1_RE.search(text or "")
    if not m:
        return None
    flags, state_id, b64user, chal = m.groups()
    chal = chal.rstrip("']\" ")
    try:
        user = base64.b64decode(b64user + "=" * (-len(b64user) % 4)).decode(
            "utf-8", "replace")
    except Exception:
        user = ""
    return DynamicChallenge(flags=flags, state_id=state_id, username=user,
                            text=chal)


@dataclass
class PasswordRequest:
    """One ``>PASSWORD:`` notification, classified."""
    kind: str                      # "need" | "failed" | "token" | "other"
    realm: str = ""                # "Auth", "Private Key", "HTTP Proxy" ...
    need_username: bool = False
    static: Optional[StaticChallenge] = None
    dynamic: Optional[DynamicChallenge] = None
    raw: str = ""


_NEED_RE = re.compile(r"Need '([^']+)' (username/password|password)(.*)$")
_FAIL_RE = re.compile(r"Verification Failed: '([^']+)'(.*)$")


def parse_password_line(body: str) -> PasswordRequest:
    """Classify the text after ``>PASSWORD:``."""
    body = (body or "").strip()
    m = _NEED_RE.match(body)
    if m:
        realm, what, rest = m.groups()
        req = PasswordRequest(kind="need", realm=realm, raw=body,
                              need_username=(what == "username/password"))
        sc = re.search(r"SC:(\d+),(.*)$", rest)
        if sc:
            flag = int(sc.group(1))
            req.static = StaticChallenge(text=sc.group(2).strip(),
                                         echo=bool(flag & 1),
                                         concat=bool(flag & 2))
        return req
    m = _FAIL_RE.match(body)
    if m:
        return PasswordRequest(kind="failed", realm=m.group(1), raw=body,
                               dynamic=parse_crv1(m.group(2)))
    if body.startswith("Auth-Token:"):
        return PasswordRequest(kind="token", raw=body)
    return PasswordRequest(kind="other", raw=body)


# management >STATE: names -> AIQuick VPN states (kept as plain strings here
# to avoid an import cycle; openvpn.py maps them)
MGMT_STATE_MAP = {
    "CONNECTING": "connecting", "WAIT": "connecting", "AUTH": "connecting",
    "GET_CONFIG": "connecting", "ASSIGN_IP": "connecting",
    "ADD_ROUTES": "connecting", "RESOLVE": "connecting",
    "TCP_CONNECT": "connecting", "AUTH_PENDING": "connecting",
    "CONNECTED": "connected", "RECONNECTING": "reconnecting",
    "EXITING": "disconnecting",
}


def parse_state_line(body: str):
    """``1700000000,CONNECTED,SUCCESS,198.51.100.2,...`` -> (name, detail)."""
    parts = (body or "").split(",")
    if len(parts) < 2:
        return None, ""
    return parts[1].strip(), ",".join(parts[2:]).strip()


# --------------------------------------------------------------------------- #
# Endpoint description
# --------------------------------------------------------------------------- #
@dataclass
class Endpoint:
    """Where the management interface listens."""
    path: Optional[str] = None              # unix socket (POSIX)
    host: str = "127.0.0.1"                 # TCP (Windows)
    port: Optional[int] = None
    password: Optional[str] = None          # TCP password (file content)

    def describe(self) -> str:
        return self.path or f"{self.host}:{self.port}"


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #
class ManagementClient:
    """A small threaded client for the OpenVPN management protocol.

    Notifications (``>STATE:``, ``>PASSWORD:``, ``>HOLD:``, ``>LOG:``...)
    are passed to ``on_notify(kind, body)`` from the reader thread; command
    replies are returned by :meth:`command`.  ``on_close()`` fires once when
    the connection drops -- which, for our own openvpn, means it exited.
    """

    def __init__(self, endpoint: Endpoint, *,
                 on_notify: Optional[Callable[[str, str], None]] = None,
                 on_close: Optional[Callable[[], None]] = None):
        self.endpoint = endpoint
        self._on_notify = on_notify
        self._on_close = on_close
        self._sock = None
        self._replies: "queue.Queue[List[str]]" = queue.Queue()
        self._lock = threading.Lock()
        self._reader = None
        self.closed = threading.Event()
        self._multi: Optional[List[str]] = None

    # -- connection --------------------------------------------------------
    def connect(self, timeout: float = 3.0) -> "ManagementClient":
        ep = self.endpoint
        try:
            if ep.path:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(timeout)
                s.connect(ep.path)
            else:
                s = socket.create_connection((ep.host, int(ep.port)),
                                             timeout=timeout)
        except (OSError, AttributeError) as exc:
            raise AIQuickVPNError(
                f"cannot reach the openvpn management interface "
                f"({ep.describe()}): {exc}") from None
        self._sock = s
        if ep.password is not None:
            try:
                self._login(s, ep.password, timeout)
            except OSError as exc:            # incl. socket timeouts
                self.close()
                raise AIQuickVPNError(
                    f"management interface login failed: {exc}") from None
        s.settimeout(None)
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()
        return self

    @staticmethod
    def _login(s, password, timeout):
        """Answer the TCP ``ENTER PASSWORD:`` prompt."""
        s.settimeout(timeout)
        buf = b""
        deadline = time.monotonic() + timeout
        while b"ENTER PASSWORD:" not in buf:
            if time.monotonic() > deadline:
                raise AIQuickVPNError("management interface did not ask "
                                      "for its password")
            chunk = s.recv(256)
            if not chunk:
                raise AIQuickVPNError("management interface closed")
            buf += chunk
        s.sendall(password.encode("utf-8") + b"\n")
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(256)
            if not chunk:
                raise AIQuickVPNError("management password rejected")
            buf += chunk
        if b"SUCCESS" not in buf:
            raise AIQuickVPNError("management password rejected")

    def close(self):
        """Drop the connection (shutdown first: the reader's file object
        would otherwise keep the descriptor -- and openvpn's single
        management slot -- open)."""
        s = self._sock
        if s is None:
            return
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            s.close()
        except OSError:
            pass

    # -- protocol ------------------------------------------------------------
    def _read_loop(self):
        f = None
        try:
            f = self._sock.makefile("r", encoding="utf-8", errors="replace",
                                    newline="\n")
            for raw in f:
                self._handle(raw.rstrip("\r\n"))
        except (OSError, ValueError):
            pass
        finally:
            self.closed.set()
            self._replies.put(None)        # wake any waiting command
            if self._on_close:
                try:
                    self._on_close()
                except Exception:
                    pass

    def _handle(self, line):
        if line.startswith(">"):
            kind, _, body = line[1:].partition(":")
            if self._on_notify:
                try:
                    self._on_notify(kind, body)
                except Exception:
                    pass
            return
        if self._multi is not None:
            if line == "END":
                lines, self._multi = self._multi, None
                self._replies.put(lines)
            elif line.startswith("ERROR:") and not self._multi:
                self._multi = None
                self._replies.put([line])
            else:
                self._multi.append(line)
            return
        if line.startswith("SUCCESS:") or line.startswith("ERROR:"):
            self._replies.put([line])
        # anything else (banner text, ENTER PASSWORD:) is ignored

    def command(self, cmd: str, timeout: float = 5.0,
                multiline: bool = False) -> List[str]:
        """Send *cmd* and return the reply lines (raises on ``ERROR:``)."""
        if self._sock is None or self.closed.is_set():
            raise AIQuickVPNError("management interface is not connected")
        with self._lock:
            while not self._replies.empty():
                try:
                    self._replies.get_nowait()
                except queue.Empty:
                    break
            if multiline:
                self._multi = []
            try:
                self._sock.sendall(cmd.encode("utf-8") + b"\n")
            except OSError as exc:
                raise AIQuickVPNError(
                    f"management interface write failed: {exc}") from None
            try:
                reply = self._replies.get(timeout=timeout)
            except queue.Empty:
                raise AIQuickVPNError(
                    f"openvpn did not answer {cmd.split()[0]!r}") from None
        if reply is None:
            raise AIQuickVPNError("management interface closed")
        if reply and reply[0].startswith("ERROR:"):
            raise AIQuickVPNError("openvpn: " + reply[0][6:].strip())
        return reply

    # -- conveniences ----------------------------------------------------------
    def send_credentials(self, realm: str, username: Optional[str],
                         password: str):
        if username is not None:
            self.command(f"username {quote(realm)} {quote(username)}")
        self.command(f"password {quote(realm)} {quote(password)}")

    def pid(self) -> Optional[int]:
        try:
            reply = self.command("pid")
        except AIQuickVPNError:
            return None
        m = re.search(r"pid=(\d+)", reply[0])
        return int(m.group(1)) if m else None

    def current_state(self) -> Optional[str]:
        """The management state name right now (``CONNECTED``...)."""
        try:
            lines = self.command("state", multiline=True)
        except AIQuickVPNError:
            return None
        for ln in reversed(lines):
            name, _ = parse_state_line(ln)
            if name:
                return name
        return None
