"""A fake ``openvpn`` process + management interface for the test-suite.

:class:`FakeOpenVPN` looks like a ``Popen`` object (``poll``/``wait``/
``terminate``/``stdout``/``pid``) and, when started from an argv carrying
``--management``, serves a small but faithful imitation of OpenVPN's
management protocol on the unix socket or ``127.0.0.1`` port (with the
password file) named in that argv.  Scenarios cover the hold/release
handshake, username/password with a static challenge (SCRV1), CRV1 dynamic
challenges, private-key passphrases, ``state``/``pid`` queries and
``signal SIGTERM``.  No network beyond loopback / a local socket.
"""

from __future__ import annotations

import base64
import queue
import re
import socket
import threading


def _unquote_args(rest):
    out, cur, i, inq = [], "", 0, False
    while i < len(rest):
        c = rest[i]
        if inq:
            if c == "\\" and i + 1 < len(rest):
                cur += rest[i + 1]
                i += 2
                continue
            if c == '"':
                inq = False
            else:
                cur += c
        elif c == '"':
            inq = True
        elif c == " ":
            if cur:
                out.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    if cur:
        out.append(cur)
    return out


class FakeOpenVPN:
    """Fake process + management server.

    ``scenario``: ``"none"`` (cert-only), ``"auth"``, ``"static"`` (auth +
    static challenge, expects SCRV1), ``"crv1"`` (dynamic challenge after the
    first password), ``"passphrase"`` (private key).
    ``root=True`` makes :meth:`terminate` raise PermissionError, like a
    pkexec-launched openvpn does for an unprivileged caller.
    """

    def __init__(self, argv=None, *, scenario="none", user="alice",
                 password="s3cret", otp="123456", root=False,
                 ignore_sigterm=False, fake_pid=31337, endpoint=None):
        self.argv = list(argv or [])
        self.scenario = scenario
        self.user, self.password, self.otp = user, password, otp
        self.root = root
        self.ignore_sigterm = ignore_sigterm
        self.pid = fake_pid
        self.returncode = None
        self.exited = threading.Event()
        self._lines = queue.Queue()
        self.stdout = iter(self._lines.get, None)
        self.received = []                 # every management command
        self.signals = []
        self.connected_ok = threading.Event()
        self._crv1_done = False
        self._srv = None
        self._conn = None
        ep = endpoint or self._endpoint_from_argv()
        if ep:
            self._serve(ep)

    # -- Popen-like ---------------------------------------------------------
    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if not self.exited.wait(timeout):
            import subprocess
            raise subprocess.TimeoutExpired("openvpn", timeout)
        return self.returncode

    def terminate(self):
        if self.root:
            raise PermissionError(1, "Operation not permitted")
        self.exit(0)

    kill = terminate

    def exit(self, code=0):
        if self.exited.is_set():
            return
        self.returncode = code
        self.exited.set()
        self._lines.put("SIGTERM[hard,] received, process exiting")
        self._lines.put(None)
        for s in (self._conn, self._srv):
            if s is None:
                continue
            for fn in (lambda: s.shutdown(socket.SHUT_RDWR), s.close):
                try:
                    fn()
                except OSError:
                    pass

    def log(self, line):
        self._lines.put(line)

    # -- management server --------------------------------------------------
    def _endpoint_from_argv(self):
        a = self.argv
        if "--management" not in a:
            return None
        i = a.index("--management")
        if a[i + 2] == "unix":
            return ("unix", a[i + 1], None)
        pw = None
        if i + 3 < len(a) and not a[i + 3].startswith("--"):
            with open(a[i + 3], encoding="utf-8") as fh:
                pw = fh.read().strip()
        return ("tcp", (a[i + 1], int(a[i + 2])), pw)

    def _serve(self, ep):
        kind, addr, pw = ep
        if kind == "unix":
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(addr)
        else:
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(addr)
        srv.listen(1)
        self._srv = srv
        self._pw = pw
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while not self.exited.is_set():
            try:
                conn, _ = self._srv.accept()
            except OSError:
                return
            self._conn = conn
            try:
                self._session(conn)
            except OSError:
                pass

    def send(self, line):
        try:
            self._conn.sendall((line + "\n").encode())
        except OSError:
            pass

    def _session(self, conn):
        f = conn.makefile("r", encoding="utf-8", newline="\n")
        if self._pw is not None:
            conn.sendall(b"ENTER PASSWORD:")
            given = f.readline().strip()
            if given != self._pw:
                conn.sendall(b"ERROR: bad password\n")
                conn.close()
                return
            self.send("SUCCESS: password is correct")
        self.send(">INFO:OpenVPN Management Interface Version 5 -- "
                  "type 'help' for more info")
        self.send(">HOLD:Waiting for hold release:0")
        for raw in f:
            self._command(raw.rstrip("\n"))

    def _state(self, name, detail="SUCCESS,198.51.100.6,,,,,"):
        self.send(f">STATE:1700000000,{name},{detail}")

    def _command(self, line):
        self.received.append(line)
        cmd, _, rest = line.partition(" ")
        if line == "state on":
            self.send("SUCCESS: real-time state notification set to ON")
        elif line == "pid":
            self.send(f"SUCCESS: pid={self.pid}")
        elif line == "state":
            self.send("1700000000,CONNECTED,SUCCESS,198.51.100.6,,,,,")
            self.send("END")
        elif line == "hold release":
            self.send("SUCCESS: hold release succeeded")
            self._state("CONNECTING", ",,,,,,")
            self._ask()
        elif cmd == "username":
            realm, val = _unquote_args(rest)
            self._user = val
            self.send(f"SUCCESS: '{realm}' username entered, but not yet "
                      "verified")
        elif cmd == "password":
            realm, val = _unquote_args(rest)
            self.send(f"SUCCESS: '{realm}' password entered, but not yet "
                      "verified")
            self._verify(realm, val)
        elif line.startswith("signal "):
            self.signals.append(rest)
            self.send(f"SUCCESS: signal {rest} thrown")
            if rest == "SIGTERM" and not self.ignore_sigterm:
                self._state("EXITING", "SIGTERM,,,,,")
                threading.Timer(0.05, self.exit).start()
        else:
            self.send(f"ERROR: unknown command [{line}]")

    def _ask(self):
        sc = self.scenario
        if sc == "none":
            self._connected()
        elif sc == "static":
            self.send(">PASSWORD:Need 'Auth' username/password SC:0,"
                      "Enter Authenticator Code")
        elif sc in ("auth", "crv1"):
            self.send(">PASSWORD:Need 'Auth' username/password")
        elif sc == "passphrase":
            self.send(">PASSWORD:Need 'Private Key' password")

    def _connected(self):
        self._state("CONNECTED")
        self.log("Initialization Sequence Completed")
        self.connected_ok.set()

    def _fail_and_retry(self, extra=""):
        self.send(f">PASSWORD:Verification Failed: 'Auth'{extra}")
        self._ask()

    def _verify(self, realm, val):
        sc = self.scenario
        if realm == "Private Key":
            if val == self.password:
                self._connected()
            else:
                self.send(">PASSWORD:Verification Failed: 'Private Key'")
                self._ask()
            return
        user = getattr(self, "_user", None)
        if sc == "static":
            m = re.fullmatch(r"SCRV1:([^:]*):([^:]*)", val)
            ok = bool(m) and user == self.user and \
                base64.b64decode(m.group(1)).decode() == self.password and \
                base64.b64decode(m.group(2)).decode() == self.otp
            return self._connected() if ok else self._fail_and_retry()
        if sc == "crv1":
            if not self._crv1_done:
                if user == self.user and val == self.password:
                    self._crv1_done = True
                    u = base64.b64encode(self.user.encode()).decode()
                    return self._fail_and_retry(
                        f" ['CRV1:R,E:Om01u7Fh4LrG:{u}:Enter your PIN']")
                return self._fail_and_retry()
            ok = user == self.user and val == f"CRV1::Om01u7Fh4LrG::{self.otp}"
            return self._connected() if ok else self._fail_and_retry()
        ok = user == self.user and val == self.password
        return self._connected() if ok else self._fail_and_retry()

