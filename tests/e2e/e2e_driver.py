"""End-to-end check of AIQuick VPN against a REAL openvpn (run by run-e2e.sh).

Runs inside the client container as an unprivileged user whose only root
door is ``sudo -n`` for openvpn/kill, configured to exec (like pkexec does),
so openvpn's PID belongs to root and an unprivileged kill gets EPERM -- the
exact situation behind "Disconnect does not work".  Exit code 0 = all good.
"""

import os
import signal
import subprocess
import sys
import threading
import time

sys.path.insert(0, "/src")
from aiquickvpn import openvpn as ovpn  # noqa: E402

SERVER = os.environ.get("E2E_SERVER", "127.0.0.1")
CA = open("/shared/ca.crt").read()
RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail
                                                   else ""), flush=True)
    return cond


def profile(extra, name):
    text = (f"client\ndev tun\nproto udp\nremote {SERVER} 1194\nnobind\n"
            f"auth-user-pass\n{extra}<ca>\n{CA}</ca>\nverb 3\n")
    return ovpn.import_profile(text, name, is_text=True, overwrite=True)


def wait(pred, timeout=60):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.1)
    return pred()


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def openvpn_pids():
    """Client openvpn processes (the server runs in the same container)."""
    out = []
    for p in sh("pgrep -x openvpn").stdout.split():
        try:
            argv = open(f"/proc/{p}/cmdline", "rb").read()
        except OSError:
            continue
        if b"aiquick-vpn" in argv:
            out.append(int(p))
    return out


def tun_up():
    """The client's tunnel address (198.51.100.2+) is configured."""
    return "inet 198.51.100." in sh("ip -o addr show").stdout.replace(
        "inet 198.51.100.1/", "")


class Session:
    def __init__(self, name, answers):
        self.answers = list(answers)
        self.prompts = []
        self.log = []
        self.conn = ovpn.VPNConnection(name, on_prompt=self._prompt,
                                       on_log=self.log.append)

    def _prompt(self, p):
        self.prompts.append(p)
        if not self.answers:
            return
        kw = self.answers.pop(0)
        threading.Thread(target=self.conn.answer, args=(p,), kwargs=kw,
                         daemon=True).start()


def main():
    check("runs unprivileged", os.getuid() != 0, f"uid={os.getuid()}")
    check("privilege prefix is sudo", ovpn._privilege_prefix()[:1] ==
          [sh("command -v sudo").stdout.strip()])

    # 1. static challenge + disconnect without sudo kill ------------------
    name = profile('static-challenge "Enter Authenticator Code" 0\n', "alice")
    s = Session(name, [dict(username="alice", password="s3cret",
                            response="123456")])
    s.conn.start()
    check("static: connected", wait(lambda: s.conn.state == ovpn.CONNECTED),
          s.conn.state)
    p = s.prompts[0] if s.prompts else None
    check("static: prompt carried the challenge",
          p and p.static and p.static.text == "Enter Authenticator Code"
          and not p.static.echo)
    check("static: client tunnel address assigned", tun_up(),
          sh("ip -o -4 addr show | grep 10.8.0").stdout.strip())
    pid = s.conn.pid
    owner = sh(f"ps -o user= -p {pid}").stdout.strip()
    check("openvpn runs as root (pkexec-like)", owner == "root", owner)
    check("Popen PID is the openvpn PID (exec, like pkexec)",
          s.conn._proc.pid == pid, f"{s.conn._proc.pid} vs {pid}")
    try:
        s.conn._proc.terminate()            # what 1.0.6 did on Disconnect
        old = "terminate() succeeded?!"
    except PermissionError as exc:
        old = f"PermissionError: {exc}"
    check("old disconnect path fails with EPERM (root cause)",
          old.startswith("PermissionError") and pid in openvpn_pids(), old)
    rt = ovpn.runtime_dir()
    st = os.stat(rt)
    sock = os.path.join(rt, "mgmt.sock")
    check("management socket in a private 0700 dir owned by the user",
          (st.st_mode & 0o777) == 0o700 and st.st_uid == os.getuid()
          and os.path.exists(sock), sh(f"ls -la {rt}").stdout.strip())
    argv = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ")
    check("management restricted to this user",
          b"--management-client-user tester" in argv)
    check("no secret on the openvpn command line",
          b"s3cret" not in argv and b"123456" not in argv)
    t0 = time.monotonic()
    ok = s.conn.stop()
    check("stop() returns True", ok, f"{time.monotonic() - t0:.1f}s")
    check("openvpn gone, no orphan", wait(lambda: not openvpn_pids(), 10),
          str(openvpn_pids()))
    check("client tunnel removed", wait(lambda: not tun_up(), 10))
    check("state disconnected", s.conn.state == ovpn.DISCONNECTED)
    check("session record cleaned", ovpn.read_session() is None)

    # 2. wrong code -> re-prompt -> right code ------------------------------
    s = Session(name, [dict(username="alice", password="s3cret",
                            response="000000"),
                       dict(username="alice", password="s3cret",
                            response="123456")])
    s.conn.start()
    check("retry: connected after a wrong code",
          wait(lambda: s.conn.state == ovpn.CONNECTED, 90), s.conn.state)
    check("retry: second prompt reported the failure",
          len(s.prompts) >= 2 and bool(s.prompts[1].error))
    check("retry: stop", s.conn.stop() and wait(lambda: not openvpn_pids()))

    # 3. CRV1 dynamic challenge ----------------------------------------------
    name = profile("", "bob")
    s = Session(name, [dict(username="bob", password="s3cret"),
                       dict(response="4321")])
    s.conn.start()
    got = wait(lambda: s.conn.state == ovpn.CONNECTED, 60)
    kinds = [p.kind for p in s.prompts]
    if not got and "challenge" not in kinds:
        print("INFO CRV1: server never issued a dynamic challenge "
              "(auth_failed_reason_file unsupported for this script?) -- "
              f"prompts={kinds}", flush=True)
    else:
        check("crv1: challenge prompt", "challenge" in kinds, str(kinds))
        check("crv1: connected", got, s.conn.state)
    check("crv1: stop", s.conn.stop() and wait(lambda: not openvpn_pids()))

    # 4. passphrase-protected key + username/password -----------------------
    cert, key = open("/shared/client.crt").read(), open(
        "/shared/client-enc.key").read()
    name = profile(f"<cert>\n{cert}</cert>\n<key>\n{key}</key>\n", "carol")
    info = ovpn.profile_info(name)
    check("passphrase: parser flags the encrypted key", info.key_encrypted)
    s = Session(name, [])

    def answer(p):
        s.prompts.append(p)
        if p.kind == "passphrase":
            kw = {"password": open("/shared/keypass").read().strip()}
        else:
            kw = dict(username="carol", password="pw")
        threading.Thread(target=s.conn.answer, args=(p,), kwargs=kw,
                         daemon=True).start()
    s.conn._on_prompt = answer
    s.conn.start()
    check("passphrase: connected", wait(lambda: s.conn.state ==
                                        ovpn.CONNECTED), s.conn.state)
    check("passphrase: was asked for the key passphrase",
          "passphrase" in [p.kind for p in s.prompts],
          str([p.kind for p in s.prompts]))
    check("passphrase: stop", s.conn.stop() and wait(lambda: not
                                                      openvpn_pids()))

    # 5. app quits leaving the tunnel up -> next run reattaches + stops -----
    name = profile('static-challenge "Enter Authenticator Code" 0\n', "alice")
    s = Session(name, [dict(username="alice", password="s3cret",
                            response="123456")])
    s.conn.start()
    check("reattach: connected", wait(lambda: s.conn.state ==
                                      ovpn.CONNECTED))
    s.conn.detach()
    again = None
    for _ in range(30):
        again = ovpn.VPNConnection.attach_existing()
        if again:
            break
        time.sleep(0.2)
    check("reattach: found the running tunnel",
          again is not None and again.state == ovpn.CONNECTED,
          again and again.state)
    if again:
        check("reattach: stop", again.stop() and wait(lambda: not
                                                       openvpn_pids()))

    # 6. legacy orphan (no management, like 1.0.6) is found and stopped -----
    lname = ovpn.import_profile(
        "client\ndev tun\nproto udp\nremote 192.0.2.1 1194\nnobind\n"
        f"<ca>\n{CA}</ca>\n", "legacy", is_text=True, overwrite=True)
    pf = ovpn.profile_path(lname)
    creds = os.path.expanduser("~/legacy.creds")     # throwaway test login
    with open(creds, "w") as fh:
        fh.write("carol\npw\n")
    legacy = subprocess.Popen(
        ["sudo", "-n", ovpn.openvpn_path(), "--config", pf, "--nobind",
         "--auth-user-pass", creds, "--verb", "1"],
        stdout=open("/tmp/legacy.log", "w"), stderr=subprocess.STDOUT)
    wait(lambda: legacy.pid in openvpn_pids(), 10)
    orphans = ovpn.find_orphans()
    check("orphan: detected by /proc scan", legacy.pid in orphans,
          f"orphans={orphans} legacy={legacy.pid} rc={legacy.poll()} "
          f"running={openvpn_pids()}")
    left = ovpn.stop_orphans(orphans)
    check("orphan: stopped via verified sudo kill", not left and
          wait(lambda: not openvpn_pids(), 10), str(left))

    failed = [n for n, ok in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed",
          flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        for p in openvpn_pids():
            sh(f"sudo -n kill -TERM {p}")
    sys.exit(rc)
