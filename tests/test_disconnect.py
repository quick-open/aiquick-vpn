"""Disconnect + credential flow over a FAKE management interface.

Regression for the owner's report: Disconnect did nothing and openvpn had to
be killed with ``sudo kill``.  Root cause: pkexec runs openvpn as root, so
the app's ``Popen.terminate()`` raised EPERM -- swallowed -- and the UI then
claimed "Not connected" while the tunnel stayed up.  These tests drive the
real :class:`VPNConnection` against :class:`FakeOpenVPN` (loopback / local
socket only; no openvpn, no network).
"""

import os
import threading
import time

import pytest

from aiquickvpn import openvpn as ovpn
from fake_openvpn import FakeOpenVPN

STATIC = ("client\nremote 192.0.2.10 1194\nauth-user-pass\n"
          "static-challenge \"Enter Authenticator Code\" 0\n")


@pytest.fixture(params=["unix", "tcp"])
def transport(request, monkeypatch):
    if request.param == "unix" and (os.name == "nt" or
                                    not hasattr(__import__("socket"),
                                                "AF_UNIX")):
        pytest.skip("no unix sockets here")
    monkeypatch.setattr(ovpn, "_FORCE_TCP", request.param == "tcp")
    return request.param


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setattr(ovpn, "openvpn_path", lambda: "/usr/sbin/openvpn")
    monkeypatch.setattr(ovpn, "_privilege_prefix", lambda: ["pkexec"])
    return monkeypatch


def wait_for(pred, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.02)
    return pred()


def launch(env, text, **fake_kw):
    name = ovpn.import_profile(text, "office", is_text=True)
    box = {}

    def spawn(argv):
        box["argv"] = argv
        box["fake"] = FakeOpenVPN(argv, **fake_kw)
        return box["fake"]

    env.setattr(ovpn, "_spawn", spawn)
    states, prompts = [], []
    conn = ovpn.VPNConnection(name, on_state=states.append,
                              on_prompt=prompts.append)
    conn.start()
    return conn, box, states, prompts


def test_disconnect_root_openvpn_via_management(env, transport):
    conn, box, states, _ = launch(
        env, "client\nremote 192.0.2.10 1194\n", root=True)
    fake = box["fake"]
    assert box["argv"][0] == "pkexec"
    assert wait_for(lambda: conn.state == ovpn.CONNECTED)
    assert conn.pid == fake.pid                    # from the 'pid' command
    assert ovpn.read_session()["profile"] == "office"
    assert conn.stop() is True                     # no kill needed
    assert fake.signals == ["SIGTERM"]
    assert fake.exited.is_set()
    assert conn.state == ovpn.DISCONNECTED and states[-1] == ovpn.DISCONNECTED
    assert ovpn.read_session() is None             # cleaned up


def test_hold_is_released_only_after_attach(env, transport):
    conn, box, _, _ = launch(env, "client\nremote 192.0.2.10 1194\n")
    fake = box["fake"]
    assert wait_for(lambda: "hold release" in fake.received)
    assert fake.received.index("state on") < fake.received.index(
        "hold release")
    conn.stop()


def test_static_challenge_answered_as_scrv1(env, transport):
    conn, box, _, prompts = launch(env, STATIC, scenario="static")
    fake = box["fake"]
    assert wait_for(lambda: prompts)
    p = prompts[0]
    assert p.kind == "auth" and p.need_username
    assert p.static.text == "Enter Authenticator Code" and not p.static.echo
    conn.answer(p, username="alice", password="s3cret", response="123456")
    assert wait_for(lambda: conn.state == ovpn.CONNECTED)
    sent = [c for c in fake.received if c.startswith("password")]
    assert sent and "SCRV1:" in sent[0]
    assert "123456" not in sent[0]                 # base64, not cleartext
    assert not any("s3cret" in a for a in box["argv"])   # never on cmdline
    conn.stop()


def test_wrong_code_reprompts_with_error(env, transport):
    conn, box, _, prompts = launch(env, STATIC, scenario="static")
    assert wait_for(lambda: prompts)
    conn.answer(prompts[0], username="alice", password="s3cret",
                response="000000")
    assert wait_for(lambda: len(prompts) == 2)
    assert prompts[1].error and "authentication failed" in prompts[1].error
    conn.answer(prompts[1], username="alice", password="s3cret",
                response="123456")
    assert wait_for(lambda: conn.state == ovpn.CONNECTED)
    conn.stop()


def test_crv1_dynamic_challenge(env, transport):
    conn, box, _, prompts = launch(
        env, "client\nremote 192.0.2.10\nauth-user-pass\n", scenario="crv1",
        otp="4321")
    assert wait_for(lambda: prompts)
    conn.answer(prompts[0], username="alice", password="s3cret")
    assert wait_for(lambda: len(prompts) == 2)
    p = prompts[1]
    assert p.kind == "challenge" and p.dynamic.text == "Enter your PIN"
    conn.answer(p, response="4321")
    assert wait_for(lambda: conn.state == ovpn.CONNECTED)
    assert 'password "Auth" "CRV1::Om01u7Fh4LrG::4321"' in box["fake"].received
    conn.stop()


def test_private_key_passphrase(env, transport):
    conn, box, _, prompts = launch(
        env, "client\nremote 192.0.2.10\naskpass\n", scenario="passphrase",
        password="key-pass")
    assert wait_for(lambda: prompts)
    assert prompts[0].kind == "passphrase" and not prompts[0].need_username
    conn.answer(prompts[0], password="key-pass")
    assert wait_for(lambda: conn.state == ovpn.CONNECTED)
    assert not any(c.startswith("username") for c in box["fake"].received)
    conn.stop()


def test_cancel_at_prompt_stops_openvpn(env, transport):
    conn, box, _, prompts = launch(env, STATIC, scenario="static", root=True)
    assert wait_for(lambda: prompts)
    assert conn.stop() is True
    assert box["fake"].exited.is_set()


# ---- fallback paths (management unavailable) ---------------------------------
def _bare(env, fake, elevated=True):
    conn = ovpn.VPNConnection("office", privileged=elevated)
    conn._proc = fake
    conn._elevated = elevated
    conn.pid = fake.pid
    conn.state = ovpn.CONNECTED
    return conn


def test_old_bug_root_process_is_not_reported_disconnected(env):
    """No management, terminate() -> EPERM, elevated kill refused/failed:
    the app must say the tunnel is STILL UP (the 1.0.6 code said
    'Not connected' and left openvpn running)."""
    fake = FakeOpenVPN(root=True)
    conn = _bare(env, fake)
    env.setattr(ovpn, "is_our_openvpn", lambda pid, markers: True)
    env.setattr(ovpn, "privileged_kill", lambda pid: False)
    env.setattr(conn, "_wait_gone", lambda t: not conn.is_running())
    assert conn.stop() is False
    assert conn.state == ovpn.ERROR
    assert "still running" in conn.last_error
    assert not fake.exited.is_set()


def test_fallback_uses_verified_privileged_kill(env):
    fake = FakeOpenVPN(root=True)
    conn = _bare(env, fake)
    killed = []
    env.setattr(ovpn, "is_our_openvpn", lambda pid, markers: True)

    def pkill(pid):
        killed.append(pid)
        fake.exit(0)
        return True
    env.setattr(ovpn, "privileged_kill", pkill)
    assert conn.stop() is True
    assert killed == [fake.pid] and conn.state == ovpn.DISCONNECTED


def test_fallback_never_kills_an_unverified_pid(env):
    fake = FakeOpenVPN(root=True)
    conn = _bare(env, fake)
    env.setattr(ovpn, "is_our_openvpn", lambda pid, markers: False)
    env.setattr(ovpn, "privileged_kill",
                lambda pid: pytest.fail("killed an unverified PID"))
    env.setattr(conn, "_wait_gone", lambda t: not conn.is_running())
    assert conn.stop() is False


def test_unprivileged_process_is_terminated_directly(env):
    fake = FakeOpenVPN()
    conn = _bare(env, fake, elevated=False)
    assert conn.stop() is True and fake.exited.is_set()


def test_is_our_openvpn_checks_binary_and_marker(env):
    env.setattr(ovpn, "pid_cmdline", lambda pid: [
        "/usr/sbin/openvpn", "--config", "/home/a/.config/aiquick-vpn/"
        "profiles/office.ovpn"])
    assert ovpn.is_our_openvpn(1, ["/home/a/.config/aiquick-vpn/profiles"])
    assert not ovpn.is_our_openvpn(1, ["/other/place"])
    env.setattr(ovpn, "pid_cmdline", lambda pid: ["/usr/bin/sleep", "100"])
    assert not ovpn.is_our_openvpn(1, ["sleep"])


# ---- reattach -------------------------------------------------------------------
def test_reattach_to_tunnel_left_by_previous_run(env, transport):
    conn, box, _, _ = launch(env, "client\nremote 192.0.2.10 1194\n",
                             root=True)
    fake = box["fake"]
    assert wait_for(lambda: conn.state == ovpn.CONNECTED)
    conn.detach()                       # the app quit, tunnel left up
    assert ovpn.read_session() is not None
    env.setattr(ovpn, "pid_alive", lambda pid: not fake.exited.is_set())

    states = []
    again = None
    for _ in range(50):                 # the fake accepts one client at a time
        again = ovpn.VPNConnection.attach_existing(on_state=states.append)
        if again is not None:
            break
        time.sleep(0.05)
    assert again is not None and again.adopted
    assert again.profile_name == "office" and again.state == ovpn.CONNECTED
    assert again.is_running()
    assert again.stop() is True
    assert fake.signals == ["SIGTERM"] and fake.exited.is_set()
    assert ovpn.read_session() is None


def test_stale_session_is_cleaned(env):
    ovpn._write_session({"profile": "office", "socket": os.path.join(
        ovpn.runtime_dir(), "mgmt.sock"), "pid": 999999})
    env.setattr(ovpn, "pid_alive", lambda pid: False)
    assert ovpn.VPNConnection.attach_existing() is None
    assert ovpn.read_session() is None


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_runtime_dir_is_private():
    d = ovpn.runtime_dir()
    assert (os.stat(d).st_mode & 0o777) == 0o700


def test_process_exit_without_stop_reports_disconnected(env, transport):
    conn, box, states, _ = launch(env, "client\nremote 192.0.2.10 1194\n")
    assert wait_for(lambda: conn.state == ovpn.CONNECTED)
    box["fake"].exit(1)                 # crashed / killed from outside
    assert wait_for(lambda: conn.state == ovpn.DISCONNECTED)
    assert not conn.is_running()
