"""GUI under Xvfb: sign-in prompt, Disconnect, quit-disconnects, reattach.

Driven against the FAKE openvpn/management server; skipped without a
display (run ``xvfb-run -a pytest``).
"""

import os
import sys
import time

import pytest

from aiquickvpn import config as appconfig
from aiquickvpn import gui
from aiquickvpn import openvpn as ovpn
from fake_openvpn import FakeOpenVPN

needs_display = pytest.mark.skipif(
    sys.platform == "win32" or not os.environ.get("DISPLAY"),
    reason="needs a display (xvfb-run)")

STATIC = ("client\nremote 192.0.2.10 1194\nauth-user-pass\n"
          "static-challenge \"Enter Authenticator Code\" 0\n")


@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(ovpn, "openvpn_path", lambda: "/usr/sbin/openvpn")
    monkeypatch.setattr(ovpn, "openvpn_version", lambda: "2.7.0")
    monkeypatch.setattr(ovpn, "_privilege_prefix", lambda: ["pkexec"])
    monkeypatch.setattr(ovpn, "find_orphans", lambda: [])
    box = {}

    def spawn(argv):
        box["fake"] = FakeOpenVPN(argv, scenario=box.get("scenario", "none"),
                                  root=True)
        return box["fake"]
    monkeypatch.setattr(ovpn, "_spawn", spawn)
    a = gui.build_app()()
    a.update()
    a._box = box
    yield a
    try:
        if a._conn is not None:
            a._conn.stop()
        a.destroy()
    except Exception:
        pass


def pump(app, pred, timeout=8.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        app.update()
        if pred():
            return True
        time.sleep(0.02)
    return pred()


def _select(app, name):
    app._refresh_profiles()
    app._profile_var.set(name)


@needs_display
def test_signin_prompt_then_disconnect(app):
    ovpn.import_profile(STATIC, "office", is_text=True)
    app._box["scenario"] = "static"
    appconfig.set_username("office", "alice")
    _select(app, "office")
    app._connect()
    assert pump(app, lambda: app._prompt_dlg is not None)
    dlg = app._prompt_dlg
    f = dlg._prompt_fields
    assert set(f) == {"user", "password", "response"}
    assert f["user"].get() == "alice"            # remembered (opt-in)
    assert f["password"].cget("show") == "•"
    assert f["response"].cget("show") == "•"     # echo flag 0 -> hidden
    f["password"].insert(0, "s3cret")
    f["response"].insert(0, "123456")
    dlg._prompt_submit()
    assert pump(app, lambda: app._state == ovpn.CONNECTED)
    assert str(app._disconnect_btn.cget("state")) == "normal"
    fake = app._box["fake"]
    app._disconnect()
    assert pump(app, lambda: app._state == ovpn.DISCONNECTED and
                fake.exited.is_set())
    assert fake.signals == ["SIGTERM"]
    assert "Disconnected" in app.statusbar._label.cget("text")


@needs_display
def test_cancel_prompt_stops_openvpn(app):
    ovpn.import_profile(STATIC, "office", is_text=True)
    app._box["scenario"] = "static"
    _select(app, "office")
    app._connect()
    assert pump(app, lambda: app._prompt_dlg is not None)
    app._prompt_dlg._prompt_cancel()
    assert pump(app, lambda: app._box["fake"].exited.is_set())
    assert pump(app, lambda: app._state == ovpn.DISCONNECTED)


@needs_display
def test_quit_disconnects_first(app, monkeypatch):
    ovpn.import_profile("client\nremote 192.0.2.10\n", "plain", is_text=True)
    _select(app, "plain")
    app._connect()
    assert pump(app, lambda: app._state == ovpn.CONNECTED)
    fake = app._box["fake"]
    destroyed = []
    monkeypatch.setattr(app, "_quit_now", lambda: destroyed.append(1))
    app._on_close()
    assert pump(app, lambda: destroyed)
    assert fake.exited.is_set() and fake.signals == ["SIGTERM"]


@needs_display
def test_startup_reattaches_to_left_running_tunnel(app):
    ovpn.import_profile("client\nremote 192.0.2.10\n", "plain", is_text=True)
    conn = ovpn.VPNConnection("plain")
    conn.start()
    assert pump(app, lambda: conn.state == ovpn.CONNECTED)
    conn.detach()
    fake = app._box["fake"]
    app._reattach_previous()
    if app._conn is None:            # fake serves one client at a time
        assert pump(app, lambda: (app._reattach_previous(),
                                  app._conn is not None)[1])
    assert app._conn.adopted and app._state == ovpn.CONNECTED
    app._disconnect()
    assert pump(app, lambda: fake.exited.is_set() and
                app._state == ovpn.DISCONNECTED)
