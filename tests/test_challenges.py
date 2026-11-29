"""static-challenge / CRV1 / passphrase: config parsing + protocol helpers."""

import base64

import pytest

from aiquickvpn import config as appconfig
from aiquickvpn import management as mg
from aiquickvpn import openvpn as ovpn
from aiquickvpn.errors import AIQuickVPNError

BASE = "client\nremote 192.0.2.10 1194\nauth-user-pass\n"


def test_parse_static_challenge_quoted_with_echo():
    info = ovpn.parse_config(BASE + 'static-challenge "Enter Google '
                             'Authenticator Code" 1\n')
    sc = info.static_challenge
    assert sc.text == "Enter Google Authenticator Code"
    assert sc.echo is True and sc.concat is False
    assert info.as_dict()["static_challenge"]["echo"] is True


def test_parse_static_challenge_no_echo_and_concat_format():
    info = ovpn.parse_config(BASE + "static-challenge 'OTP' 0 concat\n")
    assert info.static_challenge.text == "OTP"
    assert info.static_challenge.echo is False
    assert info.static_challenge.concat is True


def test_static_challenge_without_auth_user_pass_warns():
    info = ovpn.parse_config("client\nremote 192.0.2.1\n"
                             "static-challenge OTP 1\n")
    assert any("static-challenge" in w for w in info.warnings)


def test_auth_user_pass_file_is_recorded():
    info = ovpn.parse_config("client\nremote 192.0.2.1\n"
                             "auth-user-pass creds.txt\n")
    assert info.auth_user_pass is False
    assert info.auth_user_pass_file == "creds.txt"


def test_encrypted_inline_key_and_askpass_detected():
    enc = ("client\nremote 192.0.2.1\n<key>\n"
           "-----BEGIN ENCRYPTED PRIVATE KEY-----\nPLACEHOLDER\n"
           "-----END ENCRYPTED PRIVATE KEY-----\n</key>\n")
    assert ovpn.parse_config(enc).key_encrypted is True
    assert ovpn.parse_config("client\nremote 192.0.2.1\naskpass\n"
                             ).key_encrypted is True
    plain = ovpn.parse_config("client\nremote 192.0.2.1\n<key>\nX\n</key>\n")
    assert plain.key_encrypted is False


def test_root_scripts_are_flagged():
    quiet = ovpn.parse_config("client\nremote 192.0.2.1\nup /x.sh\n")
    assert quiet.scripts == ["up"] and not quiet.runs_root_commands
    loud = ovpn.parse_config("client\nremote 192.0.2.1\nscript-security 2\n"
                             "up /etc/openvpn/update-resolv-conf\n"
                             "down /etc/openvpn/update-resolv-conf\n")
    assert loud.runs_root_commands
    assert any("as root" in w for w in loud.warnings)
    plug = ovpn.parse_config("client\nremote 192.0.2.1\nplugin /x.so\n")
    assert plug.runs_root_commands          # plugins load regardless


def test_scrv1_encoding():
    out = mg.scrv1("pässword", "123456")
    tag, pw, resp = out.split(":")
    assert tag == "SCRV1"
    assert base64.b64decode(pw).decode("utf-8") == "pässword"
    assert base64.b64decode(resp).decode() == "123456"
    assert mg.static_challenge_password("pw", "99", concat=True) == "pw99"
    assert mg.static_challenge_password("pw", "99").startswith("SCRV1:")


def test_quote_escapes_and_refuses_newlines():
    assert mg.quote('a "b" \\c') == '"a \\"b\\" \\\\c"'
    with pytest.raises(AIQuickVPNError):
        mg.quote("two\nlines")


@pytest.mark.parametrize("body,realm,user,echo,text", [
    ("Need 'Auth' username/password SC:1,Enter OTP", "Auth", True, True,
     "Enter OTP"),
    ("Need 'Auth' username/password SC:0,Code, please", "Auth", True, False,
     "Code, please"),
    ("Need 'Auth' username/password", "Auth", True, None, None),
    ("Need 'Private Key' password", "Private Key", False, None, None),
])
def test_parse_password_need(body, realm, user, echo, text):
    req = mg.parse_password_line(body)
    assert req.kind == "need" and req.realm == realm
    assert req.need_username is user
    if echo is None:
        assert req.static is None
    else:
        assert req.static.echo is echo and req.static.text == text


def test_parse_password_failed_with_crv1():
    u = base64.b64encode(b"alice").decode()
    req = mg.parse_password_line(
        f"Verification Failed: 'Auth' ['CRV1:R,E:Om01u7:{u}:Enter PIN']")
    assert req.kind == "failed" and req.realm == "Auth"
    d = req.dynamic
    assert (d.state_id, d.username, d.text) == ("Om01u7", "alice", "Enter PIN")
    assert d.echo and d.response_required
    assert d.password("4321") == "CRV1::Om01u7::4321"
    assert mg.parse_password_line(
        "Verification Failed: 'Auth'").dynamic is None


def test_parse_state_line():
    assert mg.parse_state_line("1700000000,CONNECTED,SUCCESS,198.51.100.6,,") \
        == ("CONNECTED", "SUCCESS,198.51.100.6,,")
    assert mg.parse_state_line("garbage") == (None, "")


def test_prompt_kinds():
    P = ovpn.CredentialPrompt
    assert P("Auth", True).kind == "auth"
    assert P("Private Key").kind == "passphrase"
    d = mg.DynamicChallenge("R", "s", "u", "t")
    assert P("Auth", True, dynamic=d).kind == "challenge"


def test_remembered_usernames_only():
    appconfig.set_username("office", "alice")
    assert appconfig.get_username("office") == "alice"
    cfg = appconfig.load()
    assert cfg["usernames"] == {"office": "alice"}
    assert "password" not in str(cfg).lower()
    appconfig.set_username("office", None)
    assert appconfig.get_username("office") is None


def test_build_args_unix_management_no_secrets():
    ep = mg.Endpoint(path="/run/user/1000/aiquick-vpn/mgmt.sock")
    args = ovpn.build_connect_args("/p.ovpn", management=ep,
                                   mgmt_client_user="alice",
                                   query_passwords=True, hold=True,
                                   auth_retry="interact")
    i = args.index("--management")
    assert args[i + 1:i + 3] == [ep.path, "unix"]
    assert args[args.index("--management-client-user") + 1] == "alice"
    assert "--management-query-passwords" in args
    assert "--management-hold" in args
    assert args[args.index("--auth-retry") + 1] == "interact"


def test_build_args_tcp_management_uses_password_file():
    ep = mg.Endpoint(port=50123, password="TOKEN-NOT-ON-CMDLINE")
    args = ovpn.build_connect_args("/p.ovpn", management=ep,
                                   mgmt_password_file="/rt/mgmt.pw")
    i = args.index("--management")
    assert args[i + 1:i + 4] == ["127.0.0.1", "50123", "/rt/mgmt.pw"]
    assert "TOKEN-NOT-ON-CMDLINE" not in " ".join(args)
