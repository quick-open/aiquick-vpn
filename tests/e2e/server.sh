#!/bin/bash
# OpenVPN test server for the AIQuick VPN end-to-end run (docker, throwaway
# PKI generated at start; nothing here is a real key).  Users:
#   alice  password s3cret + static challenge code 123456 (SCRV1)
#   bob    password s3cret, then CRV1 dynamic challenge, PIN 4321
#   carol  password pw (profile also carries a key whose passphrase is in
#          /shared/keypass, random per run)
set -euo pipefail
mkdir -p /srv/pki /shared && cd /srv/pki
ec() { openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "$@" 2>/dev/null; }
ec -x509 -keyout ca.key -out ca.crt -days 2 -subj /CN=e2e-ca
ec -keyout server.key -out server.csr -subj /CN=server
printf "extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyAgreement\n" > s.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile s.ext 2>/dev/null
ec -keyout client.key -out client.csr -subj /CN=carol
printf "extendedKeyUsage=clientAuth\n" > c.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 2 -extfile c.ext 2>/dev/null
openssl rand -hex 12 > keypass          # fresh passphrase every run
openssl pkey -in client.key -aes256 -passout file:keypass -out client-enc.key
cp ca.crt client.crt client-enc.key keypass /shared/
chmod 644 /shared/*
cat > /srv/verify.py <<'PY'
#!/usr/bin/env python3
import base64, os, sys
user, pw = (open(sys.argv[1]).read().splitlines() + ["", ""])[:2]
if user == "alice" and pw.startswith("SCRV1:"):
    _, a, b = pw.split(":")
    if base64.b64decode(a) == b"s3cret" and base64.b64decode(b) == b"123456":
        sys.exit(0)
if user == "bob":
    if pw == "CRV1::state42::4321":
        sys.exit(0)
    reason = os.environ.get("auth_failed_reason_file")
    print("verify: bob first step, auth_failed_reason_file=%r" % reason, file=sys.stderr)
    if pw == "s3cret" and reason:
        with open(reason, "w") as fh:
            fh.write("CRV1:R,E:state42:" + base64.b64encode(b"bob").decode() + ":Enter your PIN")
if user == "carol" and pw == "pw":
    sys.exit(0)
sys.exit(1)
PY
chmod 755 /srv/verify.py
cat > /srv/server.conf <<'CONF'
port 1194
proto udp
dev tun
ca /srv/pki/ca.crt
cert /srv/pki/server.crt
key /srv/pki/server.key
dh none
topology subnet
server 198.51.100.0 255.255.255.0
verify-client-cert optional
username-as-common-name
script-security 2
auth-user-pass-verify /srv/verify.py via-file
keepalive 2 10
verb 3
CONF
touch /shared/ready
exec openvpn --config /srv/server.conf
