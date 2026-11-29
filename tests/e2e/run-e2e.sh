#!/bin/bash
# Real end-to-end test: an OpenVPN server and the AIQuick VPN client library
# in one throwaway container (no docker network needed; the client dials the
# server on 127.0.0.1).  Usage: tests/e2e/run-e2e.sh [image]
# The image needs openvpn, sudo, python3, openssl, iproute2, procps.
set -uo pipefail
IMG="${1:-aqvpn-e2e}"
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
docker run --rm --network none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$SRC:/src:ro" "$IMG" bash -c '
    set -e
    bash /src/tests/e2e/server.sh > /tmp/server.log 2>&1 &
    for _ in $(seq 60); do [ -f /shared/ready ] && break; sleep 0.5; done
    useradd -m tester
    # sudo that execs openvpn directly (no fork), exactly like pkexec: the
    # PID the app holds is a root process it cannot signal
    printf "Defaults !use_pty\nDefaults !pam_session\nDefaults !pam_setcred\nDefaults !log_exit_status\nDefaults !syslog\nDefaults !log_subcmds\n" > /etc/sudoers.d/00exec
    echo "tester ALL=(root) NOPASSWD: /usr/sbin/openvpn, /usr/bin/kill" > /etc/sudoers.d/tester
    chmod 440 /etc/sudoers.d/*
    rc=0
    su tester -c "cd /home/tester && python3 -I /src/tests/e2e/e2e_driver.py" || rc=$?
    echo "--- legacy log ---"; tail -5 /tmp/legacy.log 2>/dev/null || true
    echo "--- server log (auth lines) ---"
    grep -E "verify|AUTH|Peer Connection|SIGTERM|CRV1|authentic" /tmp/server.log | tail -30
    exit $rc'
