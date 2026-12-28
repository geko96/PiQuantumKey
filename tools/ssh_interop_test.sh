#!/bin/sh
# Interoperability test of the SSH key: drives the host simulator through
# pqkey-agent and checks the result with real OpenSSH (>= 10.6) tools:
# the public key, an `ssh-keygen -Y` signature and a login to a local sshd.
#
#     cargo build -p fido-sim -p pqkey-agent
#     tools/ssh_interop_test.sh target/debug/fido-sim target/debug/pqkey-agent
#
# OPENSSH_DIR may point to an OpenSSH build tree to test against it instead of
# the installed tools.
set -eu

SIM=$(realpath "$1")
AGENT=$(realpath "$2")
if [ -n "${OPENSSH_DIR:-}" ]; then
    PATH="$OPENSSH_DIR:$PATH"
fi
SSHD=$(command -v sshd)
KEY_TYPE=ssh-mldsa44-ed25519

ssh -Q key | grep -qx "$KEY_TYPE" || {
    echo "this OpenSSH ($(ssh -V 2>&1)) does not support $KEY_TYPE" >&2
    exit 1
}

T=$(mktemp -d)
AGENT_PID=
SSHD_PID=
cleanup() {
    [ -z "$AGENT_PID" ] || kill "$AGENT_PID" 2>/dev/null || true
    [ -z "$SSHD_PID" ] || kill "$SSHD_PID" 2>/dev/null || true
    rm -rf "$T"
}
trap cleanup EXIT
step() { echo "[ok] $1"; }
pqkey() { "$AGENT" --sim "$SIM" --sim-state "$T/state" "$@"; }

# Key management straight from the command line.
if pqkey public 2>/dev/null; then
    echo "a key exists before it was generated" >&2
    exit 1
fi
pqkey -C test@pqkey generate > "$T/key.pub"
[ "$(pqkey -C test@pqkey public)" = "$(cat "$T/key.pub")" ]
if pqkey generate 2>/dev/null; then
    echo "an existing key was replaced" >&2
    exit 1
fi
ssh-keygen -l -f "$T/key.pub" > "$T/fingerprint"
grep -q "MLDSA44-ED25519" "$T/fingerprint"
step "key generated on the device: $(cat "$T/fingerprint")"

# The agent lists the key.
SSH_AUTH_SOCK="$T/agent.sock"
export SSH_AUTH_SOCK
# Started without the shell function, so that $! is the agent itself.
"$AGENT" --sim "$SIM" --sim-state "$T/state" -C test@pqkey --socket "$SSH_AUTH_SOCK" agent \
    > /dev/null 2> "$T/agent.log" &
AGENT_PID=$!
for _ in $(seq 50); do
    [ -S "$SSH_AUTH_SOCK" ] && break
    sleep 0.1
done
[ "$(ssh-add -L)" = "$(cat "$T/key.pub")" ]
step "ssh-add -L lists the key"

# OpenSSH verifies a signature made by the device.
echo "post-quantum hello" > "$T/message"
ssh-keygen -q -Y sign -f "$T/key.pub" -n pqkey-test "$T/message"
echo "tester $(cat "$T/key.pub")" > "$T/allowed_signers"
ssh-keygen -q -Y verify -f "$T/allowed_signers" -I tester -n pqkey-test \
    -s "$T/message.sig" < "$T/message"
echo "tampered" >> "$T/message"
if ssh-keygen -q -Y verify -f "$T/allowed_signers" -I tester -n pqkey-test \
    -s "$T/message.sig" < "$T/message" 2>/dev/null; then
    echo "a signature over a different message was accepted" >&2
    exit 1
fi
step "ssh-keygen -Y verify accepts the signature (and rejects a tampered message)"

# Log in to a local sshd that only accepts the composite key type.
USER_NAME=$(id -un)
PORT=$((20000 + $$ % 20000))
ssh-keygen -q -t ed25519 -N "" -f "$T/host_key"
cp "$T/key.pub" "$T/authorized_keys"
{
    echo "Port $PORT"
    echo "ListenAddress 127.0.0.1"
    echo "HostKey $T/host_key"
    echo "PidFile $T/sshd.pid"
    echo "AuthorizedKeysFile $T/authorized_keys"
    echo "AuthenticationMethods publickey"
    echo "PubkeyAcceptedAlgorithms $KEY_TYPE"
    echo "StrictModes no"
    echo "PermitRootLogin yes"
    if [ -n "${OPENSSH_DIR:-}" ]; then
        echo "SshdSessionPath $OPENSSH_DIR/sshd-session"
        echo "SshdAuthPath $OPENSSH_DIR/sshd-auth"
    fi
} > "$T/sshd_config"
"$SSHD" -D -e -f "$T/sshd_config" 2> "$T/sshd.log" &
SSHD_PID=$!
login() {
    ssh -F none -p "$PORT" -o BatchMode=yes -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        -o PreferredAuthentications=publickey -o PubkeyAcceptedAlgorithms="$KEY_TYPE" \
        "$@" "$USER_NAME@127.0.0.1" echo logged-in
}
OUT=
for _ in $(seq 30); do
    OUT=$(login -o IdentityAgent="$SSH_AUTH_SOCK" 2> "$T/ssh.log") && break
    sleep 0.2
done
if [ "$OUT" != "logged-in" ]; then
    cat "$T/ssh.log" "$T/sshd.log" "$T/agent.log" >&2
    exit 1
fi
grep -q "Accepted publickey for $USER_NAME .*MLDSA44-ED25519" "$T/sshd.log"
step "sshd accepted the login with $KEY_TYPE"
if login -o IdentityAgent=none 2>/dev/null; then
    echo "sshd accepted a login without the key" >&2
    exit 1
fi
step "sshd refuses the login without the key"

# Without the key the agent has nothing to offer.
kill "$AGENT_PID"; wait "$AGENT_PID" 2>/dev/null || true
AGENT_PID=
pqkey delete 2>/dev/null
"$AGENT" --sim "$SIM" --sim-state "$T/state" --socket "$SSH_AUTH_SOCK" agent \
    > /dev/null 2>> "$T/agent.log" &
AGENT_PID=$!
sleep 0.5
kill -0 "$AGENT_PID"
if ssh-add -L > /dev/null 2>&1; then
    echo "the agent still lists a deleted key" >&2
    exit 1
fi
step "key deleted"
echo "All SSH interoperability checks passed."
