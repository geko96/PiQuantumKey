#!/usr/bin/env python3
"""Interoperability test: drives the authenticator core (running in the host
simulator `fido-sim`) with python-fido2 as an independent FIDO2 client and
relying party, and checks the ML-DSA signatures with OpenSSL (>= 3.5).

    cargo build -p fido-sim
    python3 tools/interop_test.py target/debug/fido-sim
"""
import os
import struct
import subprocess
import sys
import tempfile

from fido2 import cbor
from fido2.attestation import PackedAttestation
from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2 import ClientPin, CredentialManagement, Ctap2, PinProtocolV1, PinProtocolV2
from fido2.hid import CAPABILITY, CTAPHID
from fido2.server import Fido2Server
from fido2.utils import sha256
from fido2.webauthn import (PublicKeyCredentialRpEntity,
                            PublicKeyCredentialUserEntity)

PIN = "123456"
RP_ID = "example.com"
BROADCAST = 0xFFFFFFFF
ML_DSA = {-48: ("ML-DSA-44", 17, 1312, 2420),
          -49: ("ML-DSA-65", 18, 1952, 3309),
          -50: ("ML-DSA-87", 19, 2592, 4627)}


class SimDevice(CtapDevice):
    """CTAPHID over the stdin/stdout of the simulator process."""

    def __init__(self, binary):
        self.proc = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        nonce = os.urandom(8)
        self.cid = BROADCAST
        resp = self.call(CTAPHID.INIT, nonce)
        assert resp[:8] == nonce and len(resp) == 17
        self.cid, = struct.unpack(">I", resp[8:12])
        self._capabilities = CAPABILITY(resp[16])

    @property
    def capabilities(self):
        return self._capabilities

    def call(self, cmd, data=b"", event=None, on_keepalive=None):
        packet = struct.pack(">IBH", self.cid, 0x80 | cmd, len(data)) + data[:57]
        rest, seq = data[57:], 0
        self.proc.stdin.write(packet.ljust(64, b"\0"))
        while rest:
            self.proc.stdin.write((struct.pack(">IB", self.cid, seq) + rest[:59]).ljust(64, b"\0"))
            rest, seq = rest[59:], seq + 1
        self.proc.stdin.flush()

        while True:
            pkt = self.proc.stdout.read(64)
            assert len(pkt) == 64, "simulator died"
            cid, rcmd, size = struct.unpack(">IBH", pkt[:7])
            assert cid == self.cid
            if rcmd == 0x80 | CTAPHID.KEEPALIVE:
                continue
            break
        out, seq = pkt[7:7 + size], 0
        while len(out) < size:
            pkt = self.proc.stdout.read(64)
            cid, rseq = struct.unpack(">IB", pkt[:5])
            assert cid == self.cid and rseq == seq
            out, seq = out + pkt[5:5 + size - len(out)], seq + 1
        if rcmd == 0x80 | CTAPHID.ERROR:
            raise CtapError(out[0])
        assert rcmd == 0x80 | cmd
        return out

    def close(self):
        self.proc.stdin.close()
        self.proc.wait()

    @classmethod
    def list_devices(cls):
        return []


class Interaction(UserInteraction):
    def prompt_up(self):
        pass

    def request_pin(self, permissions, rp_id):
        return PIN

    def request_uv(self, permissions, rp_id):
        return True


def step(name):
    print(f"[ok] {name}")


def openssl_verify_mldsa(alg, public_key, message, signature):
    """Verifies a pure ML-DSA signature (empty context) with the OpenSSL CLI."""
    _, oid_last, _, _ = ML_DSA[alg]

    def tlv(tag, body):
        n = len(body)
        head = bytes([n]) if n < 0x80 else bytes([0x82, n >> 8, n & 0xFF])
        return bytes([tag]) + head + body

    oid = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oid_last])
    spki = tlv(0x30, tlv(0x30, tlv(0x06, oid)) + tlv(0x03, b"\0" + public_key))
    with tempfile.TemporaryDirectory() as d:
        paths = {n: os.path.join(d, n) for n in ("pk.der", "msg", "sig")}
        for name, content in (("pk.der", spki), ("msg", message), ("sig", signature)):
            with open(paths[name], "wb") as f:
                f.write(content)
        r = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
             "-inkey", paths["pk.der"], "-rawin", "-in", paths["msg"], "-sigfile", paths["sig"]],
            capture_output=True, text=True)
        return r.returncode == 0 and "Success" in r.stdout


def main():
    dev = SimDevice(sys.argv[1])
    assert dev.capabilities & CAPABILITY.CBOR
    ctap2 = Ctap2(dev)
    info = ctap2.info
    algs = [a["alg"] for a in info.algorithms]
    assert algs == [-49, -48, -50, -7], algs
    assert info.options["clientPin"] is False
    step(f"getInfo: versions={info.versions} algorithms={algs} maxMsgSize={info.max_msg_size}")

    # PIN with both protocols
    ClientPin(ctap2, PinProtocolV2()).set_pin(PIN)
    assert ctap2.get_info().options["clientPin"] is True
    for proto in (PinProtocolV1(), PinProtocolV2()):
        cp = ClientPin(ctap2, proto)
        assert cp.get_pin_retries()[0] == 8
        token = cp.get_pin_token(PIN, ClientPin.PERMISSION.GET_ASSERTION, RP_ID)
        assert len(token) == 32
        try:
            cp.get_pin_token("wrong-pin", ClientPin.PERMISSION.GET_ASSERTION, RP_ID)
            raise AssertionError("wrong PIN accepted")
        except CtapError as e:
            assert e.code == CtapError.ERR.PIN_INVALID, e
        assert cp.get_pin_retries()[0] == 7
        cp.get_pin_token(PIN, ClientPin.PERMISSION.GET_ASSERTION, RP_ID)
        assert cp.get_pin_retries()[0] == 8
    ClientPin(ctap2, PinProtocolV1()).change_pin(PIN, "654321")
    ClientPin(ctap2, PinProtocolV2()).change_pin("654321", PIN)
    step("clientPIN: set, change, tokens and retry counter with protocols 1 and 2")

    # Full WebAuthn ceremony (ES256) against python-fido2's server
    client = Fido2Client(dev, DefaultClientDataCollector(f"https://{RP_ID}"), Interaction())
    server = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name="Example"), attestation="direct")
    user = PublicKeyCredentialUserEntity(id=b"user-es256", name="alice", display_name="Alice")
    options, state = server.register_begin(
        user, resident_key_requirement="required", user_verification="required")
    # python-fido2 does not know ML-DSA: offer ES256 only for this ceremony.
    result = client.make_credential(options["publicKey"])
    auth_data = server.register_complete(state, result)
    assert auth_data.is_user_verified() and auth_data.is_user_present()
    att = result.response.attestation_object
    assert att.fmt == "packed"
    PackedAttestation().verify(att.att_stmt, att.auth_data, sha256(result.response.client_data))
    credential = auth_data.credential_data
    step("WebAuthn registration (ES256): relying party accepted it, packed attestation "
         "and certificate requirements verified")

    options, state = server.authenticate_begin(user_verification="required")
    assertion = client.get_assertion(options["publicKey"]).get_response(0)
    server.authenticate_complete(state, [credential], assertion)
    assert assertion.response.user_handle == b"user-es256"
    step("WebAuthn authentication (discoverable credential, UV): relying party accepted it")

    # Post-quantum credentials
    cp = ClientPin(ctap2)
    for alg, (name, _, pk_len, sig_len) in ML_DSA.items():
        cdh = os.urandom(32)
        token = cp.get_pin_token(PIN, ClientPin.PERMISSION.MAKE_CREDENTIAL
                                 | ClientPin.PERMISSION.GET_ASSERTION, RP_ID)
        att = ctap2.make_credential(
            cdh, {"id": RP_ID, "name": "Example"},
            {"id": name.encode(), "name": name},
            [{"type": "public-key", "alg": alg}],
            options={"rk": True},
            pin_uv_param=cp.protocol.authenticate(token, cdh),
            pin_uv_protocol=cp.protocol.VERSION)
        PackedAttestation().verify(att.att_stmt, att.auth_data, cdh)
        cred = att.auth_data.credential_data
        key = dict(cred.public_key)
        assert key[1] == 7 and key[3] == alg and len(key[-1]) == pk_len, key.keys()

        cdh = os.urandom(32)
        assertion = ctap2.get_assertion(
            RP_ID, cdh, allow_list=[{"type": "public-key", "id": cred.credential_id}],
            pin_uv_param=cp.protocol.authenticate(token, cdh),
            pin_uv_protocol=cp.protocol.VERSION)
        assert len(assertion.signature) == sig_len
        message = bytes(assertion.auth_data) + cdh
        assert openssl_verify_mldsa(alg, key[-1], message, assertion.signature)
        tampered = bytearray(message)
        tampered[-1] ^= 1
        assert not openssl_verify_mldsa(alg, key[-1], bytes(tampered), assertion.signature)
        step(f"{name}: registered (COSE AKP key, {pk_len} byte public key) and assertion "
             f"signature ({sig_len} bytes) verified by OpenSSL")

    # Credential management
    token = cp.get_pin_token(PIN, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    cm = CredentialManagement(ctap2, cp.protocol, token)
    meta = cm.get_metadata()
    assert meta[CredentialManagement.RESULT.EXISTING_CRED_COUNT] == 4
    rps = cm.enumerate_rps()
    assert [r[CredentialManagement.RESULT.RP]["id"] for r in rps] == [RP_ID]
    creds = cm.enumerate_creds(rps[0][CredentialManagement.RESULT.RP_ID_HASH])
    assert len(creds) == 4
    cm.delete_cred(creds[0][CredentialManagement.RESULT.CREDENTIAL_ID])
    assert cm.get_metadata()[CredentialManagement.RESULT.EXISTING_CRED_COUNT] == 3
    step("credential management: metadata, RP and credential enumeration, deletion")

    dev.close()
    print("all checks passed")


if __name__ == "__main__":
    main()
