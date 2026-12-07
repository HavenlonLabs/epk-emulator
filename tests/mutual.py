#!/usr/bin/env python3
"""Drive the same synthetic peer and acceptance cases against either production HID path."""

import argparse
import binascii
import hashlib
import json
from pathlib import Path
import select
import struct
import subprocess
import tempfile
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

VECTOR = json.loads(Path(__file__).with_name("mutual_vectors.json").read_text())
V = {name: bytes.fromhex(value) for name, value in VECTOR.items() if name != "description"}
ESM = ec.derive_private_key(1, ec.SECP256R1())  # Test fixture scalar only
EXEC, BID, TX, CHAL = (V[key] for key in ("executor", "binding_id", "tx", "challenge"))
KEY, TEMP, TEMP_FPR = (V[key] for key in ("esm_public", "temporary_public", "temporary_fingerprint"))
TIME = (1796567200).to_bytes(8, "big")
VERSION = b"\x01"
PIN = b"\x11" * 32
WRONG = b"\x22" * 32
QUERY, BIND, REGISTER, VERIFY, SIGN, IMPORT = (0x17, 0x19, 0x1B, 0x1D, 0x1F, 0x21)


def sha(data):
    return hashlib.sha256(data).digest()


def sign(digest):
    der = ESM.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_signature(raw_key, digest, signature):
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + raw_key)
    r, s = (int.from_bytes(signature[i:i+32], "big") for i in (0, 32))
    key.verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))


def tlv(tag, value):
    return bytes([tag]) + struct.pack("<H", len(value)) + value


def mutate(data, at=0):
    return data[:at] + bytes([data[at] ^ 1]) + data[at+1:]


def decode(data):
    fields = {}
    while data:
        tag, length = struct.unpack_from("<BH", data)
        assert tag not in fields and len(data) >= 3 + length
        fields[tag], data = data[3:3+length], data[3+length:]
    return fields


class Device:
    def __init__(self, binary, firmware, directory):
        self.firmware = firmware
        self.directory = Path(directory)
        self.path = self.directory / "esm-binding.v1"
        self.seq = self.now = 0
        self.proc = subprocess.Popen([binary, "mutual" if firmware else directory],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)

    def read(self, size):
        deadline = time.monotonic() + 6
        data = b""
        while len(data) < size:
            ready, _, _ = select.select([self.proc.stdout], [], [], max(0, deadline - time.monotonic()))
            assert ready, f"HID response timeout (seq={self.seq})"
            block = self.proc.stdout.read(size - len(data))
            assert block, f"HID responder exited ({self.proc.poll()})"
            data += block
        return data

    def close(self):
        self.proc.stdin.close()
        try:
            assert self.proc.wait(timeout=6) == 0
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            self.proc.stdout.close()

    def control(self, code, value=0):
        self.proc.stdin.write(bytes([255, code]) + struct.pack("<I", value) + bytes(58))
        assert self.read(1) == b"\xff"

    def advance(self, ms):
        self.now = (self.now + ms) % (1 << 32)
        self.control(2, self.now)

    def frames(self, command, data):
        self.seq = self.seq % 255 + 1
        count = max(1, (len(data) + 51) // 52)
        for index in range(count):
            chunk = data[index*52:(index+1)*52]
            flags = (1 if index == 0 else 0) | (2 if index == count - 1 else 0)
            head = bytes([0xA5, 1, command, flags, self.seq, index, count, len(chunk)])
            body = head + chunk.ljust(52, b"\0") + struct.pack("<H", len(data))
            yield body + struct.pack("<H", binascii.crc_hqx(body, 0xFFFF))

    def request(self, command, data=b"", error=None, expected_type=None):
        for frame in self.frames(command, data):
            self.proc.stdin.write(frame)
        total, payload, index = None, b"", 0
        expected_type = expected_type or (0x7F if error is not None else command + 1)
        while True:
            assert self.read(1) == b"\0"
            frame = self.read(64)
            assert frame[:3] == bytes([0xA5, 1, expected_type]), (command, error, frame.hex())
            assert frame[4] == self.seq and frame[5] == index and frame[3] & 8
            assert bool(frame[3] & 16) == (error is not None)
            assert bool(frame[3] & 1) == (index == 0)
            assert binascii.crc_hqx(frame[:62], 0xFFFF) == int.from_bytes(frame[62:], "little")
            frame_total = struct.unpack_from("<H", frame, 60)[0]
            if total is None:
                total = frame_total
            assert total == frame_total
            payload += frame[8:8 + frame[7]]
            index += 1
            if frame[3] & 2:
                assert len(payload) == total and frame[6] == index
                break
        fields = decode(payload)
        if error is not None:
            assert fields == {0xF0: bytes([error]), 0xF1: bytes([command])}, (command, error, fields)
        return fields

    def pin(self, setup=False):
        params = self.request(0x0D)
        self.pin_params = tlv(0x51, params[0x51]) + tlv(0x53, params[0x53])
        if setup:
            self.request(0x0F, self.pin_params + tlv(0x54, PIN))
        assert self.request(0x11, self.pin_params + tlv(0x54, PIN))[0x56] == b"\0"

    def reset_with_wrong_pin(self, error=False):
        for i in range(1, 11):
            request = self.pin_params + tlv(0x54, WRONG)
            if i == 10 and error:
                self.request(0x11, request, error=8, expected_type=0x12)
            else:
                reply = self.request(0x11, request)
                assert reply[0x56] == (b"\3" if i < 10 else b"\4")
                assert reply[0x57] == bytes([i if i < 10 else 0])
            self.advance(10000)

    def ecdsa_output(self, raw_key, digest, output):
        if self.firmware:
            assert output == digest * 2
        else:
            verify_signature(raw_key, digest, output)


def version():
    return tlv(0x60, VERSION)


def bind_request(executor=EXEC):
    return version() + tlv(0x62, executor) + tlv(0x68, TX) + tlv(0x69, CHAL) + tlv(0x6A, TIME)


def bind_digest(device):
    pub = device.request(9, tlv(0x31, b"\0\0"))[0x32]
    serial = device.request(3)[0x11]
    legacy = b"HAVENLON-EPK-BINDING\0\x01\x01\x01" + EXEC + serial + pub + TX + CHAL + TIME
    return pub, sha(legacy)


def registration(nonce, digest, key=KEY, binding=BID, wrong=False):
    proof = sign(sha(b"HAVENLON-EPK-MUTUAL-BIND\0\x01" + digest + binding + key + nonce))
    return (version() + tlv(0x64, binding) + tlv(0x65, key) + tlv(0x67, nonce)
            + tlv(0x66, mutate(proof, len(proof) - 1) if wrong else proof))


def import_context(purpose=VERSION):
    return version() + tlv(0x6B, purpose) + tlv(0x62, EXEC) + tlv(0x64, BID)


def import_prefix(nonce, tx=TX, challenge=CHAL):
    return b"\x01\x01" + EXEC + BID + nonce + tx + challenge


def verify_request(nonce, *, actual_key=TEMP, actual_challenge=CHAL, proof_nonce=None, wrong=False):
    digest = sha(b"HAVENLON-ESM-IMPORT-KEY\0" + import_prefix(proof_nonce or nonce) + TEMP)
    proof = sign(digest)
    return (import_context() + tlv(0x67, nonce) + tlv(0x68, TX) + tlv(0x69, actual_challenge)
            + tlv(0x65, actual_key) + tlv(0x66, mutate(proof) if wrong else proof))


def authorization(nonce, *, tx=TX, challenge=CHAL, fingerprint=TEMP_FPR, purpose=VERSION):
    return (import_context(purpose) + tlv(0x67, nonce) + tlv(0x68, tx) + tlv(0x69, challenge)
            + tlv(0x6D, fingerprint) + tlv(0x6C, V["envelope_hash"]))


def status(device, bound=False, error=None):
    response = device.request(QUERY, version(), error)
    if error is not None:
        return
    expected = {0x60: VERSION, 0x61: bytes([bound])}
    if bound:
        expected.update({0x62: EXEC, 0x63: V["esm_fingerprint"]})
    assert list(response.items()) == list(expected.items())


def legacy_request(digest):
    return tlv(0x31, b"\0\0") + tlv(0x41, digest.hex().encode())


def begin(device, *, local_only=False):
    response = device.request(BIND, bind_request())
    assert list(response) == ([0x60, 0x67] if local_only else [0x60, 0x67, 0x42])
    return response


def exercise(device, enabled):
    status(device)
    device.request(QUERY, version() * 2, 7)
    device.request(BIND, bind_request(), 0x0C)
    device.pin(setup=True)
    pub, digest = bind_digest(device)
    device.ecdsa_output(pub, digest, device.request(0x0B, legacy_request(digest))[0x42])

    response = begin(device)
    device.ecdsa_output(pub, digest, response[0x42])
    device.request(REGISTER, registration(response[0x67], digest, key=bytes(64)), 7)
    device.request(REGISTER, registration(begin(device)[0x67], digest, wrong=True), 0x0F)
    nonce = begin(device)[0x67]

    # Interrupt the physical commit or its atomic-file predecessor.
    before = registration(nonce, digest)
    if device.firmware:
        device.control(5, 207)  # complete record body and only half of commit marker
    else:
        (device.directory / ".atomic-write").mkdir()
    device.request(REGISTER, before, 0x11)
    if device.firmware:
        device.control(6)
        device.control(3)
        status(device, error=0x11)
        device.pin()
        device.request(0x0B, legacy_request(digest), 0x11)
    else:
        (device.directory / ".atomic-write").rmdir()
        status(device)
    response = begin(device, local_only=device.firmware)
    receipt = device.request(REGISTER, registration(response[0x67], digest))
    assert receipt == {0x60: VERSION, 0x61: VERSION, 0x63: V["esm_fingerprint"]}
    status(device, bound=True)
    print("PASS empty query, PIN gate, constrained S02-A proof, invalid point/proof and commit interruption")

    device.request(REGISTER, registration(response[0x67], digest), 0x10)
    response = begin(device, local_only=True)
    same = device.request(REGISTER, registration(response[0x67], digest))
    assert same == receipt
    device.request(BIND, bind_request(b"0123456789ABCDEFAE"), 0x0D)
    device.request(REGISTER, registration(begin(device, local_only=True)[0x67], digest, key=TEMP), 0x0D)
    device.request(0x0B, legacy_request(digest), 6)
    if not device.firmware:
        temp = device.directory / ".atomic-write"
        temp.write_bytes(b"incomplete other commit")
    device.control(3)
    if not device.firmware:
        assert not temp.exists()
    status(device, bound=True)
    device.request(0x0B, legacy_request(digest), 0x0B)
    device.pin()
    device.request(0x0B, legacy_request(digest), 6)
    print("PASS idempotent receipt, second Executor and replacement key rejected, restart and SIG_MSG gate")

    get_nonce = lambda: device.request(IMPORT, import_context())[0x67]
    verified = lambda nonce: device.request(VERIFY, verify_request(nonce))
    nonce = get_nonce()
    device.request(SIGN, authorization(nonce), 0x10)
    device.request(VERIFY, verify_request(get_nonce(), wrong=True), 0x0F)
    device.request(VERIFY, verify_request(get_nonce(), actual_key=bytes(64)), 7)
    device.request(VERIFY, verify_request(get_nonce(), actual_key=KEY), 0x0F)
    device.request(VERIFY, verify_request(get_nonce(), actual_challenge=mutate(CHAL)), 0x0F)
    nonce = get_nonce()
    device.request(VERIFY, verify_request(nonce)[:-1], 7)
    nonce = get_nonce()
    device.request(VERIFY, verify_request(nonce) + version(), 7)
    if device.firmware:
        nonce = get_nonce()
        device.control(7, 1)
        device.request(VERIFY, verify_request(nonce), 8)
        device.control(7, 0)
    reused = get_nonce()
    nonce = get_nonce()
    device.request(VERIFY, verify_request(nonce, proof_nonce=reused), 0x0F)
    print("PASS signed ESM proof, invalid curve point, signature/key/Challenge replacement, nonce replay and strict TLV")

    nonce = get_nonce()
    verified(nonce)
    device.request(SIGN, authorization(nonce, purpose=b"\x02"), 7)
    device.request(SIGN, authorization(nonce), 0x10)
    nonce = get_nonce()
    verified(nonce)
    device.request(SIGN, authorization(nonce, tx=mutate(TX)), 0x10)
    nonce = get_nonce()
    verified(nonce)
    device.request(SIGN, authorization(nonce, fingerprint=sha(KEY)), 0x10)
    nonce = get_nonce()
    assert verified(nonce) == {0x60: VERSION, 0x6D: TEMP_FPR}
    request = authorization(nonce)
    auth_digest = sha(b"HAVENLON-EPK-IMPORT-AUTH\0" + import_prefix(nonce) + TEMP_FPR + V["envelope_hash"])
    device.request(0x0B, legacy_request(auth_digest), 6)
    if enabled:
        device.ecdsa_output(pub, auth_digest, device.request(SIGN, request)[0x42])
    else:
        device.request(SIGN, request, 6)
    device.request(SIGN, request, 0x10)
    device.request(VERIFY, verify_request(nonce), 0x10)
    print("PASS bound key fingerprint, wrong purpose/transaction denied, Slot 0 digest and one-shot consumption")

    nonce = get_nonce()
    verified(nonce)
    start = next(device.frames(SIGN, authorization(nonce)))
    device.proc.stdin.write(start)
    device.request(SIGN, authorization(nonce), 0x10)
    nonce = get_nonce()
    verified(nonce)
    device.control(1)
    device.request(SIGN, authorization(nonce), 0x0B)
    device.pin()
    device.request(SIGN, authorization(nonce), 0x10)
    nonce = get_nonce()
    verified(nonce)
    device.pin()
    device.request(SIGN, authorization(nonce), 0x10)
    device.advance((1 << 32) - device.now - 100)
    nonce = get_nonce()
    verified(nonce)
    device.advance(60000)
    device.request(SIGN, authorization(nonce), 0x10)
    print("PASS incomplete request, USB/PIN generation change and 60 s expiry across uint32 rollover")

    if device.firmware:
        device.control(4)
    else:
        damaged = mutate(device.path.read_bytes())
        device.path.write_bytes(damaged)
    status(device, error=0x11)
    device.request(0x0B, legacy_request(digest), 0x11)
    device.request(BIND, bind_request(), 0x11)
    if device.firmware:
        device.control(8, 1)
    device.reset_with_wrong_pin(error=device.firmware)
    if device.firmware:
        status(device, error=0x11)
        device.request(0x0B, legacy_request(digest), 0x11)
        device.control(8, 0)
    device.control(3)
    status(device)
    device.request(0x09, tlv(0x31, b"\0\0"), 0x0C)
    device.pin(setup=True)
    new_pub, _ = bind_digest(device)
    assert new_pub != pub
    print("PASS corrupt record rejects authorization, PIN threshold reset and old trust removed")

    if not device.firmware:
        # Simulate a crash after durable reset publication and before PIN/key changes.
        pending = b"ESMB\x01\x02" + bytes(168)
        device.path.write_bytes(pending + sha(pending))
        status(device, error=0x11)
        device.request(0x0B, legacy_request(digest), 0x11)
        device.control(3)
        status(device)
        device.request(0x09, tlv(0x31, b"\0\0"), 0x0C)
        device.pin(setup=True)
        assert bind_digest(device)[0] != new_pub
        print("PASS process recovery after atomic RESETTING publish closes old Slot 0 use")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("transport")
    parser.add_argument("--firmware", action="store_true")
    parser.add_argument("--enabled", action="store_true")
    args = parser.parse_args()
    for label, key in (("legacy", "epk_public"), ("register", "esm_public"),
                       ("verify", "esm_public"), ("authorization", "epk_public")):
        assert sha(V[label + "_preimage"]) == V[label + "_digest"]
        verify_signature(V[key], V[label + "_digest"], V[label + "_signature"])
    with tempfile.TemporaryDirectory(prefix="epk-mutual-") as directory:
        device = Device(args.transport, args.firmware, directory)
        try:
            exercise(device, args.enabled)
        finally:
            device.close()
    print("PASS fixed vectors and full synthetic HID exchange")


if __name__ == "__main__":
    main()
