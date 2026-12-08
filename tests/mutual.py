#!/usr/bin/env python3
"""使用相同的合成对端与协议向量验证固件和模拟器的正式 HID 路径。"""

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

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

VECTOR = json.loads(Path(__file__).with_name("mutual_vectors.json").read_text())
V = {name: bytes.fromhex(value) for name, value in VECTOR.items() if name != "description"}
ESM = ec.derive_private_key(1, ec.SECP256R1())  # Test fixture scalar only
EXEC, BID, TX, CHAL = (V[key] for key in ("executor", "binding_id", "tx", "challenge"))
KEY, TEMP, TEMP_FPR = (V[key] for key in ("esm_public", "temporary_public", "temporary_fingerprint"))
TIME = (1796567200).to_bytes(8, "big")
VERSION = b"\x01"
CREDENTIAL, SOURCE = b"\x01", b"\x02"
CONFIRM_DOMAIN = b"HAVENLON-EPK-BIND-CONFIRM\0"
PIN = b"\x11" * 32
WRONG = b"\x22" * 32
QUERY, BIND, REGISTER, VERIFY, SIGN, IMPORT = (0x17, 0x19, 0x1B, 0x1D, 0x1F, 0x21)


def sha(data):
    return hashlib.sha256(data).digest()


def sign(digest, signer=ESM):
    der = signer.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()), deterministic_signing=True))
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

    def sign_calls(self):
        self.control(10)
        return self.read(1)[0]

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
        fragment_sizes = []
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
            fragment_sizes.append(frame[7])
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
        if command == QUERY:
            sizes = [8] if error is not None else ([52, 52, 14] if fields[0x61] == VERSION else [43])
            assert index == len(sizes) and total == sum(sizes)
            assert fragment_sizes == sizes
            print(f"HID 17/{expected_type:02X} reports={sizes} payload={payload.hex()}")
        if command == REGISTER and error is None:
            assert len(payload) == 110 and index == 3
        if error is not None:
            assert fields == {0xF0: bytes([error]), 0xF1: bytes([command])}, (command, error, fields)
        if command in (IMPORT, VERIFY, SIGN):
            outcome = f"error={fields[0xF0][0]:02X}" if error is not None else "ok"
            print(f"HID {command:02X}/{expected_type:02X} {outcome} payload={total} reports={index}")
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

def version():
    return tlv(0x60, VERSION)


def bind_request(executor=EXEC, tx=TX, challenge=CHAL, bound_at=TIME):
    return version() + tlv(0x62, executor) + tlv(0x68, tx) + tlv(0x69, challenge) + tlv(0x6A, bound_at)


def bind_digest(device):
    pub = device.request(9, tlv(0x31, b"\0\0"))[0x32]
    serial = device.request(3)[0x11]
    legacy = b"HAVENLON-EPK-BINDING\0\x01\x01\x01" + EXEC + serial + pub + TX + CHAL + TIME
    return pub, serial, sha(legacy)


def registration(nonce, digest, key=KEY, binding=BID, wrong=False):
    proof = sign(sha(b"HAVENLON-EPK-MUTUAL-BIND\0\x01" + digest + binding + key + nonce))
    return (version() + tlv(0x64, binding) + tlv(0x65, key) + tlv(0x67, nonce)
            + tlv(0x66, mutate(proof, len(proof) - 1) if wrong else proof))


def import_context(purpose=CREDENTIAL):
    return version() + tlv(0x6B, purpose) + tlv(0x62, EXEC) + tlv(0x64, BID)


def import_prefix(nonce, tx=TX, challenge=CHAL, purpose=CREDENTIAL):
    return VERSION + purpose + EXEC + BID + nonce + tx + challenge


def verify_request(nonce, *, actual_key=TEMP, actual_challenge=CHAL, proof_nonce=None,
                   wrong=False, signer=ESM, purpose=CREDENTIAL, proof_purpose=None):
    prefix = import_prefix(proof_nonce or nonce, purpose=proof_purpose or purpose)
    digest = sha(b"HAVENLON-ESM-IMPORT-KEY\0" + prefix + TEMP)
    proof = sign(digest, signer)
    return (import_context(purpose) + tlv(0x67, nonce) + tlv(0x68, TX) + tlv(0x69, actual_challenge)
            + tlv(0x65, actual_key) + tlv(0x66, mutate(proof) if wrong else proof))


def authorization(nonce, *, tx=TX, challenge=CHAL, fingerprint=TEMP_FPR, purpose=CREDENTIAL,
                  seal_hash=V["envelope_hash"]):
    return (import_context(purpose) + tlv(0x67, nonce) + tlv(0x68, tx) + tlv(0x69, challenge)
            + tlv(0x6D, fingerprint) + tlv(0x6C, seal_hash))


def check_seal_signature(device, nonce, public):
    # PyCryptodome 3.23+, synthetic peer. Seal and open the same C2-B buffer.
    from Crypto.Protocol import HPKE
    from Crypto.PublicKey import ECC
    receiver = ECC.construct(curve="P-256", d=2)
    assert receiver.public_key().export_key(format="raw")[1:] == TEMP
    context = import_prefix(nonce) + TEMP
    info = b"HAVENLON-SECURE-IMPORT\0" + context
    values = [b"Wechatpay", b"v3", b"fixture", b"123", b"A123", b""]
    aad = b"HAVENLON-SECURE-IMPORT-AAD\0" + context
    aad += b"".join(struct.pack(">H", len(value)) + value for value in values)
    body = b"synthetic opaque field"
    sender = HPKE.new(receiver_key=receiver.public_key(), aead_id=HPKE.AEAD.AES256_GCM, info=info)
    seal = TX + sender.enc + sender.seal(body, aad)
    recipient = HPKE.new(receiver_key=receiver, aead_id=HPKE.AEAD.AES256_GCM, info=info, enc=seal[16:81])
    assert recipient.unseal(seal[81:], aad) == body

    def digest(data):
        return sha(b"HAVENLON-EPK-IMPORT-AUTH\0" + import_prefix(nonce) + TEMP_FPR + sha(data))

    req = authorization(nonce, seal_hash=sha(seal))
    result = device.request(SIGN, req)
    assert list(result) == [0x60, 0x42] and result[0x60] == VERSION and len(result[0x42]) == 64
    verify_signature(public, digest(seal), result[0x42])
    for offset in (0, 16, 81, len(seal) - 1):
        try:
            verify_signature(public, digest(mutate(seal, offset)), result[0x42])
        except InvalidSignature:
            continue
        raise AssertionError(f"modified Seal accepted at offset {offset}")
    device.request(SIGN, req, 0x10)
    print("PASS fresh HPKE Seal, independent ECDSA verification, modified Tx/enc/ciphertext/tag rejected")


def status(device, bound=False, error=None, public=None):
    response = device.request(QUERY, version(), error)
    if error is not None:
        return
    expected = {0x60: VERSION, 0x61: bytes([bound])}
    if bound:
        expected.update({0x62: EXEC, 0x63: V["esm_fingerprint"]})
        expected[0x64] = BID
    fingerprint = response[0x6E]
    assert len(fingerprint) == 32
    expected[0x6E] = sha(public) if public is not None else fingerprint
    assert list(response.items()) == list(expected.items())
    return response


def legacy_request(digest):
    return tlv(0x31, b"\0\0") + tlv(0x41, digest.hex().encode())


def begin(device, *, local_only=False):
    response = device.request(BIND, bind_request())
    assert list(response) == ([0x60, 0x67] if local_only else [0x60, 0x67, 0x42])
    return response


def confirmation_context(public, serial):
    # ESM registration_fields 的 205 字节布局。从独立的对端上下文重建。
    return VERSION + EXEC + serial + BID + TX + CHAL + TIME + sha(public) + KEY


def check_receipt(fields, public, serial):
    assert list(fields) == [0x60, 0x61, 0x63, 0x42]
    assert fields[0x60] == fields[0x61] == VERSION
    assert fields[0x63] == sha(KEY)
    signature = fields[0x42]
    assert len(signature) == 64
    context = confirmation_context(public, serial)
    assert len(context) == 205
    verify_signature(public, sha(CONFIRM_DOMAIN + context), signature)
    for offset in (0, 1, 19, 37, 53, 69, 101, 109, 141):
        try:
            verify_signature(public, sha(CONFIRM_DOMAIN + mutate(context, offset)), signature)
        except InvalidSignature:
            continue
        raise AssertionError(f"modified receipt context accepted at offset {offset}")
    return {"bindingContext": context.hex(), "epkRawKey": public.hex(),
            "epkConfirmSignature": signature.hex()}


def first_registration(device, readback_error):
    status(device)
    device.pin(setup=True)
    public, serial, digest = bind_digest(device)
    request = registration(begin(device)[0x67], digest)
    if readback_error:
        count = device.sign_calls()
        device.control(11)
        device.request(REGISTER, request, 0x11)
        assert device.sign_calls() == count
        status(device, bound=True)
        device.request(REGISTER, request, 0x10)
        request = registration(begin(device, local_only=True)[0x67], digest)
    receipt = check_receipt(device.request(REGISTER, request), public, serial)
    status(device, bound=True)
    return receipt


def check_source_import(device, public):
    """以同一套分片报文核对来源和凭证的门禁、签名范围和授权消费。"""
    print("S03-A START")
    source = import_context(SOURCE)

    def start(purpose=SOURCE):
        device.pin()
        return device.request(IMPORT, import_context(purpose))[0x67]

    def verify(nonce, purpose=SOURCE):
        assert device.request(VERIFY, verify_request(nonce, purpose=purpose)) == {
            0x60: VERSION, 0x6D: TEMP_FPR,
        }

    count = device.sign_calls()
    device.control(1)
    device.request(IMPORT, source, 0x0B)
    device.pin()
    device.request(0x09, tlv(0x31, bytes(2)))  # READ_KEY 证明设备仍处于解锁状态。
    device.request(IMPORT, source, 0x0B)
    device.pin()
    failed = device.request(0x11, device.pin_params + tlv(0x54, WRONG))
    assert failed[0x56] == b"\x03"
    device.request(IMPORT, source, 0x0B)
    device.advance(10000)
    print("PASS S03-A no current PIN, already unlocked, wrong PIN revokes old grant")

    for conflict in (source.replace(EXEC, mutate(EXEC), 1),
                     source.replace(BID, mutate(BID), 1)):
        device.pin()
        device.request(IMPORT, conflict, 0x0D)
        device.request(IMPORT, source, 0x0B)
    for invalid in (b"\x00", b"\x03", b"\x11", b"\x13"):
        device.pin()
        device.request(IMPORT, import_context(invalid), 0x07)
        device.request(IMPORT, source, 0x0B)
    nonce = start()
    device.request(VERIFY, verify_request(nonce, purpose=SOURCE, actual_challenge=bytes(32)), 0x07)
    nonce = start()
    verify(nonce)
    device.request(SIGN, authorization(nonce, purpose=SOURCE, challenge=mutate(CHAL)), 0x10)
    device.request(SIGN, authorization(nonce, purpose=SOURCE), 0x10)
    nonce = start()
    verify(nonce)
    device.advance(60000)
    device.request(SIGN, authorization(nonce, purpose=SOURCE), 0x10)
    nonce = start()
    verify(nonce)
    device.request(3)  # 插入其他业务会撤销本笔。
    device.request(SIGN, authorization(nonce, purpose=SOURCE), 0x10)
    print("PASS S03-A binding conflicts, invalid purpose/Challenge, expiry and cancellation")

    for purpose, other in ((CREDENTIAL, SOURCE), (SOURCE, CREDENTIAL)):
        nonce = start(purpose)
        device.request(VERIFY, verify_request(nonce, purpose=other), 0x10)
        device.request(VERIFY, verify_request(nonce, purpose=purpose), 0x10)
        nonce = start(purpose)
        device.request(VERIFY, verify_request(nonce, purpose=purpose, proof_purpose=other), 0x0F)
        nonce = start(purpose)
        verify(nonce, purpose)
        device.request(SIGN, authorization(nonce, purpose=other), 0x10)
        device.request(SIGN, authorization(nonce, purpose=purpose), 0x10)
    assert device.sign_calls() == count
    print("PASS S03-A bidirectional scope substitution and wrong ESM proof, no signature generated")

    for purpose, other in ((CREDENTIAL, SOURCE), (SOURCE, CREDENTIAL)):
        nonce = start(purpose)
        verify(nonce, purpose)
        request = authorization(nonce, purpose=purpose)
        signed = device.request(SIGN, request)
        assert list(signed) == [0x60, 0x42] and signed[0x60] == VERSION and len(signed[0x42]) == 64
        domain = b"HAVENLON-EPK-IMPORT-AUTH\0"
        suffix = TEMP_FPR + V["envelope_hash"]
        verify_signature(public, sha(domain + import_prefix(nonce, purpose=purpose) + suffix), signed[0x42])
        try:
            verify_signature(public, sha(domain + import_prefix(nonce, purpose=other) + suffix), signed[0x42])
        except InvalidSignature:
            pass
        else:
            raise AssertionError("签名在另一导入用途下通过验签")
        device.request(SIGN, request, 0x10)
        device.request(IMPORT, import_context(purpose), 0x0B)
    assert device.sign_calls() == (count + 2) % 256
    print("PASS S03-A signatures verify only in their own purpose, one-shot signing for both")

    nonce = start()
    verify(nonce)
    request = authorization(nonce, purpose=SOURCE)
    device.control(9, 1)
    device.request(SIGN, request, 0x08)
    device.control(9, 0)
    device.request(SIGN, request, 0x10)
    assert device.sign_calls() == (count + 3) % 256
    print("PASS S03-A failed source signing consumes the grant")
    print("S03-A END")


# 两种设备执行同一套报文，检查正常签名及篡改、超时和重放的拒绝结果。
def exercise(device):
    status(device)
    device.request(QUERY, version() * 2, 7)
    device.request(BIND, bind_request(), 0x0C)
    device.request(REGISTER, registration(bytes(32), bytes(32)), 0x0C)
    device.pin(setup=True)
    pub, serial, digest = bind_digest(device)
    device.request(REGISTER, registration(bytes(32), digest), 0x10)
    count = device.sign_calls()
    forged = sha(CONFIRM_DOMAIN + confirmation_context(pub, serial))
    device.request(0x0B, legacy_request(forged), 6)
    assert device.sign_calls() == count
    print("PASS unbound, PIN-unlocked device rejects a caller-supplied confirmation digest")

    response = begin(device)
    verify_signature(pub, digest, response[0x42])
    device.request(REGISTER, registration(response[0x67], digest, key=bytes(64)), 7)
    device.request(REGISTER, registration(begin(device)[0x67], digest, wrong=True), 0x0F)
    nonce = begin(device)[0x67]

    # Interrupt the physical commit or its atomic-file predecessor.
    before = registration(nonce, digest)
    count = device.sign_calls()
    if device.firmware:
        device.control(5, 207)  # complete record body and only half of commit marker
    else:
        (device.directory / ".atomic-write").mkdir()
    device.request(REGISTER, before, 0x11)
    assert device.sign_calls() == count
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
    count = device.sign_calls()
    device.control(9, 1)
    attempt = registration(response[0x67], digest)
    device.request(REGISTER, attempt, 0x08)
    device.control(9, 0)
    assert device.sign_calls() == (count + 1) % 256
    status(device, bound=True)
    device.request(REGISTER, attempt, 0x10)

    # 已发布记录以禁止写入的存储运行两次，模拟签名恢复以及 HDC 未保存成功回执。
    if device.firmware:
        device.control(5, 0)
    else:
        (device.directory / ".atomic-write").mkdir()
    response = begin(device, local_only=True)
    check_receipt(device.request(REGISTER, registration(response[0x67], digest)), pub, serial)
    response = begin(device, local_only=True)
    check_receipt(device.request(REGISTER, registration(response[0x67], digest)), pub, serial)
    if device.firmware:
        device.control(6)
    else:
        (device.directory / ".atomic-write").rmdir()
    print("PASS durable failure signs nothing; post-commit signing failure and discarded response recover without writes")

    device.request(BIND, bind_request(b"0123456789ABCDEFAE"), 0x0D)
    device.request(BIND, bind_request(tx=mutate(TX)), 0x0D)
    device.request(BIND, bind_request(challenge=mutate(CHAL)), 0x0D)
    device.request(BIND, bind_request(bound_at=mutate(TIME, 7)), 0x0D)
    count = device.sign_calls()
    device.request(REGISTER, registration(begin(device, local_only=True)[0x67], digest, binding=mutate(BID)), 0x0D)
    device.request(REGISTER, registration(begin(device, local_only=True)[0x67], digest, key=TEMP), 0x0D)
    assert device.sign_calls() == count
    device.request(0x0B, legacy_request(digest), 6)
    if not device.firmware:
        temp = device.directory / ".atomic-write"
        temp.write_bytes(b"incomplete other commit")
    device.control(3)
    if not device.firmware:
        assert not temp.exists()
    # 重启后分别验证锁定、解锁响应，独立比对持久内容及公钥摘要。
    count = device.sign_calls()
    locked = status(device, bound=True, public=pub)
    if device.firmware:
        device.control(14)
        stored_id = device.read(16)
    else:
        record = device.path.read_bytes()
        assert len(record) == 206 and sha(record[:174]) == record[174:]
        stored_id = record[30:46]
    assert locked[0x64] == stored_id
    device.request(9, tlv(0x31, bytes(2)), 0x0B)
    device.request(IMPORT, import_context(), 0x0B)
    device.control(13, 1)
    status(device, error=8)
    device.control(13, 0)
    if device.firmware:
        device.control(8, 1)
        status(device, error=8)
        device.control(8, 0)
    else:
        slot = device.directory / "slot0.der"
        saved = slot.with_suffix(".saved")
        slot.rename(saved)
        try:
            status(device, error=8)
        finally:
            saved.rename(slot)
    assert status(device, bound=True, public=pub) == locked
    assert count == device.sign_calls()
    device.request(0x0B, legacy_request(digest), 0x0B)
    device.request(REGISTER, registration(response[0x67], digest), 0x0B)
    device.pin()
    assert status(device, bound=True, public=pub) == locked
    device.request(IMPORT, import_context(), 0x0B)
    assert device.request(9, tlv(0x31, bytes(2)))[0x32] == pub
    assert count == device.sign_calls()
    print("PASS locked/unlocked metadata, persisted ID, independent SHA-256, read and hash failures, PIN and signing gates")
    device.request(0x0B, legacy_request(digest), 6)
    device.request(REGISTER, registration(response[0x67], digest), 0x10)
    response = begin(device, local_only=True)
    recovered = check_receipt(device.request(REGISTER, registration(response[0x67], digest)), pub, serial)
    assert bind_digest(device) == (pub, serial, digest)
    print("PASS restart receipt, same Slot 0, context tamper and second binding rejected, SIG_MSG gate")

    # 每次启用和删除均须重新验 PIN。独立重建两端签名原文，检查成功、重放和超时。
    for purpose in (bytes([0x11]), bytes([0x13])):
        target = mutate(TX)
        scope = version() + tlv(0x6b, purpose) + tlv(0x62, EXEC) + tlv(0x64, BID) + tlv(0x6f, target)
        device.request(0x23, scope, 0x0b)
        for fault in ("purpose", "target", "proof", "timeout", "valid"):
            device.pin()
            nonce = device.request(0x23, scope)[0x67]
            ttl = struct.pack(">I", 60000)
            context = VERSION + purpose + EXEC + BID + target + nonce + TX + CHAL + ttl
            proof = sign(sha(b"HAVENLON-ESM-CREDENTIAL-OFFER\0" + context))
            request = scope + tlv(0x67, nonce) + tlv(0x68, TX) + tlv(0x69, CHAL) + tlv(0x70, ttl) + tlv(0x66, proof)
            if fault == "purpose":
                device.request(0x25, request[:7] + bytes([purpose[0] ^ 2]) + request[8:], 0x10)
            elif fault == "target":
                device.request(0x25, mutate(request, len(scope) - 1), 0x10)
            elif fault == "proof":
                device.request(0x25, mutate(request, len(request) - 1), 0x0f)
            elif fault == "timeout":
                device.advance(60000)
                device.request(0x25, request, 0x10)
            else:
                signature = device.request(0x25, request)[0x42]
                verify_signature(pub, sha(b"HAVENLON-EPK-CREDENTIAL-AUTH\0" + context), signature)
            device.request(0x25, request, 0x10)
    print("PASS lifecycle HID fresh PIN, purpose, target, offer, expiry and one-shot signature")

    def get_nonce():
        device.pin()
        return device.request(IMPORT, import_context())[0x67]

    count = device.sign_calls()
    device.request(IMPORT, import_context(), 0x0B)  # still unlocked by the preceding binding operation
    for intervening, data in ((QUERY, version()), (9, tlv(0x31, b"\0\0")), (3, b"")):
        device.pin()
        device.request(intervening, data)
        device.request(IMPORT, import_context(), 0x0B)
    device.pin()
    device.request(IMPORT, import_context()[:-1], 7)
    device.request(IMPORT, import_context(), 0x0B)
    device.pin()
    device.request(IMPORT, import_context().replace(BID, mutate(BID)), 0x0D)
    device.request(IMPORT, import_context(), 0x0B)
    device.pin()
    # An incomplete new PIN Verify already revokes the previous authorization.
    device.proc.stdin.write(next(device.frames(0x11, device.pin_params + tlv(0x54, PIN))))
    device.request(IMPORT, import_context(), 0x0B)
    device.pin()
    device.advance(60000)
    device.request(IMPORT, import_context(), 0x0B)
    nonce = get_nonce()
    device.request(IMPORT, import_context(), 0x0B)
    device.request(VERIFY, verify_request(nonce), 0x10)
    for reset in (1, 3):
        device.pin()
        device.control(reset)
        device.request(IMPORT, import_context(), 0x0B)
    nonce = get_nonce()
    device.request(VERIFY, verify_request(nonce, signer=ec.derive_private_key(3, ec.SECP256R1())), 0x0F)
    device.request(VERIFY, verify_request(nonce), 0x10)
    device.request(IMPORT, import_context(), 0x0B)
    nonce = get_nonce()
    device.request(VERIFY, verify_request(nonce).replace(BID, mutate(BID), 1), 0x0D)
    device.request(VERIFY, verify_request(nonce), 0x10)
    nonce = get_nonce()
    device.request(VERIFY, verify_request(mutate(nonce)), 0x10)
    device.request(VERIFY, verify_request(nonce), 0x10)
    assert device.sign_calls() == count
    print("PASS unlocked/other business, malformed or repeated Begin, binding, PIN expiry, USB/reset, wrong identity/nonce")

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
    device.request(SIGN, authorization(nonce, purpose=b"\x03"), 7)
    device.request(SIGN, authorization(nonce), 0x10)
    if not device.firmware:
        original = device.path.read_bytes()
        changed = mutate(original[:-32], 8)  # nonzero little-endian generation, retain the same peer
        if not any(changed[8:12]):
            changed = mutate(original[:-32], 9)
        for stage in (IMPORT, VERIFY, SIGN):
            device.pin()
            req = import_context()
            if stage != IMPORT:
                nonce = device.request(IMPORT, req)[0x67]
                req = verify_request(nonce)
            if stage == SIGN:
                verified(nonce)
                req = authorization(nonce)
            device.path.write_bytes(changed + sha(changed))
            device.request(stage, req, 0x10)
            device.path.write_bytes(original)
            device.request(IMPORT, import_context(), 0x0B)
        print("PASS replacement binding generation revokes PIN, pending offer and verified transaction")

    nonce = get_nonce()
    verified(nonce)
    device.request(SIGN, authorization(nonce).replace(BID, mutate(BID), 1), 0x0D)
    device.request(SIGN, authorization(nonce), 0x10)
    nonce = get_nonce()
    verified(nonce)
    device.request(SIGN, authorization(nonce, challenge=mutate(CHAL)), 0x10)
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
    assert device.sign_calls() == count
    device.request(SIGN, request, 0x10)  # intervening SIG_MSG revoked the transaction
    nonce = get_nonce()
    verified(nonce)
    count = device.sign_calls()
    check_seal_signature(device, nonce, pub)
    assert device.sign_calls() == (count + 1) % 256
    nonce = get_nonce()
    verified(nonce)
    device.control(9, 1)
    request = authorization(nonce)
    device.request(SIGN, request, 8)
    device.control(9, 0)
    assert device.sign_calls() == (count + 2) % 256
    device.request(SIGN, request, 0x10)
    nonce = get_nonce()
    verified(nonce)
    request = authorization(nonce)
    device.control(12)
    device.request(SIGN, request, 0x10)
    device.now = (device.now + 60000) % (1 << 32)
    assert device.sign_calls() == (count + 3) % 256
    print("PASS backend sees consumed slot; backend error and expiry during signing both discard the authorization")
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
    nonce = get_nonce()
    verified(nonce)
    device.control(3)
    device.request(SIGN, authorization(nonce), 0x0B)
    device.pin()
    device.request(SIGN, authorization(nonce), 0x10)
    nonce = get_nonce()
    verified(nonce)
    bad = device.request(0x11, device.pin_params + tlv(0x54, WRONG))
    assert bad[0x56] == b"\x03"
    device.advance(10000)
    device.pin()
    device.request(SIGN, authorization(nonce), 0x10)
    first = get_nonce()
    verified(first)
    second = get_nonce()
    verified(second)
    device.request(SIGN, authorization(first), 0x10)
    device.request(SIGN, authorization(second), 0x10)
    print("PASS reboot, failed reverify and cross-transaction authorization revoke the old context")

    device.advance((1 << 32) - device.now - 100)
    nonce = get_nonce()
    device.advance(59999)
    verified(nonce)
    device.advance(1)
    device.request(SIGN, authorization(nonce), 0x10)
    print("PASS incomplete request, USB/PIN generation change and 60 s expiry across uint32 rollover")

    check_source_import(device, pub)

    if device.firmware:
        device.control(4)
    else:
        damaged = mutate(device.path.read_bytes(), 30)  # 修改记录内的 ID，保留原摘要。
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
    reset_view = status(device)
    device.request(0x09, tlv(0x31, b"\0\0"), 0x0C)
    device.pin(setup=True)
    new_pub, _, _ = bind_digest(device)
    assert new_pub != pub and reset_view[0x6E] == sha(new_pub) != locked[0x6E]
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
    return recovered


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("transport")
    parser.add_argument("--firmware", action="store_true")
    parser.add_argument("--receipt-out", type=Path)
    args = parser.parse_args()
    for label, key in (("legacy", "epk_public"), ("register", "esm_public"),
                       ("verify", "esm_public"), ("authorization", "epk_public")):
        assert sha(V[label + "_preimage"]) == V[label + "_digest"]
        verify_signature(V[key], V[label + "_digest"], V[label + "_signature"])
    assert sha(CONFIRM_DOMAIN + V["esm_confirm_context"]) == V["esm_confirm_digest"]
    verify_signature(V["esm_confirm_epk_public"], V["esm_confirm_digest"], V["esm_confirm_signature"])
    results = {}
    for name, check in (("normal", lambda d: first_registration(d, False)),
                        ("readback_retry", lambda d: first_registration(d, True)),
                        ("restart_retry", exercise)):
        with tempfile.TemporaryDirectory(prefix="epk-mutual-") as directory:
            device = Device(args.transport, args.firmware, directory)
            try:
                results[name] = check(device)
            finally:
                device.close()
        print(f"PASS {name} receipt independently verifies and rejects modified context")
    if args.receipt_out:
        args.receipt_out.write_text(json.dumps(results, indent=2) + "\n")
    print("PASS fixed vectors and full synthetic HID exchange")


if __name__ == "__main__":
    main()
