"""Kaspa bech32m address + sighash + BIP340 verify helpers (offline)."""
import hashlib

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GEN = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
P = 2**256 - 2**32 - 977
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def kaspa_polymod(values):
    c = 1
    for d in values:
        c0 = c >> 35
        c = ((c & 0x07FFFFFFFF) << 5) ^ d
        if c0 & 1: c ^= 0x98F2BC8E61
        if c0 & 2: c ^= 0x79B76D99E2
        if c0 & 4: c ^= 0xF33E5FB3C4
        if c0 & 8: c ^= 0xAE2EABE2A8
        if c0 & 16: c ^= 0x1E4F43E470
    return c ^ 1


def conv5to8(data):
    acc = 0
    bits = 0
    out = bytearray()
    for v in data:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    return bytes(out)


def decode_address(addr):
    hrp, data = addr.split(":")
    vals = [CHARSET.index(c) for c in data]
    payload, chk = vals[:-8], vals[-8:]
    prefix = [ord(c) & 31 for c in hrp]
    want = int.from_bytes(bytes([0, 0, 0]) + conv5to8(chk), "big")
    assert kaspa_polymod(prefix + [0] + payload + [0] * 8) == want, "bad checksum"
    raw = conv5to8(payload)
    assert len(raw) == 33 and raw[0] == 0, ("unsupported address", len(raw), raw[:2])
    return raw[1:]


# ---- secp256k1 affine helpers ----
def inv(a, m=P):
    return pow(a, m - 2, m)


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = 3 * x1 * x1 * inv(2 * y1) % P
    else:
        lam = (y2 - y1) * inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = add(r, pt)
        pt = add(pt, pt)
        k >>= 1
    return r


def lift_x(x):
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if pow(y, 2, P) != c:
        return None
    return (x, y if y % 2 == 0 else P - y)


def tagged_hash(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def bip340_verify(pub, r, s, msg):
    if not (1 <= r < P and 1 <= s < N):
        return False
    pt = lift_x(int.from_bytes(pub, "big"))
    if pt is None:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", r.to_bytes(32, "big") + pub + msg), "big") % N
    R = add(mul(s, (Gx, Gy)), mul(N - e, pt))
    return R is not None and R[0] == r and R[1] % 2 == 0


# ---- sighash ----
def _b2():
    return hashlib.blake2b(key=b"TransactionSigningHash", digest_size=32)


def _h(data):
    h = _b2()
    h.update(data)
    return h.digest()


def _var_bytes(b):
    return len(b).to_bytes(8, "little") + b


def _spk(script_hex):
    b = bytes.fromhex(script_hex)
    return (0).to_bytes(2, "little") + _var_bytes(b)


def sighash(tx, idx):
    """Compute SIG_HASH_ALL schnorr sighash for input idx (tx version must be 0)."""
    assert tx["version"] == 0
    ins = tx["inputs"]
    prev = b"".join(
        bytes.fromhex(i["previous_outpoint_hash"]) + int(i["previous_outpoint_index"]).to_bytes(4, "little")
        for i in ins
    )
    seqs = b"".join(int(i.get("sequence") or 0).to_bytes(8, "little") for i in ins)
    sigops = bytes(int(i["sig_op_count"]) for i in ins)
    outs = b""
    for o in tx["outputs"]:
        outs += int(o["amount"]).to_bytes(8, "little") + _spk(o["script_public_key"])
    payload = tx.get("payload") or ""
    pb = bytes.fromhex(payload) if payload else b""
    native = not any(bytes.fromhex(tx["subnetwork_id"]))
    ph = b"\x00" * 32 if (native and not pb) else _h(_var_bytes(pb))

    inp = ins[idx]
    res = inp["previous_outpoint_resolved"]
    h = _b2()
    h.update(int(tx["version"]).to_bytes(2, "little"))
    h.update(_h(prev))
    h.update(_h(seqs))
    h.update(_h(sigops))
    h.update(bytes.fromhex(inp["previous_outpoint_hash"]) + int(inp["previous_outpoint_index"]).to_bytes(4, "little"))
    h.update(_spk(res["script_public_key"]))
    h.update(int(res["amount"]).to_bytes(8, "little"))
    h.update(int(inp.get("sequence") or 0).to_bytes(8, "little"))
    h.update(bytes([int(inp["sig_op_count"])]))
    h.update(_h(outs))
    h.update(int(tx.get("lock_time") or 0).to_bytes(8, "little"))
    h.update(bytes.fromhex(tx["subnetwork_id"]))  # 20-byte subnet id
    h.update(int(tx.get("gas") or 0).to_bytes(8, "little"))
    h.update(ph)
    h.update(b"\x01")  # SIG_HASH_ALL
    return h.digest()
