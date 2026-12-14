import json, sys, subprocess, hashlib, time, datetime
sys.path.insert(0, '/Users/umar/Projects/dark/recon/ledger')
import kaspa
import bech32
N = kaspa.N
CUT = int(datetime.datetime(2026, 11, 12).timestamp())
TAG = lambda t: hashlib.sha256(t.encode()).digest()
TAP = TAG('TapSighash')


def th(tag, data):
    t = TAG(tag)
    return hashlib.sha256(t + t + data).digest()


def cs(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b'\xfd' + n.to_bytes(2, 'little')
    return b'\xfe' + n.to_bytes(4, 'little')


CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def _pm(v):
    c = 1
    for d in v:
        b = c >> 25
        c = ((c & 0x1ffffff) << 5) ^ d
        for i, g in enumerate((0x3b6a57b2,0x26508e6d,0x1ea119fa,0x3d4233dd,0x2a1462b3)):
            c ^= g if (b >> i) & 1 else 0
    return c
def dec_addr(a):
    pos = a.rfind('1'); hrp = a[:pos]; dat = a[pos+1:]
    vals = [CH.index(c) for c in dat]
    exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    assert _pm(exp + vals) == 0x2bc830a3
    vals = vals[:-6]
    assert vals[0] == 1
    acc = bits = 0; out = bytearray()
    for v in vals[1:]:
        acc = (acc << 5) | v; bits += 5
        while bits >= 8:
            bits -= 8; out.append((acc >> bits) & 0xff)
    assert len(out) == 32
    return bytes(out)


def api(path):
    for _ in range(12):
        code = '000'
        try:
            o = subprocess.run(['curl', '-s', '--max-time', '60', '-w', '\n%{http_code}', 'https://blockstream.info/api' + path], capture_output=True)
            body, _, c = o.stdout.rpartition(b'\n')
            code = c.decode().strip()
            if code == '200' and body:
                return json.loads(body)
        except Exception:
            pass
        if code in ('429', '403', '000'):
            if hop: hop.hop()
        time.sleep(2)
    return None


def sighash(tx, idx, ht=0):
    ins = tx['vin']
    outs = tx['vout']
    prev = b''.join(bytes.fromhex(i['txid'])[::-1] + int(i['vout']).to_bytes(4, 'little') for i in ins)
    amts = b''.join(int(i['prevout']['value']).to_bytes(8, 'little') for i in ins)
    spks = b''.join(cs(len(bytes.fromhex(i['prevout']['scriptpubkey']))) + bytes.fromhex(i['prevout']['scriptpubkey']) for i in ins)
    seqs = b''.join(int(i['sequence']).to_bytes(4, 'little') for i in ins)
    outs_b = b''.join(int(o['value']).to_bytes(8, 'little') + cs(len(bytes.fromhex(o['scriptpubkey']))) + bytes.fromhex(o['scriptpubkey']) for o in outs)
    import hashlib as _h
    sh = lambda d: _h.sha256(d).digest()
    msg = (b'\x00' + bytes([ht]) + int(tx['version']).to_bytes(4, 'little') + int(tx['locktime']).to_bytes(4, 'little')
           + sh(prev) + sh(amts) + sh(spks) + sh(seqs)
           + sh(outs_b) + b'\x00' + idx.to_bytes(4, 'little'))
    return hashlib.sha256(TAP + TAP + msg).digest()


def main():
    addr, out = sys.argv[1], sys.argv[2]
    need = int(sys.argv[3]) if len(sys.argv) > 3 else 160
    pub = dec_addr(addr)
    px = int.from_bytes(pub, 'big')
    P = kaspa.lift_x(px)
    seen = set()
    sigs = []
    path = f'/address/{addr}/txs'
    for page in range(120):
        d = api(path)
        if not isinstance(d, list):
            print('fetch fail', path); break
        if not d:
            break
        for t in d:
            bt = t['status'].get('block_time', 0)
            for idx, vin in enumerate(t['vin']):
                pv = vin.get('prevout') or {}
                if pv.get('scriptpubkey_address') != addr:
                    continue
                w = vin.get('witness') or []
                if not w:
                    continue
                annex = len(w) > 1 and w[-1] and w[-1][0] == 0x50
                raw = bytes.fromhex(w[0])
                if len(raw) not in (64, 65):
                    continue
                r = int.from_bytes(raw[:32], 'big')
                s = int.from_bytes(raw[32:64], 'big')
                ht = raw[64] if len(raw) == 65 else 0
                sh = sighash(t, idx, ht)
                e = int.from_bytes(hashlib.sha256(TAG('BIP0340/challenge') * 2 + r.to_bytes(32, 'big') + pub + sh).digest(), 'big') % N
                R = kaspa.add(kaspa.mul(s, (kaspa.Gx, kaspa.Gy)), kaspa.mul((N - e) % N, P))
                if R is None or R[0] != r or R[1] % 2:
                    continue
                key = (t['txid'], idx)
                if key in seen:
                    continue
                seen.add(key)
                sigs.append({'tx': t['txid'], 'idx': idx, 'e': e, 's': s, 't': bt})
        last = d[-1]['txid']
        path = f'/address/{addr}/txs/chain/{last}'
        pre = sum(1 for x in sigs if x['t'] and x['t'] < CUT)
        print('page', page, 'pre', pre, flush=True)
        if pre >= need:
            break
    sigs.sort(key=lambda x: x['t'])
    json.dump({'addr': addr, 'pub': pub.hex(), 'sigs': sigs}, open(out, 'w'))
    print('WROTE', len(sigs), 'pre', sum(1 for x in sigs if x['t'] and x['t'] < CUT))


if __name__ == "__main__":
    main()
