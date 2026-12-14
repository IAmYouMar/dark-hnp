import json, sys, subprocess, hashlib, datetime
sys.path.insert(0, __import__('os').path.dirname(__file__))
import kaspa
N = kaspa.N
TAG = hashlib.sha256(b'BIP0340/challenge').digest()
CUT = datetime.datetime(2026, 12, 11).timestamp() * 1000
addr, out = sys.argv[1], sys.argv[2]
need = int(sys.argv[3]) if len(sys.argv) > 3 else 160
pub = kaspa.decode_address(addr)
px = int.from_bytes(pub, 'big')
P = kaspa.lift_x(px)
sigs = []
seen = set()
off = 0
for page in range(10):
    u = f"https://api.kaspa.org/addresses/{addr}/full-transactions?limit=200&resolve_previous_outpoints=full"
    if off:
        u += f"&offset={off}"
    ok = False
    for _ in range(8):
        try:
            o = subprocess.run(['curl', '-s', '--max-time', '120', u], capture_output=True)
            d = json.loads(o.stdout)
            ok = True
            break
        except Exception:
            import time; time.sleep(3)
    if not ok:
        print('fetch fail', off); break
    if not isinstance(d, list):
        print('err', str(d)[:80]); break
    if not d:
        break
    for t in d:
        if t['block_time'] >= CUT:
            continue
        for idx, inp in enumerate(t.get('inputs') or []):
            if inp.get('previous_outpoint_address') != addr:
                continue
            if not isinstance(inp.get('previous_outpoint_resolved'), dict):
                continue
            ss = inp.get('signature_script') or ''
            if len(ss) != 132 or ss[:2] != '41':
                continue
            r = int(ss[2:66], 16); s = int(ss[66:130], 16)
            h = kaspa.sighash(t, idx)
            e = int.from_bytes(hashlib.sha256(TAG + TAG + r.to_bytes(32, 'big') + pub + h).digest(), 'big') % N
            R = kaspa.add(kaspa.mul(s, (kaspa.Gx, kaspa.Gy)), kaspa.mul((N - e) % N, P))
            if R is None or R[0] != r or R[1] % 2:
                continue
            key = (t['transaction_id'], idx)
            if key in seen:
                continue
            seen.add(key)
            sigs.append({'tx': t['transaction_id'], 'idx': idx, 'e': e, 's': s, 't': t['block_time']})
    off += len(d)
    import time; time.sleep(1)
    print('page', page, 'pre', len(sigs), flush=True)
    if len(sigs) >= need or len(d) < 200:
        break
sigs.sort(key=lambda x: x['t'])
json.dump({'addr': addr, 'pub': pub.hex(), 'sigs': sigs}, open(out, 'w'))
print('WROTE', out, len(sigs))
