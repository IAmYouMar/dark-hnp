"""Kaspa/ BIP340 weak-nonce key recovery via Kannan-embedding LLL/BKZ.

Ledger SDK `cx_bn_rng` (CX_RND_TRNG) returns nonces whose low 6 bits are fixed
to 000001; BIP340 negates k when R.y is odd, so the *effective* nonce k' is
 0 or 1 mod 64.  Work on the known part of k'-1:
    u = (s-1) * 64^-1 ,  t = -e * 64^-1      (mod n)
 gives k' - 1 = 64 v with |v| < 2^251, i.e. the HNP  v_i = u_i + t_i*d  with a
 known small right-hand side.  A raw-e/s lattice (no /64) has a residual ~2^262
 and cannot work.  Build the pair-eliminated Kannan basis and scan reduced rows
 whose last coordinate is +/-K; each gives a candidate d that is checked
 against the x-only pubkey (an exact check, stronger than a fork sim).

usage:  python hnp_lll.py sigs.json M BLOCK
  sigs.json = {"pub": hex32, "sigs":[{"e","s","t"}]}   (see extract_pre.py)
  M          = signatures (>=140 for one BKZ loop; >=80 is the floor)
  BLOCK      = BKZ block (40).  Only pre-fix sigs (before 2026-12-11) belong in
               the file; post-update signatures are unbiased.
"""
import sys, json, time, random
sys.path.insert(0, __import__('os').path.dirname(__file__))
import kaspa
from fpylll import IntegerMatrix, LLL, BKZ
N = kaspa.N
G = (kaspa.Gx, kaspa.Gy)


def build(e, s, K, pivot=0):
    m = len(e)
    dim = m + 1
    # k_i = u_i + t_i*d, u=(s-1)/64, t=-e/64
    inv = pow(64, -1, N)
    u = [((x - 1) * inv) % N for x in s]
    t = [(-x * inv) % N for x in e]
    tpinv = pow(t[pivot], -1, N)
    others = [i for i in range(m) if i != pivot]
    A = {i: t[i] * tpinv % N for i in others}
    c = {i: (u[i] - A[i] * u[pivot]) % N for i in others}
    B = IntegerMatrix(dim, dim)
    B[0, pivot] = 1
    for i in others:
        B[0, i] = A[i]
    for r, i in enumerate(others, start=1):
        B[r, i] = N
    for i in others:
        B[dim - 1, i] = c[i]
    B[dim - 1, dim - 1] = K
    return B, u, t


def try_basis(B, u, t, K, pubx, deadline, blk=20):
    LLL.reduction(B, delta=0.99)
    if time.time() < deadline and blk:
        BKZ.reduction(B, BKZ.Param(block_size=blk, max_loops=(1 if len(u)>=140 else 3)))
    m = len(u)
    for row in B:
        if abs(row[m]) != K:
            continue
        for i in range(m):
            for kk in (row[i] % N, (-row[i]) % N):
                if 0 < kk < K:
                    d = ((kk - u[i]) * pow(t[i], -1, N)) % N
                    for cand in (d, (-d) % N):
                        if kaspa.mul(cand, G)[0] == pubx:
                            return cand
    return None


def main():
    mode = sys.argv[1]
    m = int(sys.argv[2])
    blk = int(sys.argv[3])
    if mode == 'synth':
        d = random.randrange(1, N)
        P = kaspa.mul(d, G)
        pubx = P[0]
        e = []; s = []
        for _ in range(m):
            uu = random.randrange(1, 1 << 250)
            k = 64 * uu + random.getrandbits(1)
            ee = random.randrange(1, N)
            e.append(ee); s.append((k + ee * d) % N)
    else:
        D = json.load(open(mode))
        sigs = D['sigs'][:m]
        pubx = int.from_bytes(bytes.fromhex(D['pub']), 'big')
        e = [x['e'] for x in sigs]
        s = [x['s'] for x in sigs]
    if mode != 'synth':
        m = min(m, len(sigs))
    K = 1 << 251
    t0 = time.time()
    deadline = t0 + 1e9
    for pivot in (0, 1, m // 3, m // 2):
        B, u, t = build(e, s, K, pivot)
        d = try_basis(B, u, t, K, pubx, deadline, blk)
        if d is not None:
            ok = mode == 'synth' and d == globals().get('d')
            print('HIT pivot', pivot, 'match', (d == globals().get('d')) if mode == 'synth' else kaspa.mul(d, G)[0] == pubx, 'secs', round(time.time() - t0, 1))
            print('KEY', hex(d))
            return
        print('miss pivot', pivot, round(time.time() - t0, 1), flush=True)
    print('NONE', round(time.time() - t0, 1))


main()
