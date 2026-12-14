import subprocess, json, sys, os, datetime, hashlib, concurrent.futures
CUT = datetime.datetime(2026, 11, 12).timestamp()
addrs = [l.strip() for l in open('slice.txt') if l.strip()]
os.makedirs('hits', exist_ok=True); os.makedirs('logs', exist_ok=True)

def work(a):
    tag = hashlib.sha1(a.encode()).hexdigest()[:12]
    j = f'/tmp/{tag}.json'; log = f'logs/{tag}.solve.log'
    try:
        subprocess.run(['python', 'btc_extract.py', a, j, '180'], timeout=3000,
                       stdout=open(f'logs/{tag}.ex.log', 'w'), stderr=subprocess.STDOUT)
        D = json.load(open(j))
    except Exception as e:
        return tag, 'extract fail', a
    pre = [s for s in D['sigs'] if s['t'] and s['t'] < CUT]
    if len(pre) < 110:
        return tag, f'few {len(pre)}', a
    json.dump({'addr': D['addr'], 'pub': D['pub'], 'sigs': pre}, open(j + '.pre', 'w'))
    subprocess.run(['python', 'fast_hnp.py', j + '.pre', str(min(len(pre), 180)), '40'],
                   timeout=5400, stdout=open(log, 'w'), stderr=subprocess.STDOUT)
    out = open(log).read()
    if 'HIT' in out:
        key = out.split('KEY')[1].split()[0]
        open(f'hits/{a}.txt', 'w').write(key + '\n')
        return tag, 'HIT', a
    return tag, (out.splitlines()[-1] if out else 'empty'), a

with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
    for tag, res, a in ex.map(work, addrs):
        print(tag, res, a, flush=True)
