"""Q5: Proof-of-Work runs and tamper claims (Lab 05 header and serialization)."""
import csv, hashlib, json, time


def digest(header, nonce):
    return hashlib.sha256(json.dumps(dict(header, nonce=nonce), sort_keys=True).encode()).hexdigest()


def mine(header, d):
    nonce, start = 0, time.perf_counter()
    while True:
        h = digest(header, nonce)
        if h.startswith('0'*d):
            return nonce, h, nonce + 1, time.perf_counter() - start
        nonce += 1


def head(data, prev='abc123'):
    return {'height': 7, 'previous_hash': prev, 'data': data}


rows, result = [], {}
for d in (2, 3, 4):
    for c in ('C-410', 'C-411', 'C-412'):
        nonce, h, tries, secs = mine(head(f'issue certificate {c}'), d)
        result[(c, d)] = (nonce, h, tries)
        rows.append([d, c, nonce, tries, f'{secs:.4f}', h])
        print(f'd={d} {c} nonce={nonce} attempts={tries} time={secs:.4f}s\n    {h}')
with open('q5_runs.csv', 'w', newline='') as f:
    w = csv.writer(f)
    w.writerow(['difficulty', 'certificate', 'nonce', 'attempts', 'seconds', 'digest'])
    w.writerows(rows)
print('\nMEAN ATTEMPTS')
for d in (2, 3, 4):
    print(f'  difficulty {d}: {sum(r[3] for r in rows if r[0] == d) / 3:.1f} (theory {16**d})')

nonce, stored, _ = result[('C-410', 3)]
print(f'\nTEST WITH ORIGINAL NONCE {nonce}')
for name, header in [('original', head('issue certificate C-410')),
                     ('data changed to C-499', head('issue certificate C-499')),
                     ('previous_hash changed to def456', head('issue certificate C-410', 'def456'))]:
    h = digest(header, nonce)
    print(f'  {name}\n    {h}\n    meets target: {h.startswith("000")} | matches stored: {h == stored}')

n2, h2, _, _ = mine(head('issue certificate C-499'), 3)
print(f'\nChanged block re-mined: nonce={n2}\n  {h2}\n  meets target: True | matches stored: {h2 == stored}')
d3 = [r[3] for r in rows if r[0] == 3]
d4 = [r[3] for r in rows if r[0] == 4]
print(f'\nSmallest d=4 attempts: {min(d4)} | largest d=3 attempts: {max(d3)}')
print('Some d=4 run needed fewer attempts than some d=3 run:', min(d4) < max(d3))
