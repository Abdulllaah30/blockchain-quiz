"""Q3: byte-level hashing and four-leaf Merkle trees (Lab 03 conventions)."""
import hashlib, subprocess
from pathlib import Path

H = lambda b: hashlib.sha256(b).hexdigest()

Path('export_A.txt').write_bytes(b'issue C-202')
Path('export_B.txt').write_bytes(b'issue C-202\n')
digests = []
for name in ('export_A.txt', 'export_B.txt'):
    data = Path(name).read_bytes()
    py = H(data)
    linux = subprocess.run(['sha256sum', name], capture_output=True, text=True, check=True).stdout.split()[0]
    digests.append(py)
    print(f'{name}: {len(data)} bytes {data!r}\n  Python   : {py}\n  sha256sum: {linux}\n  match: {py == linux}')
bits = bin(int(digests[0], 16) ^ int(digests[1], 16)).count('1')
print(f'Differing digest bits: {bits} of 256')


def tree(title, events):
    leaves = [H(e.encode()) for e in events]
    parents = [H(bytes.fromhex(leaves[i]) + bytes.fromhex(leaves[i+1])) for i in (0, 2)]
    root = H(bytes.fromhex(parents[0]) + bytes.fromhex(parents[1]))
    print(f'\n{title}')
    for i, (e, h) in enumerate(zip(events, leaves)):
        print(f'  H{i}   {h}  <- {e}')
    print(f'  H01  {parents[0]}\n  H23  {parents[1]}\n  ROOT {root}')
    return root


base = ['issue C-201', 'issue C-202', 'revoke C-201', 'issue C-203']
r1 = tree('ORIGINAL', base)
r2 = tree('SECOND AND THIRD EXCHANGED', [base[0], base[2], base[1], base[3]])
r3 = tree('FOURTH EVENT REPLACED', base[:3] + ['issue C-209'])
print('\nAll three roots different?', len({r1, r2, r3}) == 3)
print('Root recomputed by anyone, with no key, matches?', tree('OUTSIDER RECOMPUTES', list(base)) == r1)
