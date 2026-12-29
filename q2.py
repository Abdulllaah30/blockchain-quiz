"""Q2: transaction admission, linked blocks and limits of integrity checking."""
import copy, hashlib, json

START = {'A': 80, 'B': 20, 'C': 0}
TXS = [('T1', 'A', 'B', 50, 1), ('T2', 'B', 'C', 60, 1), ('T3', 'A', 'C', 40, 2),
       ('T4', 'C', 'A', 35, 1), ('T5', 'A', 'B', 10, 1), ('T6', 'B', 'C', -5, 2),
       ('T7', 'A', 'C', 40, 2)]


def admit(order, title):
    bal, used, accepted = dict(START), set(), []
    print(f'\n{title}')
    for tid, s, r, amt, nonce in order:
        if s not in bal or r not in bal or s == r:
            reason = 'invalid accounts'
        elif type(amt) is not int or amt <= 0:
            reason = 'amount is not a positive integer'
        elif (s, nonce) in used:
            reason = f'nonce {nonce} already used by {s}'
        elif bal[s] < amt:
            reason = f'insufficient funds ({s} has {bal[s]})'
        else:
            reason = 'all checks passed'
            bal[s] -= amt
            bal[r] += amt
            used.add((s, nonce))
            accepted.append({'id': tid, 'from': s, 'to': r, 'amount': amt, 'nonce': nonce})
        decision = 'ACCEPT' if reason == 'all checks passed' else 'REJECT'
        print(f'  {tid} {s}->{r} {amt:>3} n={nonce}: {decision} | {reason} | {bal}')
    return bal, accepted


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def make_block(height, previous, txs):
    block = {'height': height, 'previous_hash': previous, 'transactions': txs}
    block['hash'] = digest(block)
    return block


def validate(chain):
    for i, b in enumerate(chain):
        if b['hash'] != digest({k: v for k, v in b.items() if k != 'hash'}):
            return False, f'block {i} content changed'
        if i and b['previous_hash'] != chain[i-1]['hash']:
            return False, f'block {i} points to wrong previous block'
    return True, 'hash links correct'


def replay(chain):
    bal = dict(START)
    for block in chain[1:]:
        for t in block['transactions']:
            if t['amount'] <= 0 or bal[t['from']] < t['amount']:
                return False, f"{t['id']} overspends: {t['from']} has {bal[t['from']]}, sends {t['amount']}"
            bal[t['from']] -= t['amount']
            bal[t['to']] += t['amount']
    return True, bal


final1, accepted = admit(TXS, 'ORIGINAL ORDER')
final2, _ = admit([TXS[1], TXS[0]] + TXS[2:], 'T2 AND T1 EXCHANGED')
print('\nFinal (original): ', final1)
print('Final (exchanged):', final2)

genesis = make_block(0, '0'*64, [])
b1 = make_block(1, genesis['hash'], [t for t in accepted if t['id'] in ('T1', 'T2', 'T3', 'T4')])
b2 = make_block(2, b1['hash'], [t for t in accepted if t['id'] in ('T5', 'T6', 'T7')])
chain = [genesis, b1, b2]
print('\nCHAIN')
for b in chain:
    print(f"  block {b['height']}: {[t['id'] for t in b['transactions']]}\n    prev={b['previous_hash']}\n    hash={b['hash']}")
print('\nOriginal chain:', validate(chain), '| replay:', replay(chain))

edited = copy.deepcopy(chain)
edited[1]['transactions'][0]['amount'] = 500
print('Edited amount (hashes not recomputed):', validate(edited))

forged = copy.deepcopy(edited)
for i in range(1, len(forged)):
    forged[i] = make_block(i, forged[i-1]['hash'], forged[i]['transactions'])
print('Edited and all hashes recomputed:', validate(forged))
print('Balance replay of that forged chain:', replay(forged))
json.dump({'original': chain, 'edited': edited, 'recomputed': forged}, open('q2_chains.json', 'w'), indent=2)
