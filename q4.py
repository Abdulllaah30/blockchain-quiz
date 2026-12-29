"""Q4: four real UDP peers in a ring on 127.0.0.1."""
import hashlib, json, socket, threading

N = 4


def message(payload, mid=None):
    mid = mid or hashlib.sha256(payload.encode()).hexdigest()
    return json.dumps({'payload': payload, 'id': mid}).encode()


m1_id = hashlib.sha256(b'ISSUE C-301').hexdigest()
INJECTIONS = [('M1', 0, message('ISSUE C-301')), ('M2', 2, message('ISSUE C-301')),
              ('M3', 1, message('ISSUE C-399', m1_id)), ('M4', 3, message('REVOKE C-301')),
              ('M5', 0, b'{not valid json'), ('M6', 2, message('ISSUE C-399'))]


def run(title, blocked=()):
    print(f'\n===== {title} =====')
    socks = []
    for _ in range(N):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(('127.0.0.1', 0))
        s.settimeout(0.1)
        socks.append(s)
    addr = [s.getsockname() for s in socks]
    seen = [set() for _ in range(N)]
    history = [[] for _ in range(N)]
    log = []
    cond, stop, pending = threading.Condition(), threading.Event(), [0]

    def send(sock, peer, data):
        with cond:
            pending[0] += 1
        sock.sendto(data, addr[peer])

    def note(peer, text):
        with cond:
            log.append(f'P{peer}: {text}')

    def handle(i, data):
        try:
            m = json.loads(data.decode())
            payload, mid = m['payload'], m['id']
            good = hashlib.sha256(payload.encode()).hexdigest() == mid
        except (ValueError, KeyError, UnicodeError, AttributeError, TypeError):
            note(i, 'REJECTED invalid JSON')
            return
        if not good:  # validate before the duplicate check
            note(i, f'REJECTED ID mismatch ({payload})')
        elif mid in seen[i]:
            note(i, f'DUPLICATE {payload}')
        else:
            seen[i].add(mid)
            history[i].append(payload)
            note(i, f'ACCEPTED {payload}')
            nxt = (i + 1) % N
            if (i, nxt) in blocked:
                note(i, f'NOT FORWARDED to P{nxt} (link disabled)')
            else:
                note(i, f'FORWARDED {payload} to P{nxt}')
                send(socks[i], nxt, data)

    def listen(i):
        while not stop.is_set():
            try:
                data, _ = socks[i].recvfrom(4096)
            except socket.timeout:
                continue
            handle(i, data)
            with cond:
                pending[0] -= 1
                cond.notify_all()

    threads = [threading.Thread(target=listen, args=(i,), daemon=True) for i in range(N)]
    for t in threads:
        t.start()
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for name, peer, data in INJECTIONS:
        with cond:
            log.append(f'--- {name} injected at P{peer} ---')
        send(sender, peer, data)
        with cond:  # wait until this injection has finished propagating
            assert cond.wait_for(lambda: pending[0] == 0, timeout=5), 'datagram lost, run again'
    stop.set()
    for t in threads:
        t.join(timeout=2)
    for s in socks + [sender]:
        s.close()
    print('\n'.join(log))
    print('\nFINAL RECEIPT SUMMARY')
    for i in range(N):
        mine = [l for l in log if l.startswith(f'P{i}:')]
        count = lambda word: sum(f': {word}' in l for l in mine)
        print(f"  P{i} history={history[i]} accepted={count('ACCEPTED')} duplicate={count('DUPLICATE')} "
              f"rejected={count('REJECTED')} forwarded={count('FORWARDED')}")
    print('Terminated: all listener threads stopped =', not any(t.is_alive() for t in threads))
    open('q4_' + ('blocked' if blocked else 'normal') + '.log', 'w').write('\n'.join(log) + '\n')
    return history


a = run('PART A: full ring')
b = run('PART B: P2 -> P3 disabled', blocked={(2, 3)})
print('\nDIFFERENCES (in full ring but missing when blocked)')
for i in range(N):
    print(f'  P{i}: {[p for p in a[i] if p not in b[i]]}')
