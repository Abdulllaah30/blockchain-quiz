"""Q1: two certificate registries, discrepancy report and authoritative status."""
import csv, sqlite3

registrar = [(1, 'Issue C-101', 'Registrar'), (2, 'Issue C-102', 'Registrar'),
             (3, 'Revoke C-101', 'Registrar'), (4, 'Issue C-103', 'Registrar')]
employer = [(1, 'Issue C-101', 'Registrar'), (2, 'Issue C-109', 'Employer'),
            (3, 'Revoke C-101', 'Registrar'), (5, 'Revoke C-102', 'Employer')]


def store(name, rows):
    con = sqlite3.connect(f'{name}.sqlite')
    con.execute('DROP TABLE IF EXISTS events')  # disposable lab database only
    con.execute('CREATE TABLE events (seq INTEGER PRIMARY KEY, event TEXT NOT NULL, authority TEXT NOT NULL)')
    con.executemany('INSERT INTO events VALUES (?,?,?)', rows)
    con.commit()
    saved = con.execute('SELECT seq,event,authority FROM events ORDER BY seq').fetchall()
    con.close()
    with open(f'{name}.csv', 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['seq', 'event', 'authority'])
        w.writerows(saved)
    print(f'{name.upper()} LEDGER')
    for r in saved:
        print('  ', r)
    return {r[0]: r[1:] for r in saved}


reg, emp = store('registrar', registrar), store('employer', employer)

report = []
for seq in sorted(reg.keys() | emp.keys()):
    a, b = reg.get(seq), emp.get(seq)
    if a is None:
        report.append((seq, 'MISSING IN REGISTRAR', '-', b[0]))
    elif b is None:
        report.append((seq, 'MISSING IN EMPLOYER', a[0], '-'))
    else:
        if a[0] != b[0]:
            report.append((seq, 'EVENT CHANGED', a[0], b[0]))
        if a[1] != b[1]:
            report.append((seq, 'AUTHORITY CHANGED', a[1], b[1]))

print('\nDISCREPANCY REPORT (seq, type, registrar, employer)')
for r in report:
    print('  ', r)
with open('discrepancy_report.csv', 'w', newline='', encoding='utf-8') as f:
    w = csv.writer(f)
    w.writerow(['seq', 'type', 'registrar', 'employer'])
    w.writerows(report)

status = {}
for seq in sorted(reg):  # only the registrar is authorised
    action, cert = reg[seq][0].split()
    status[cert] = 'Active (issued)' if action == 'Issue' else 'Revoked'
print('\nAUTHORITATIVE STATUS (registrar ledger only)')
for cert in ('C-101', 'C-102', 'C-103', 'C-109'):
    print(f"   {cert}: {status.get(cert, 'No authoritative record (never issued)')}")
print('Copies identical?', reg == emp)
