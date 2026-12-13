from hashlib import sha256
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parent
project, work = (Path(arg).resolve() for arg in sys.argv[1:])
expected = (root / 'expected.txt').read_text().splitlines()
for line in (root / 'vectors.txt').read_text().splitlines() + expected:
    if line.startswith(('MATCH ', 'PASS\t')):
        continue
    digest, name = line.split()
    folder = project / 'target' if name.startswith('slh-') else work / 'wire'
    if sha256((folder / name).read_bytes()).hexdigest() != digest:
        raise ValueError(name)
views = (work / 'views.tsv').read_bytes()
if sha256(views).hexdigest() != 'c770c468c0caf43c9c9d6cd92eb901ac5121b34a73a6190199469299a607c835':
    raise ValueError('views.tsv')
rows = views.decode('ascii').splitlines()
matches = []
for row in rows:
    fields = row.split('\t')
    name = fields[8]
    program = bytes.fromhex(fields[12])
    if program != (work / 'wire' / (name + '.ast')).read_bytes():
        raise ValueError(name)
    matches.append(f'MATCH {name} {fields[1]} {sha256(program).hexdigest()}')
if matches != [line for line in expected if line.startswith('MATCH ')]:
    raise ValueError('entry order or program')
if len({path.read_bytes() for path in (work / 'wire').glob('*.box')}) != 19:
    raise ValueError('unique boxes')
for position, wrong, reason in [(0,'3','allow'), (12,'1','DLog')]:
    changed = rows.copy()
    changed[position] = changed[position].rsplit('\t',1)[0] + '\t' + wrong
    control = work / f'control-{position}.tsv'
    control.write_bytes(('\n'.join(changed) + '\n').encode('ascii'))
    result = subprocess.run(['lake','env','lean','--run',work / 'WireReplay.lean',control],
                            cwd=project / 'formal', capture_output=True, encoding='utf8')
    if not result.returncode or f'row {position+1}: {reason}' not in result.stderr + result.stdout:
        raise ValueError(result.stderr + result.stdout)
    print(f'Expected mismatch detected: row {position+1}, {reason}')
print('Matched vectors, wire artifacts, ordered views and distinct box count.')
