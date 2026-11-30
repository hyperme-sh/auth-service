"""Verify the separately installed native identity-owner test artifact."""
from pathlib import Path
import hashlib,json
root=Path(__file__).resolve().parents[1]/'tests_artifacts/identity-owner'
record=json.loads((root/'manifest.json').read_text())
wheels = []
for item in [record, *record.get('dependencies', [])]:
    wheel = root / item['wheel']
    if wheel.name != item['wheel'] or not wheel.resolve().is_relative_to(root):
        raise ValueError('Identity owner fixture path is outside its directory')
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != item['sha256']:
        raise ValueError('Identity owner fixture differs from qualified bytes')
    wheels.append(wheel)
legacy=record.get('legacy_router')
if legacy and hashlib.sha256((root/legacy['path']).read_bytes()).hexdigest()!=legacy['sha256']:
    raise ValueError('Legacy identity router differs from recorded bytes')
print('\n'.join(map(str, wheels)))
