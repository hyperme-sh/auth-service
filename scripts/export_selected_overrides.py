"""Carry frozen uv dependency selections into pip-interface qualification."""
from pathlib import Path
import re
import sys
import tomllib

_GIT_PIN = re.compile(r'[\w.-]+ @ git\+\S+@[0-9a-f]{40}(?:#[^\s;]+)?(?:\s*;.+)?')


def normalized_name(requirement):
    match = re.match(r'[\w.-]+', requirement.lstrip())
    return re.sub(r'[-_.]+', '-', match.group()).lower() if match else None


def selected(project, frozen_requirements=()):
    values=tomllib.loads(Path(project).read_text()).get('tool',{}).get('uv',{}).get('override-dependencies',[])
    if (not isinstance(values,list) or any(not isinstance(v,str) or not v.strip()
            or '\n' in v or '\r' in v or v.lstrip().startswith('-') for v in values)):
        raise ValueError('Explicit one-line uv override requirements required')
    requirements = (line.strip() for line in frozen_requirements)
    git_pins = [line for line in requirements if _GIT_PIN.fullmatch(line)]
    locked_names = {normalized_name(line) for line in git_pins}
    return [value for value in values if normalized_name(value) not in locked_names] + git_pins


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit('Usage: export_selected_overrides.py')
    project = Path(__file__).resolve().parents[1] / 'pyproject.toml'
    requirements = sys.stdin if not sys.stdin.isatty() else ()
    for value in selected(project, requirements):
        print(value)
