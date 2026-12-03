import http.server
import importlib.util
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
from types import SimpleNamespace


SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
spec = importlib.util.spec_from_file_location('check_container', SCRIPTS / 'check-container.py')
check_container = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_container)


def test_owner_response_mode_uses_only_fixture_state(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOST_SETUP_FIXTURE_SUBJECT', 'fixture-subject')
    monkeypatch.setenv('HOST_SETUP_FIXTURE_TENANT', 'fixture-tenant')
    monkeypatch.setenv('HOST_SETUP_FIXTURE_MEMBER', 'fixture-member')
    monkeypatch.setenv('HOST_SETUP_FIXTURE_TOKEN', 'fixture-token')
    monkeypatch.setattr(http.server, 'HTTPServer', lambda _, handler: SimpleNamespace(serve_forever=lambda: None))
    fixture = runpy.run_path(str(SCRIPTS / 'host-owner-fixture.py'))

    def exec_run(command, *, workdir):
        assert workdir == check_container.OWNER_FIXTURE_STATE
        result = subprocess.run([sys.executable, *command[1:]], cwd=tmp_path)
        return SimpleNamespace(exit_code=result.returncode)

    def member_response():
        request = json.dumps({'subject': 'fixture-subject', 'tenant_id': 'fixture-tenant'}).encode()
        handler = fixture['Handler'].__new__(fixture['Handler'])
        handler.path = '/api/v1/internal/identity/session-member'
        handler.headers = {'Authorization': 'Bearer fixture-token', 'Content-Length': str(len(request))}
        handler.rfile = io.BytesIO(request)
        replies = []
        handler.reply = lambda status, payload: replies.append((status, payload))
        handler.do_POST()
        return replies

    owner = SimpleNamespace(exec_run=exec_run)
    assert member_response() == [(200, {'user_id': 'fixture-member'})]
    assert not list(tmp_path.iterdir())
    for mode, payload in [('deny', None), ('invalid', {'user_id': 'not-a-uuid'}), ('allow', {'user_id': 'fixture-member'})]:
        check_container.set_owner_fixture_mode(owner, mode)
        assert member_response() == [(200, payload)]
    assert sorted(path.name for path in tmp_path.iterdir()) == ['mode']
