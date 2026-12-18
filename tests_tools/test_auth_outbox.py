import ast
from pathlib import Path
from unittest.mock import AsyncMock
import pytest
from auth_service import outbox, transaction
from starlette.requests import Request
from starlette.responses import Response


def test_all_seven_producers_use_transactional_owner_helper():
    root=Path(__file__).resolve().parents[1]/'src/auth_service'
    expected={'routes.py':5,'network_session.py':1,'scoped_session.py':1}
    for name,count in expected.items():
        tree=ast.parse((root/name).read_text())
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='publish_auth_event']
        assert len(calls)==count
        assert all({'token','tenant_id','event_type','payload'} <= {kw.arg for kw in n.keywords} for n in calls)
    for path in root.rglob('*.py'):
        source=path.read_text()
        assert 'get_tenant_event_publisher' not in source
        assert 'PostgresEventPublisher' not in source
        assert 'ServiceBus' not in source
        assert not any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute) and n.func.attr=='publish' for n in ast.walk(ast.parse(source)))


@pytest.mark.asyncio
@pytest.mark.parametrize("status,unavailable,expected", [(200, False, 200), (400, False, 400),
                                                        (503, False, 503), (200, True, 503)])
async def test_response_waits_for_successful_commit(monkeypatch, status, unavailable, expected):
    monkeypatch.setattr(transaction, "is_tenancy_enabled", lambda: False)
    commit = AsyncMock(side_effect=transaction.PlaneUnavailable if unavailable else None)
    monkeypatch.setattr(transaction.Issuance, "commit", commit)
    request = Request({"type": "http", "headers": [], "path": "/auth/login"})

    async def reply(request):
        await outbox.publish_auth_event(token="opaque", tenant_id=None,
                                        event_type="auth.token.issued.v1", payload={})
        return Response(status_code=status)

    response = await transaction.AuthTransactionMiddleware(None).dispatch(request, reply)
    assert response.status_code == expected
    assert commit.await_count == int(status < 400)
    assert outbox.pending.get(None) is None
