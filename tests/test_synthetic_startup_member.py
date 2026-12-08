"""Contract checks for the non-elevating TEST identity lookup."""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from auth_service import synthetic_startup_member as synthetic


def test_resolution_does_not_issue_authority(monkeypatch):
    selected = {'broker': {'subject': 'fixture-subject'}, 'network_id': 'hyperme.sh',
                'sea_public_key': 'fixture-public-key'}
    monkeypatch.setattr(synthetic, 'binding', lambda: (selected, 'a' * 64))
    monkeypatch.setattr(synthetic, 'verified_bearer', lambda _: {'sub': 'fixture-subject', 'exp': 200})
    monkeypatch.setattr(synthetic, 'time', lambda: 100)
    authorize = AsyncMock(return_value=SimpleNamespace(user_id='fixture-user'))
    monkeypatch.setattr(synthetic, 'authorize_session_member', authorize)

    resolved = asyncio.run(synthetic.resolve('fixture-token'))

    assert resolved['person_id'] == 'fixture-user'
    assert resolved['permissions'] == resolved['organizations'] == []
    assert 'access_token' not in resolved
    authorize.assert_awaited_once()


def test_resolution_refuses_another_subject_before_membership(monkeypatch):
    monkeypatch.setattr(synthetic, 'binding', lambda: ({'broker': {'subject': 'fixture-subject'}}, 'a' * 64))
    monkeypatch.setattr(synthetic, 'verified_bearer', lambda _: {'sub': 'different-subject'})
    authorize = AsyncMock()
    monkeypatch.setattr(synthetic, 'authorize_session_member', authorize)
    with pytest.raises(synthetic.InvalidBinding):
        asyncio.run(synthetic.resolve('fixture-token'))
    authorize.assert_not_called()
