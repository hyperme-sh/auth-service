"""Default-disabled startup commands and read-only verified login resolution."""
import hmac
import httpx
from jwt import InvalidTokenError, PyJWKClientError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from auth_service import startup_identity as identity
from auth_service._startup_contract import fingerprint
from auth_service.deps import bearer_access_token, get_access_token_claims
from auth_service import synthetic_startup_member
from auth_service.session_membership import MemberAuthorityUnavailable

router = APIRouter(prefix='/startup')


class Command(BaseModel):
    model_config = ConfigDict(extra='forbid')
    mapping_sha256: str = Field(pattern='^[a-f0-9]{64}$')


async def startup_command(command, operation):
    try:
        config = identity.configuration()
        if command.mapping_sha256 != fingerprint(config): raise ValueError('Mapping differs')
        return await operation(config)
    except (httpx.TransportError, TimeoutError):
        raise HTTPException(503, 'Startup owner unavailable') from None
    except httpx.HTTPStatusError as error:
        if error.response.status_code >= 500:
            raise HTTPException(503, 'Startup owner unavailable') from None
        raise HTTPException(409, 'Startup binding unavailable or conflicting') from None
    except (ValueError,OSError,httpx.HTTPError):
        raise HTTPException(409,'Startup binding unavailable or conflicting') from None


@router.post('/reconcile')
async def reconcile(command: Command, request: Request):
    expected = identity.credential('AUTH_STARTUP_TOKEN')
    if not expected or not hmac.compare_digest(request.headers.get('authorization','').encode(),('Bearer '+expected).encode()):
        raise HTTPException(401,'Scoped startup credential required')
    return await startup_command(command, identity.reconcile)


@router.get('/identity')
async def resolve(claims: dict = Depends(get_access_token_claims)):
    try:
        return await identity.resolve(identity.configuration(),claims)
    except (ValueError,OSError,httpx.HTTPError,InvalidTokenError):
        raise HTTPException(403,'Configured startup identity is not available for this login') from None



@router.get('/identity/synthetic-member', include_in_schema=False)
async def resolve_synthetic_member(response: Response, token: str = Depends(bearer_access_token)):
    response.headers['Cache-Control'] = 'no-store'
    try:
        return await synthetic_startup_member.resolve(token)
    except MemberAuthorityUnavailable:
        raise HTTPException(503, 'Synthetic member authority unavailable',
                            headers={'Cache-Control': 'no-store'}) from None
    except (ValueError, OSError, InvalidTokenError, PyJWKClientError):
        raise HTTPException(403, 'Synthetic member binding refused',
                            headers={'Cache-Control': 'no-store'}) from None


@router.post('/status')
async def status(command: Command, request: Request):
    expected = identity.credential('AUTH_STARTUP_READ_TOKEN')
    if not expected or not hmac.compare_digest(request.headers.get('authorization','').encode(),('Bearer '+expected).encode()):
        raise HTTPException(401,'Scoped startup read credential required')
    return await startup_command(command, identity.status)
