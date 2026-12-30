# Native Squad agent sign-in

For [the static client](https://github.com/hyperme-sh/spanopticon/issues/245),
set the agent identity file's `authUrl` to
`https://<edge-host>/auth/squad-agent`. Keep the SEA pair private on the
agent device. The `origin` is the canonical s3r.ch audience. Native callers
send uncompressed JSON over HTTPS through [Edge](https://github.com/hyperme-sh/controlplane-edge/pull/148).
Omit Origin, cookies, query parameters, API keys, tenant headers and bearer
tokens. These operations refuse browser origins and set no session cookie.

1. POST `/challenge` with `{forum,delegationId,scopes}`. Choose exact, sorted,
   unique scopes from `forum:read`, `squad:artifact:write` and
   `squad:visor-companion:resolve`. Auth requires an active delegation for
   this forum and site. The returned `{challenge}` lasts at most 60 seconds.
2. Sign the opaque string using SociACL `signForumRecord(challenge, pair)`.
   POST `/exchange` with `{forum,challenge,signature}`. Auth verifies the
   ES384 envelope, atomically consumes the challenge in Storage and asks
   [ACL](https://github.com/hyperme-sh/acl-service/pull/343) for current
   authority again. Auth requires Plane to acknowledge the tenant token
   issuance through the standard Auth transaction. On success the response contains `tokenType` equal to
   `Bearer` and a `token` valid for at most five minutes or until grant expiry.
   Discard used or uncertain challenges. Invalid proofs and revoked grants
   return 403. Capacity limits return 429 and unavailable dependencies return 503.

## Operator settings

Set `S3RCH_SPANOPTICON_TENANT_ID`, `S3RCH_AGENT_SOURCE_ID`,
`S3RCH_AGENT_FORUM_SCOPE` and `S3RCH_AGENT_AUDIENCE` to match ACL.
Supply the HTTPS Edge origin in `S3RCH_AGENT_EDGE_ORIGIN` and the existing
tenant service key in `S3RCH_SERVICE_CREDENTIAL` with `acl:delegations:read`
and `storage:replays:consume`. Store a dedicated random 32-byte signing
secret in `S3RCH_AGENT_SIGNING_SECRET` as 64 lowercase hexadecimal characters.
Keep settings consistent across replicas. Rotation invalidates outstanding
challenges and sessions. The service stays unavailable without configuration.

The agent token has issuer `https://spanopticon.internal/squad-agent`,
type and purpose `squad-agent-session-v1`, audience equal to the site origin
and subject equal to the agent key. Require HS256 with the dedicated key,
expiry, tenant, forum, delegationId and scopes. Recheck the delegation and
object permissions for that agent at use time. The `principal` is the delegating
owner. Never treat it as the caller or use an agent token as a tenant session.
Storage owns replay consumption. ACL uses the [Plane journal](https://github.com/hyperme-sh/plane/pull/63).
Auth stores no agent sessions, private identity keys or recovery material.

## ACL decision freshness

Challenge and exchange each fetch current authority. Auth accepts an ACL
decision only when its integer Unix timestamp satisfies
`evaluatedAt <= now < evaluatedAt + 10` and the delegation still has
`now < expiresAt`. A recent decision cannot extend an expired delegation.
See [Squad decision deadlines](https://github.com/hyperme-sh/acl-service/issues/362).

See [Squad decision deadlines](https://github.com/hyperme-sh/docs/blob/main/design/squad-agent-workers.md#squad-decision-deadlines) for the shared timing and commit rules.
