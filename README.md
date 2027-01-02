# auth-service

HTTP authentication service for the Hypermesh control plane. It is the relying party in front of a Keycloak realm: it starts login, exchanges authorization codes, checks access tokens, and mints short-lived tenant and host-setup sessions. The installable package is `auth-service` 0.3.1. Runtime code is `src/auth_service`. The application factory is `auth_service.app.create_app`. The process entrypoint is `python -m auth_service.main`.

See [native Squad agent sign-in](docs/features/squad-agent.md) for challenge and exchange.

## Why

Renters and hosts sign in as people. Programs that call lease and catalog APIs present API keys. A Keycloak access token identifies the person and does not carry a control-plane tenant id, so the rest of the plane cannot tell which marketplace membership the browser is acting as. This service checks that membership, records renter or host enrollment, and issues a 15-minute tenant-session JWT.

## How it works

The process is a FastAPI application. Auth routes are mounted at `/auth`. Health is `GET /api/v1/health/`. Build identity is `GET /version` (from `GIT_SHA`, `SOURCE_SHA`, or `HYPERMESH_SOURCE_SHA`). Prometheus metrics listen on `METRICS_PORT` (default 9100), separate from the HTTP port. Interactive docs are `/docs`.

Deployments can use `GET /api/v1/health/live` for process liveness and
`GET /api/v1/health/ready` for a bounded check through the authenticated Plane issuance readiness endpoint.
These probes skip tenant discovery and peer lookups.

Keycloak is the identity provider. This repository does not ship or run Keycloak. Hypermesh uses realm `controlplane`. Local defaults point at `http://localhost:8081/realms/controlplane`. The production issuer this service treats as production for Entra operator binding is `https://auth.hyperme.sh/realms/controlplane`. Brokers (Google, GitHub, Microsoft Entra) are selected with Keycloak's `kc_idp_hint` on `POST /auth/login`. Password grant stays off in the authorization URL this service builds (`response_type=code`, scope `openid profile email`).

`validate_access_token` accepts a bearer in this order:

1. **API-key session JWT.** HS256, 5 minutes, issuer `https://spanopticon.internal/api-key`, claim `spanopticon_auth=api_key`, `azp=controlplane-api-key`. The gateway mints this after it has validated a stored API key. This service only verifies it.
2. **Tenant-session JWT.** HS256, 15 minutes (`TTL_SECONDS=900`), issuer `https://spanopticon.internal/tenant-session`, claims `spanopticon_auth=tenant_session` and `purpose`. `POST /auth/switch-tenant` mints it after membership and ban checks. The same `API_KEY_EXCHANGE_JWT_SECRET` signs both session types. An empty secret, or the published dev default, fails closed.
3. **Keycloak access token.** Default mode `jwt` verifies RS256 against `KEYCLOAK_JWKS_URL`. Mode `introspection` calls the realm token introspection endpoint with `KEYCLOAK_CLIENT_ID` and `KEYCLOAK_CLIENT_SECRET`. Tokens whose `azp` or `client_id` is `hypermesh-host-setup` are rejected on this general path.

Interactive Keycloak clients `controlplane-frontend`, `controlplane-mobile`, `controlplane-device`, and `hypermesh-native` must carry a positive `terms_and_conditions` timestamp. `account_type=service` is exempt. When `OIDC_REQUIRE_MFA=true`, a Keycloak token must include `amr` containing `otp`, `mfa`, `totp`, or `webauthn`. API-key and tenant-session JWTs skip that MFA check. Retired accounts are rejected on Keycloak tokens and on tenant-session JWTs.

Auth sends issuance digests and events to Plane. User owns people, organizations, groups and membership.
The Auth session store issues these 15-minute purposes after the owner checks
the requested access.

| Purpose | Issuance route | Authority |
| --- | --- | --- |
| `renter` | `POST /auth/switch-tenant` | Current tenant role, permissions and groups |
| `organization` | `POST /auth/scoped-session` | Current organization membership |
| `network` | `POST /auth/network-session` | Current network operator grant |
| `host_setup` | `POST /auth/host-setup/session` | Active host membership and setup-only audience |

Auth checks the signature, account status and purpose before using a session.
Organization and network sessions also carry their matching scope kind. The
host setup purpose keeps the host installer audience and setup issuer used by
Plane. Connect and verification read the same browser session for their
issuer and membership checks.

TEST and production use the regular Keycloak sign-up and browser login flow.
New users start at Portal's `/signup`. After Keycloak returns their identity,
the browser can enroll them through `/auth/enrollment/grant` and request the
tenant session with their verified bearer. The signup path does not require
a run grant or test bootstrap.

For s3r.ch, [Keycloak](https://github.com/hyperme-sh/controlplane-keycloak/blob/main/docs/features/s3rch-web.md)
verifies Sign-In with Ethereum (SIWE) and issues a stable wallet-specific
OIDC subject. The browser uses the same [SEA enrollment](docs/features/sea-enrollment.md)
flow as other sign-ins. Signing in never links a wallet to another account
automatically. Linking requires a separate request from the user. Auth keeps
no wallet-to-account link store.

| Method | Path | Role |
| --- | --- | --- |
| POST | `/auth/login` | Keycloak authorization URL and `state` |
| GET | `/auth/callback` | Authorization-code exchange |
| POST | `/auth/refresh` | Refresh-token exchange |
| GET | `/auth/me` | Claims for the bearer |
| POST | `/auth/switch-tenant` | Membership-checked tenant-session JWT |
| GET | `/auth/enrollment/marketplace` | Marketplace tenant id (public) |
| POST | `/auth/enrollment/grant` | Renter or host membership on that tenant |
| GET | `/auth/host-setup/me` | Host-installer identity |
| POST | `/auth/host-setup/enrollment/grant` | Host membership only |
| POST | `/auth/host-setup/session` | Narrow host-setup session (15 minutes) |
| GET | `/auth/connect-session-context` | Payout session facts |
| GET | `/auth/verification-context` | Same, plus email evidence |
| GET | `/auth/connect-session-end-context` | End the verified browser session |


## Practical use

Python 3.13 and [uv](https://docs.astral.sh/uv/) 0.11.26 (the version the package workflow installs).

Git dependencies are exact version tags. `uv sync --frozen` needs read access to:

- `hyperme-sh/controlplane-api` `v0.23.0`
- `hyperme-sh/controlplane-core` `v0.1.2`
- `hyperme-sh/controlplane-db` `v0.1.0` (transitive through Core)
- `hyperme-sh/controlplane-events` `v0.2.0`
- `hyperme-sh/controlplane-identity` `v0.15.0`
- `hyperme-sh/controlplane-tenancy` `v0.14.0`
- `hyperme-sh/user-service` `v0.1.2` (contract package, transitive)

```sh
uv sync --frozen
```

Minimal local process. Keycloak must already be reachable. `POST /auth/login` and the token request both use `KEYCLOAK_CLIENT_ID` (default `controlplane-frontend`) and send `KEYCLOAK_CLIENT_SECRET`. The token request has no PKCE `code_verifier`, so a confidential client registered for `AUTH_OIDC_REDIRECT_URI` is what completes `/auth/callback` and introspection. The public portal client still gets its own tokens with PKCE in the browser. This service then validates those tokens. `KEYCLOAK_ALLOWED_CLIENT_IDS` is the `azp` allowlist for that validation.

```sh
export KEYCLOAK_ISSUER=http://localhost:8081/realms/controlplane
export KEYCLOAK_JWKS_URL=http://localhost:8081/realms/controlplane/protocol/openid-connect/certs
export KEYCLOAK_CLIENT_ID=controlplane-frontend
export KEYCLOAK_CLIENT_SECRET=replace-me
export KEYCLOAK_ALLOWED_CLIENT_IDS=controlplane-frontend,controlplane-mobile,controlplane-device,controlplane-m2m,controlplane-api-key,hypermesh-native
export AUTH_OIDC_REDIRECT_URI=http://localhost:5173/auth/callback
export AUTH_TOKEN_VALIDATION_MODE=jwt
export API_KEY_EXCHANGE_JWT_SECRET=replace-with-32-plus-chars-not-a-published-default
export SERVICE_NAME=auth-service
uv run python -m auth_service.main
```

`HOST` defaults to `0.0.0.0` and `PORT` to `8000`.

```sh
curl -sS http://127.0.0.1:8000/api/v1/health/
curl -sS http://127.0.0.1:8000/version
curl -sS http://127.0.0.1:8000/auth/enrollment/marketplace
curl -sS -X POST http://127.0.0.1:8000/auth/login \
  -H 'content-type: application/json' \
  -d '{"identity_provider_hint":"google"}'
```

`POST /auth/login` returns `authorization_url` and `state`. After the browser returns to `AUTH_OIDC_REDIRECT_URI`, call `GET /auth/callback?code=...&state=...`. Then:

```sh
curl -sS http://127.0.0.1:8000/auth/me \
  -H "authorization: Bearer $ACCESS_TOKEN"
curl -sS -X POST http://127.0.0.1:8000/auth/switch-tenant \
  -H "authorization: Bearer $ACCESS_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"tenant_id":"8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d"}'
```

If the caller also sends `X-Tenant-ID`, it must equal `tenant_id` in the body. The default marketplace tenant id is `8f8e8d8c-7b6a-4a59-8c3d-2e1f0a9b8c7d` (`MARKETPLACE_TENANT_ID` overrides it).

Host enrollment calls the Hypermesh host-organization API. The token must be at least 32 characters.

```sh
export AUTH_HOST_BINDING_URL=http://127.0.0.1:8010
export HOST_BINDING_INTERNAL_TOKEN
```

Payout and verification routes read a second credential. `AUTH_CONNECT_INTROSPECTION_CLIENT_ID` and `AUTH_CONNECT_INTROSPECTION_CLIENT_SECRET` are a confidential introspection client. The value `controlplane-frontend` is refused for that pair. Email evidence on `/auth/verification-context` stays empty until `AUTH_VERIFICATION_EMAIL_ISSUER` is an `https` issuer matching the token `iss`, the token `azp` is `controlplane-frontend`, `email_verified` is true, and the broker alias is listed in `AUTH_VERIFICATION_EMAIL_PROVIDERS`. The Keycloak `identity_provider` claim has to be present. `AUTH_VERIFICATION_LOCAL_EMAIL_TRUST=true` is the separate switch for tokens with no broker alias.

`AUTH_SERVICE_CORS_ORIGINS` enables browser CORS when set.


## How Hypermesh uses it

**Renter and host portals.** The browser portal is Keycloak client `controlplane-frontend` (public client, PKCE at the portal). Mobile is `controlplane-mobile`. The visor and CLI are `hypermesh-native`. A person logs in with Keycloak. This service can run that code flow itself (`/auth/login`, `/auth/callback`, `/auth/refresh`) using `KEYCLOAK_CLIENT_ID` and `KEYCLOAK_CLIENT_SECRET`, or it can validate a token the portal already obtained. Either way the portal then calls `POST /auth/switch-tenant` with the Keycloak bearer. The handler loads tenant membership, applies tenant bans, and returns a tenant-session JWT carrying `tenant_id`, the membership role, and permissions. Later control-plane calls send that JWT as `Authorization: Bearer`. When the caller also sends `X-Tenant-ID`, it has to match the tenant membership already allowed.

**Enrollment.** `POST /auth/enrollment/grant` runs after the person is identified. Public enrollment is limited to the marketplace tenant. Requested held roles may be `renter` or `host`. With no list, a person who has neither is enrolled as a renter. The handler inserts the marketplace user row and group membership. A renter grant also ensures an `ApiKey` row with `purpose=renter`. The response includes `api_key_prefix` only. The plaintext secret is hashed with bcrypt and dropped in the same function, so this call does not hand the renter a usable key. Minting and revoking keys is a later call to the api-keys API, authorized by the tenant-session JWT. Host grant asks `POST {AUTH_HOST_BINDING_URL}/api/v1/hypermesh/internal/host-organization` (`X-Tenant-ID`, `X-Internal-Token`) for the host organization id. It does not register a device. Org admin is granted only when the token is already bound to that tenant and already has the admin role, and it is refused in the same request as renter or host. Inviting an org admin stays `POST /api/v1/users` on user-service.

**API keys.** A stored API key is a machine credential for lease and catalog calls. The gateway checks the key and mints the 5-minute API-key session JWT described above. This service accepts that JWT on the same `validate_access_token` entry other control-plane services use. The subject is `apikey:<key record id>`. It is a different credential from the portal user's Keycloak subject and from the tenant-session JWT. Scopes on the exchanged token are the key's scopes.

**Host setup.** The native host installer uses Keycloak client `hypermesh-host-setup`. Those tokens are valid only on `/auth/host-setup/me`, `/auth/host-setup/enrollment/grant`, and `/auth/host-setup/session`. The grant accepts `held_roles: ["host"]` only. The session route asks the user owner for current active host membership and durable user-ban state, bound to the exact Keycloak subject and requested tenant. It mints a 15-minute JWT with issuer `https://spanopticon.internal/host-setup`, audience `hypermesh-host-setup`, and `purpose=host_setup`. That token carries the subject and tenant id. It does not carry portal roles or permissions, and it is not a tenant-session JWT. A renter membership, an email match, or a platform-manager permission does not satisfy the host check.

**Payout and verification.** Payment and verification callers send two credentials to `/auth/connect-session-context`: the tenant-session JWT (`Authorization` and a matching `X-Tenant-ID`) and the original browser access token (`X-Auth-Session-Token`). The browser token must be `azp=controlplane-frontend` from this realm, still active at introspection, with `acr=2` and `amr` containing `pwd` and `otp` or `totp`. `auth_time` must be within 24 hours. The response is issuer facts plus the live member id. It does not echo either credential. `/auth/verification-context` adds email evidence for verification-service under the policy above. `/auth/connect-session-end-context` checks only the browser token.


## Develop and test

```sh
uv sync --frozen
uv run pytest
bash scripts/check-package.sh
```

`pytest` collects `tests/` only. `scripts/check-package.sh` needs Docker. It runs that suite from the checkout, from a freshly built wheel in a clean environment, and again from a wheel rebuilt from the sdist, and it requires the three JUnit inventories to match with no skips. External issuer calls in the package suite use test doubles. Native identity-owner cases use the authenticated actual owner router and PostgreSQL with its pinned test wheel; the standalone container lane separately uses actual Keycloak and an explicit owner HTTP fixture.

The package workflow (`.github/workflows/package.yml`) uses Python 3.13 and uv 0.11.26. All seven GitHub dependency owners are public. Qualification uses anonymous HTTPS fetches with ambient Git credentials disabled; it does not mint a dependency token or select a secret-bearing environment. Immutable dependency pins, read-only workflow permissions and private-runner routing remain in place.

Release channels and container version tags are in [docs/releasing.md](docs/releasing.md). Admission checklist: [docs/release-policy.md](docs/release-policy.md).

## Standalone container

Build from this repository root with `docker build --build-arg GIT_SHA=$(git rev-parse HEAD) -t auth-local .`.
The pinned Alpine Python builder installs the frozen dependency graph, then
copies the installed environment into a non-root Alpine runtime. The slim Core
pin drops Streamlit, PyArrow, Pandas, NumPy, and PyDeck.
Git, uv, the source checkout and fixture tooling stay out of the runtime. The
current pinned core still declares pytest as a runtime dependency; this build
keeps declared dependencies rather than removing them after resolution.

Set HYPERMESH_PLANE_URL or PLANE_SERVICE_URL to the HTTPS origin of Plane.
Set PLANE_AUTH_ISSUANCE_TOKEN to the dedicated issuance credential shared with
Plane. A successful response waits for Plane to confirm the digest and all
events. Plane owns migrations, the inbox, outbox and event delivery.
Configure KEYCLOAK_ISSUER, KEYCLOAK_JWKS_URL and the intended client allowlists;
identity mutations also require AUTH_IDENTITY_OWNER_URL and
AUTH_IDENTITY_OWNER_TOKEN for the separately deployed user owner.

In CI, `scripts/check-container.py` uses a qualified image and disposable Plane HTTP and Keycloak fixtures. It writes its JSON report to standard output and
checks installed runtime startup, native
JWKS and introspection authentication, age and setup-client denials, tenant-header
isolation and native logout. Every exposed fixture port binds only to loopback;
fixture credentials are random, and task-owned containers, network and generated
image are removed. No deployed provider or registry publication is used.

Host-setup sessions use the private user-owner `host-setup` command. Deploy the
additive user-owner endpoint before this consumer; auth never falls back to local
tenancy tables or a process-local ban book. Package tests use the actual owner
router and PostgreSQL. Container tests use an explicitly controlled owner HTTP
fixture to prove forwarding, minting, denial and outage handling against a fresh
auth-only schema. Session-context identity membership also uses the private `session-member` command.
Both membership decisions use current owner state and durable bans; browser
credential checks and the distinction between revocation and outage remain in
auth. Auth #3 remains open for coordinated runtime/fleet acceptance. [Host/closure reconciliation](docs/qualification/host-setup-reconciliation-2026-11-07.md)
records completed #9 source and native regression adoption separately.

## Release and versioning

The Python package version is **0.2.0**. Release admission uses line `0.2`. Service releases are container images with channel or version tags, as described in [docs/releasing.md](docs/releasing.md). Automatic package prereleases are not published. Stable publication, when used, runs on a `v*` tag after admission.

## License

First-party code is [Apache-2.0](LICENSE). Dependencies keep their own licenses.

## Identity-owner qualification

Identity writes are exercised through the installed user-service owner fixture
recorded in `tests_artifacts/identity-owner/manifest.json`. Native PostgreSQL
assertions run against that owner implementation; auth HTTP enrollment tests use
its real authenticated router with an in-process transport and the native test
transaction. Route/JWT unit tests isolate the owner separately. The fixture is
only a test dependency and is not included in the auth runtime wheel.

The coordinated development graph uses explicit immutable uv overrides for
transitive owner pins. Fixture validation checks the selected lock, wheel hashes,
and the original dependency declarations before applying those overrides.
Qualification does not publish packages or authorize deployment.

Auth requires the additive `tenant-switch-current` owner command, so an older owner cannot silently omit the durable gate. Tenant-switch grants include durable destination-tenant user-ban enforcement by user-service, including platform overrides and legacy email memberships. Auth no longer consults a local ban book.


## Actual owner runtime acceptance

`scripts/check-owner-runtime.py` runs selected local, non-root Auth and User images
with real Keycloak browser PKCE login and a disposable PostgreSQL historical
schema. It verifies source labels and every installed runtime file against the
selected successful-main wheels, reconciles the exact historical identity
policies with the source-pinned test-only owner tool, and tests JWT/introspection
switching, session facts, cross-tenant refusal, durable ban/lift, owner outage and
issuer logout. Smoke and public closure stay off; no provider operation occurs.

Build each image from its normal Dockerfile at the selected immutable source.
The report goes to standard output. The required inputs are `--auth-image`,
`--auth-revision`, `--auth-wheel`, `--owner-image`, `--owner-revision`, and
`--owner-wheel`. Use wheels from successful qualification of those revisions
and verify their artifact digests first. The
package lane must have installed its verified identity-owner fixture. The runner
removes only its own disposable containers, network and anonymous volumes. It
never selects a shared database, publishes images or changes TEST deployment.
The resulting receipt establishes disposable runtime compatibility; live TEST
image, TLS/credential wiring, database privileges and public journeys require
separate deployment evidence.


## Configured organization scope sessions

`POST /auth/scoped-session` accepts a tenant and organization selection only after
normal issuer authentication. It sends the verified subject to User's current
organization authority contract with `AUTH_SCOPE_AUTHORITY_TOKEN` at
`AUTH_SCOPE_AUTHORITY_URL`. The response must exactly match the requested subject,
tenant, org, configured `AUTH_SCOPE_GENERATION` and
`AUTH_SCOPE_MANIFEST_SHA256`. Denial is uncached 403; outages, malformed replies
and binding mismatches are uncached 503. No browser token is forwarded.

The signed tenant session includes the verified network/org and generation
binding. It replaces incoming roles/groups/permissions with an org role only;
no tenant/network admin role or reusable billing permission is minted. Session
contexts recheck the current scope owner after browser/issuer verification, so
disabled or revoked membership cannot rely on stale signed scope claims. In
configured scope mode, legacy tenant switching and unscoped contexts are refused.
Token issuance emits the existing audit event with the selected scope facts.

The organization and network routes use User’s configured generation and manifest.
The checked-in PostgreSQL fixtures exercise the same authority contract in CI.


`POST /auth/network-session` is a separate selection for a current network admin
in an active tenant. User's purpose-authenticated private network contract supplies
the canonical global user ID, exact network/tenant, sealed generation/manifest and
current operator capabilities. Auth requires verified HTTPS, exact binding and a
strict DTO, permits only the four explicit operator capabilities, strips incoming
roles/groups/permissions and mints `network:admin` with `scope_kind=network`.
It creates no org profile/membership or purchase capability. Connect rechecks the
current network contract after normal signed-browser/introspection verification;
revocation is distinct from an owner outage and no MFA fact is invented.

Org sessions carry `scope_kind=organization`. The native dedicated host-setup
routes retain their verified client and current owner checks when scope mode is
active; they never exchange a host identity into an org/network browser session.
Portal must explicitly discover/select current contexts, then use the matching
org or network endpoint. Generic tenant switching and unscoped browser Connect
remain refused when `AUTH_SCOPE_GENERATION` is configured.

Native tests pin the consolidated User #65 candidate and exercise both org and
network exchanges over actual owner HTTP and non-superuser/non-bypass PostgreSQL.
They install only the canonical `authority_*`/`organization_memberships` graph,
not the earlier `identity_scope_*` prototype. Test-only dependencies do not change
production package dependencies. Shared provisioning and rollout belong to the
single reset controller; source qualification does not perform them.

## Configured startup identity

With `STARTUP_IDENTITY_ENABLED=1`, Auth reads the private mapping from
`STARTUP_IDENTITY_CONFIG_FILE`. POST `/auth/startup/reconcile` requires
`AUTH_STARTUP_TOKEN` and only the mapping SHA-256. It reads User with
`USER_STARTUP_READ_TOKEN`, then binds the selected opaque person subject with
`AUTH_IDENTITY_OWNER_TOKEN`. The owner URL is `AUTH_IDENTITY_OWNER_URL`;
verified HTTPS is required except loopback in the isolated fixture.

GET `/auth/startup/identity` uses the existing signature and MFA validator,
then checks issuer, audience, Microsoft provider, immutable Entra tenant/account
and the stored broker subject. It only reads the existing person. Matching
email does not link an attacker. The response contains no platform permission;
ACL owns separate grants. Startup mode disables the historical tenant-switch
promotion path; organization sessions use the current scoped authority.

Auth uses the shared controlplane-identity startup validator and requires an
Entra binding for human operator login. TEST ignores the production startup switch.
The [isolated TEST startup owner](docs/features/startup-owner.md) has a
separate v2 mapping and requires explicit activation.

### Token issuance transactions

Auth records a SHA-256 token digest and its tenant-scoped events in the same
request transaction. Unscoped Keycloak credentials record only the private
issuance digest under the nil UUID. The raw bearer token is never stored in that decision row or event.
The response is released only after commit; a failed event insert or error response
rolls back the local issuance decision and all events. An upstream OIDC exchange
is external and cannot be rolled back by Auth; a failed local commit withholds its
token response. This does not claim an atomic transaction with the issuer or User.

The seven event producers use deterministic IDs derived from the issued token,
tenant and event type. Repeating an operation cannot create a second event.
A changed payload for the same event ID is refused. The owner’s HTTP relay
delivers committed events from the PostgreSQL outbox.

The Auth image installs its runtime dependencies from `uv.lock` with
`uv sync --frozen --no-dev --no-editable`. Package CI checks that the Dockerfile
has no optional broker client install and that the lock omits the retired client.

Standalone wheel consumers use the qualified graph bundled in the source archive:
`bash scripts/install-qualified.sh /path/to/venv/bin/python /path/to/application.whl`.
This verifies the private dependency manifest and wheel digests, then resolves the
application wheel with explicit audited artifact overrides. CI uses this installer
for external-wheel contracts; bare wheel installation without the qualified graph
is not the supported contract for independently advancing shared libraries.

## Purpose-bound session checks

The Auth consumer contract starts at [tests/test_session_store.py](tests/test_session_store.py).
Package CI runs it through `bash scripts/check-package.sh` against source,
the installed wheel and the rebuilt source distribution. The suite checks
the 15-minute lifetime, rejection across purposes, missing or substituted
purposes and inconsistent scope claims. The route tests cover the owner checks.

| Purpose | Route tests |
| --- | --- |
| Renter | [Tenant switch](tests/test_switch_tenant.py) |
| Organization | [Scoped session](tests/test_scoped_session.py) |
| Network | [Network session](tests/test_network_session.py) |
| Host setup | [Setup audience and membership](tests/test_host_setup_auth.py) |

Keycloak handles wallet sign-in. Auth session tests need no SIWE challenge
database or migration. The separate [Spanopticon startup nightly](https://github.com/hyperme-sh/spanopticon/blob/main/docs/startup-consumer-nightly.md)
checks deployed login, identity separation and grant boundaries in TEST.

## Publication preparation

Package and container qualification use fresh home/cache environments without
inherited credentials and a job-owned project environment. Build outputs
stay within the job and are cleaned afterward; no Actions artifacts are uploaded.
GHCR preparation follows separately. TEST remains moving and integration/e2e
remains nightly.

## Retired Auth routes and state
For s3r.ch, [device transfer is direct](docs/features/sea-enrollment.md#direct-device-transfer).
Auth offers no pairing relay or identity and keyring recovery store.

Auth removed payout-wallet binding, including its nonce challenges and
retry commands. It also removed the run-admission registry, SEA pairing relay,
linked OIDC broker, and first-link and first-genesis attestation routes.
The Auth schema update drops their former tables and trigger function.

## Retained-session canary

`auth_service.canary` is an inactive HTTP contract for a declared synthetic
subject, member, and two distinct tenant scopes. An authorized caller must
explicitly enable its binding. It checks the same original browser and tenant
credentials after a revision change, compares the original session reference
and second-factor timestamp, and requires wrong-tenant refusal. Membership
revocation, issuer logout and owner outage have separate exact expectations;
an outage cannot satisfy a logout assertion. Saved session facts are validated
before I/O. Requests have bounded time and response size and never follow
redirects or environment proxies.

The caller owns login, refresh, issuer logout, private token custody and cleanup.
The contract does not provision identities, create sessions or activate billing.
[Infra retired the fixture and adapter](https://github.com/FyberLabs/infra/commit/763aad471ee3171c97dc34f062f4e17b253d5f69).
[Canary unit tests](tests/test_canary.py) cover this inactive contract separately
from the purpose-bound session checks.

## Container image selection

CI reviews reachable Git source history. The standalone workflow that scanned
retained GHCR images on pull requests and main pushes has been retired.
TEST publication advances the moving channel from the qualified current image.

Container builds and CI select images by version or channel tag. CI checks
Dockerfiles, Compose files, and workflow image declarations for digest selectors.
A resolved digest may be recorded as provenance.

Lock PyYAML 6.0.5 and zstandard 0.26.0 for Python 3.15 Alpine wheels.

The publisher reuses an existing Git version on retry and fills missing registry
copies from the checked local archive. Both latest aliases use that archive.
First-party digest differences do not block publication. Registry
read and write failures still fail the job.
