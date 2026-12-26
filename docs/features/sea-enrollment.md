# Verified browser enrollment

[First sign-in](https://github.com/hyperme-sh/spanopticon/pull/251) authenticates
a Keycloak account independently of graph access. Configure the exact
`SEA_BROWSER_ORIGIN`, CORS origin, `KEYCLOAK_ISSUER`, `SEA_ENROLLMENT_TENANT_ID`,
private HTTPS `PLANE_SEA_ENROLLMENT_ORIGIN` and dedicated
`PLANE_SEA_ENROLLMENT_TOKEN`. The browser never receives the service credential.

Auth requires a valid s3rch-web access token with audience
`s3rch-sea-enrollment` on both requests. The server derives the account from
the tenant, issuer, client and subject. The browser signs the fresh challenge
with its P-384 key. Auth verifies the raw signature before asking
[Plane](https://github.com/hyperme-sh/plane/pull/65) to consume the challenge.
The response grants no membership or roles. Existing keys cannot be replaced
through first sign-in. Recovery and rotation remain separate operations.
See [delivery order](https://github.com/hyperme-sh/docs/blob/main/architecture/delivery-shapes.md).

## Direct device transfer

For the [s3r.ch static client](https://github.com/hyperme-sh/spanopticon/issues/245),
devices exchange pairing messages directly. Auth provides no relay, including
temporary pairing sessions. Leave `NEXT_PUBLIC_DEVICE_URL` unset for Auth.
An Edge route for `/auth/sea-device-link/v1` does not imply that Auth serves
it. Until a direct flow has the required authorization, show transfer as
unavailable. Never fall back to sending keys through a server.

Each device signs in through Keycloak using authorization code flow with
S256 PKCE. Login alone cannot authorize a transfer. The devices must verify
the intended peer and use [ACL device-transfer authorization](https://github.com/hyperme-sh/acl-service/issues/263).
Keep key material and recovery on the devices. A transfer does not copy a
login session, grant membership or replace an enrolled public key.

Auth will not recreate the former wallet-to-OAuth Blob link map
(`identity-links.json`), startup linked-login store, linked-OIDC broker or
server-held key and keyring recovery stores. This includes recovery copies,
rotation backups and identity links submitted through the retired s3r.ch
identity routes. Configured organization startup identity remains separate.
First enrollment accepts only the public key and its signed challenge.
No new Plane state or database operation is required for this decision.

For the production controlplane issuer, set `SEA_BROWSER_ORIGIN` to
`https://s3r.ch`. Auth accepts a single Origin matching that site or
`https://www.s3r.ch`. Both hosts share the account binding. TEST keeps
its own single origin. Every origin still requires an active account,
an enrollment audience and proof of signing key possession.

When SEA_HISTORY_SIGNER_DER is configured, the verified challenge also supplies
the issuer credential and time for SociACL public history proofs. A capable browser
signs its public encryption key and an issuer link bound to the challenge. Auth
reconstructs the credential from the verified token, verifies both signatures and
attests them with a dedicated ES384 witness. Private Plane completion commits
the history atomically. Legacy completion alone never grants statement access.
