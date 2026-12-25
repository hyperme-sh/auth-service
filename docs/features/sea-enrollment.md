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
