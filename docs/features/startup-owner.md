# Isolated TEST startup owner

See the [startup consumer contract](https://github.com/hyperme-sh/docs/blob/main/architecture/startup-consumers.md)
for the cross-service flow. Auth uses the [existing owner endpoints](../../README.md#configured-startup-identity).

## Tenant and identity

The TEST issuer always ignores
`STARTUP_IDENTITY_ENABLED` and the production mapping file. To reconcile the
synthetic owner on TEST only, set `STARTUP_TEST_OWNER_ENABLED=1` and point
`STARTUP_TEST_OWNER_CONFIG_FILE` at the same private v2 mapping as User and
ACL. Only the isolated tenant `5554b4d4-13c6-56d8-82b5-8502cb6fa20f`
uses this path. Use the existing startup routes in User → Auth → ACL order. The signed
login must match the declared startup-nightly broker, issuer, client and
subject. User must return that broker UUID as the person. The synthetic
member lookup remains separate. Ordinary tenants retain normal enrollment.

## Service credentials

Supply distinct TEST credentials for `AUTH_STARTUP_TOKEN`,
`AUTH_STARTUP_READ_TOKEN` (POST `/auth/startup/status`),
`USER_STARTUP_READ_TOKEN` and `AUTH_IDENTITY_OWNER_TOKEN`. The TEST path accepts each via a private
`<NAME>_FILE` mount, which takes precedence over the environment value.
Use single-link files owned by the service account with mode 0400 or 0600.

## Organization sessions

Set `AUTH_IDENTITY_OWNER_URL` to the HTTPS User origin.
Auth checks the declared broker subject through User's
`/api/v1/internal/startup/scope` with `USER_STARTUP_READ_TOKEN`.
Other tenants use the normal organization authority. The existing
`startup-v1` scope generation carries the v2 mapping fingerprint. Auth
checks the selected organization and grants no platform permissions.

## Startup availability

Reconciliation and status checks retry the User status read once after
HTTP 503, within eight seconds total. Binding writes and login verification
are never retried. An unavailable owner returns 503. Invalid mapping data
still returns 409 and cannot establish a binding.

For TEST renter and control sessions, Auth retries the User membership
lookup once on HTTP 503 after 250 ms within one ten-second budget. The
same subject, tenant, organization and mapping must pass every grant check.
Persistent unavailability fails closed. Auth never repeats session issuance
or event publication as part of this retry.
