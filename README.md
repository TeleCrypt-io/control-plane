# TeleCrypt.io Controlplane

Public source for the Janitor and Plan services, plus the versioned Synapse policy
wheel. The public interfaces and package metadata are defined by the source and release assets.

The repository contains no payment credentials, billing migrations or populated runtime
configuration. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).

## Pricing transition boundaries

Plan uses ordinary MAS OIDC and forwards the user's current MAS access token to Cashier. A signed,
secure HttpOnly cookie holds the login-established identity and MAS refresh token for at most
seven days. Every protected request refreshes that token with Plan's ordinary client credentials
and updates the cookie with the rotated refresh token; same-origin `POST /plan/logout`
revokes it before clearing the cookie. MAS outages prevent management actions and allow retries.
The session and transient OAuth cookies use `Path=/plan`. The former root-scoped session cookie
is deleted on Plan visits and login/logout; upgrading requires one fresh login. OAuth callback
cleanup is sent before the response body. MAS introspection and revocation use the same code in
Stage and Production; configure the ordinary Plan client and private MAS routes in both. Plan
has no MAS-admin or Synapse-admin credential, and exposes team membership, fixed plan state and
billing links only. Cashier independently validates the forwarded token with MAS userinfo;
Plan cannot assert another user through an identity header. Only Janitor retains a Cashier service credential.
Sponsor account lock and unlock actions are not part of Plan.
Plan posts the selected fixed tier, billing email and billing country to Cashier's authenticated
`POST /internal/cashier/checkout` endpoint. Cashier creates the Dodo subscription, commits the
buyer binding and only then returns its payment link. Plan holds no Dodo API key and no longer
reads `PLAN_BILLING_LINK_*`. Keep `PLAN_BILLING_PORTAL_URL` for existing billing management.
Deploy this image with Cashier 0.4.46 or later; the checkout contract and provider configuration
are documented in Cashier's README. Repeating the same pending tier resumes its committed link;
a competing tier or manageable subscription is rejected by Cashier.

Attached members have a self-service `/plan/members/leave` action. Plan verifies the caller is
present in Cashier's membership view and reuses the member-removal command;
Cashier is responsible for allowing only the caller's own membership and for enforcing that the
billing owner cannot leave while other members remain.

Janitor is a scheduled one-shot process with MAS administration only. It completes pending
MAS deactivation/erasure requested by Cashier and emails signup digests. Cashier owns its
in-process maintenance loop, suspension, usage polling and bulk media deletion. The daily digest
reports every account created in the last 24 hours, including accounts without email. Janitor has no
Synapse client, credential, storage sweep or billing relay.

Cashier filters protected identities before returning due removals. Janitor has
read-only access to Cashier and no billing-environment configuration. After MAS
deactivation, Cashier's next sweep deletes media and completes removal.

Headless registration belongs to the TeleCrypt CLI, which calls MAS public forms and OAuth directly.
No account factory or Registration server is deployed.

Cashier owns the lifecycle timestamps and exposes only read-only due removal actions
to Janitor. The approved lifecycle rule is suspension after 48 hours for never-paid new accounts,
14 days of former-plan benefits after any loss of paid access including successful refunds, then
suspension, with removal eligibility after 90 days continuously suspended for every unpaid
account. Cashier executes its authoritative due actions; Janitor performs the MAS-side
cleanup without maintaining a second clock. Paid entitlement restoration is
projected by Cashier's signed provider webhook. Operator MAS locks remain separate and are
never cleared by this run.

The `tc_controller.TcController` policy runs on stock upstream Synapse 1.166.0. It reads
native local `user_type` (`free`, `paid`, or `paid_over_quota`): only `paid` accounts may
upload, up to 128 MiB per file, or enable a Storage vault. Vaults use the state event
`org.matrix.msc3088.purpose`, state key `org.matrix.msc3089.data_tree`, with
`org.matrix.msc3088.enabled: true`. Both room creation and subsequent state events enforce
this capability. Rooms require encryption; plaintext messages and stickers are rejected.
Message rate limits for Free and paid/over-quota users come directly from module configuration
supplied by Salt Pillar. The pinned upstream message limiter does not connect its module
callback dispatcher itself; the module binds that existing native bucket to the native
dispatcher. Behavioral tests exercise the real message limiter, including tier-specific bursts.

The policy has no outbound HTTP client or Cashier credential. Cashier refreshes usage from
Synapse's native aggregate statistics during maintenance; Plan reads stored snapshots.

All file deletion, including cancelled uploads, uses the synchronous owner-only endpoint first.
Only after physical deletion succeeds does the client redact the attachment event. There is no
redaction hook, event-store scanner, background deletion queue or nightly media sweep. Thumbnails
are removed before stock Synapse removes uploader metadata, keeping failed deletions retryable.
The original bytes, thumbnails and metadata must be absent before success is returned.
An authenticated uploader deletes local media with
`DELETE /_matrix/client/unstable/io.telecrypt/media/{media_id}`. Synapse authenticates
an ordinary Matrix user token; only the exact stored uploader may delete it. The endpoint
uses the same verified original/thumbnail deletion helper: owner success is 200, another
user receives 403, missing media 404, and no credential 401. Stock Synapse's leaf client
router requires registering the module at `/_telecrypt/media`; Matrix HAProxy maps only
the public client path above to it. Admin paths remain private.

## Private service endpoints

Janitor requires `MAS_ADMIN_URL`. Plan requires `MAS_INTERNAL_URL` for ordinary OIDC calls.
Both point at the Matrix host's private ingress. Plan has no administrative
credentials. The module needs only `message_rates.free` and `message_rates.paid`, each with `per_second` and `burst_count`, under `modules[].config`;
set `modules[].module` to `tc_controller.TcController` and `max_upload_size: 128M`.
Salt verifies and extracts the published wheel and mounts it read-only into pinned stock
Synapse with `PYTHONPATH` pointing at that directory. Nothing is built on deployment VMs.

## Checks and releases

GitHub Actions runs the Go and policy checks on pull requests and pushes to
`main`. Pushing an annotated numeric `X.Y.Z` tag runs those checks, builds and
publishes the control-plane image to GHCR, smoke-tests the published image,
then creates a GitHub release containing the tested policy wheel, its standalone
`__init__.py` runtime module and SHA-256 digest, and an image digest binding. The workflow verifies the wheel checksum, tag object, and
source commit and serializes publication for each tag.

The checks can also run locally with `scripts/check.sh`. Install Go 1.27.4,
Python 3.12.14, and Docker; set `TEST_DATABASE_URL` to a disposable PostgreSQL
17 database. The script runs Go tests and vet, builds the policy wheel using
hash-pinned test requirements, then pulls the pinned Synapse image and tests
the wheel inside it against SQLite and a disposable PostgreSQL database
(using the test server credentials and creating/removing its own database). Generated wheel output stays in `dist/tc-controller`.

Publishing a component release does not deploy or promote an environment.
Salt Pillar selects the published image for deployment, and Salt SSH pulls it
on the target host; image builds run in GitHub Actions.
