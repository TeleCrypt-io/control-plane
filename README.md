# TeleCrypt.io Controlplane

Public source for the Registration, Janitor and Plan services, plus the versioned Synapse policy
wheel. The public interfaces and package metadata are defined by the source and release assets.

The repository contains no payment credentials, billing migrations or populated runtime
configuration. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).

## Pricing transition boundaries

Plan uses ordinary MAS OIDC and forwards the user's current MAS access token to Cashier. A signed,
secure HttpOnly cookie holds the MAS refresh token for at most seven days. Every protected request
introspects that token with Plan's ordinary client credentials, obtains a fresh access token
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
own maintenance timer, suspension, usage polling and bulk media deletion. Janitor has no
Synapse client, credential, storage sweep or billing relay.

Set `JANITOR_PROTECTED_MXIDS` to exact local managed identities. Janitor always protects
`cashier-admin` independently of that configuration. It checks exclusions before every
queued account cleanup, including retries scheduled before an upgrade.

Registration logs only its finite failure code and safe upstream operation/status. Token-response
bodies and decoder body diagnostics never enter its service log.

Cashier owns the lifecycle timestamps and exposes only due actions and narrow command functions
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
Free message limits are 0.5/s with burst 10; paid and over-quota limits are 1/s with burst 20.

The policy has no outbound HTTP client or Cashier credential. Cashier reads current usage
from Synapse's native media statistics, both during maintenance and live Plan queries.

Clients delete an attachment through a standard `m.room.redaction` targeting its event and
carrying `io.telecrypt.media_id` in `content`. Only ordinary local media IDs are accepted;
URL-preview cache IDs, remote media and paths are excluded. The redaction sender must be both
the attachment-event sender and the local media uploader. Room administration alone grants
no right to delete another user's bytes.

Deletion runs immediately in a background task and recovers shortly after startup and
nightly through Synapse's native background scheduler. The sweep reads persisted
`m.room.redaction` events carrying `io.telecrypt.media_id` from Synapse's own event store,
within the last 30 days by default (`redaction_lookback_days`), using the same query on
SQLite and PostgreSQL. There is no separate journal, cursor or
module-owned persistent file. Every deletion rechecks the local sender, target room and
sender, and uploader metadata. It removes thumbnails with error reporting before
calling stock `MediaRepository.delete_local_media_ids`, preserving uploader metadata
for an ownership-verified retry if thumbnail cleanup fails.
The original, thumbnail directory and metadata must all be absent before reporting success.
Uploader metadata is required: sender/target matching alone cannot authorize orphan-file
cleanup after the uploader row has disappeared.
An authenticated uploader can also delete unattached local media with
`DELETE /_matrix/client/unstable/io.telecrypt/media/{media_id}`. Synapse authenticates
an ordinary Matrix user token; only the exact stored uploader may delete it. The endpoint
uses the same verified original/thumbnail deletion helper: owner success is 200, another
user receives 403, missing media 404, and no credential 401. Stock Synapse's leaf client
router requires registering the module at `/_telecrypt/media`; Matrix HAProxy maps only
the public client path above to it. Admin paths remain private.

## Private service endpoints

Janitor requires `MAS_ADMIN_URL`. Plan requires `MAS_INTERNAL_URL` for ordinary OIDC calls.
Both point at the Matrix host's private ingress. Plan and Registration have no administrative
credentials. The module needs only `redaction_lookback_days` under `modules[].config`;
set `modules[].module` to `tc_controller.TcController` and `max_upload_size: 128M`.
Salt verifies and extracts the published wheel and mounts it read-only into pinned stock
Synapse with `PYTHONPATH` pointing at that directory. Nothing is built on deployment VMs.

## Checks and releases

GitHub Actions runs the Go and policy checks on pull requests and pushes to
`main`. Pushing an annotated numeric `X.Y.Z` tag runs those checks, builds and
publishes the control-plane image to GHCR, smoke-tests the published image,
then creates a GitHub release containing the tested policy wheel and an image
digest binding. The workflow verifies the wheel checksum, tag object, and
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
