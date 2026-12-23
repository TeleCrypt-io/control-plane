# TeleCrypt.io Controlplane

Public source for the Janitor and Plan services, plus the versioned Synapse policy
module. The public interfaces and package metadata are defined by the source and release assets.

The repository contains no payment credentials, billing migrations or populated runtime
configuration. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).

## Pricing transition boundaries

Plan uses ordinary MAS OIDC and forwards the user's current MAS access token to Cashier. A
Secure HttpOnly cookie carries an opaque random session ID. MAS access/refresh tokens and expiry
stay in a small in-memory server-side store; a per-session mutex serializes refresh only near
expiry. Origin validation precedes any POST session access, and POST handlers forward the access
token without a Plan-state preflight. Restarting Plan ends browser sessions. Same-origin logout
removes the local session and cookie even if MAS revocation fails. Session and transient OAuth
cookies use `Path=/plan`. OAuth callback cleanup precedes the response body. Plan
has no MAS-admin or Synapse-admin credential, and exposes team membership, fixed plan state and
billing links only. Cashier independently validates the forwarded token with MAS userinfo;
Plan cannot assert another user through an identity header. Only Janitor retains a Cashier service credential.
Sponsor account lock and unlock actions are not part of Plan.
Plan posts the selected fixed tier, billing email and billing country to Cashier's authenticated
`POST /internal/cashier/checkout` endpoint. Cashier creates the Dodo subscription, commits the
buyer binding and only then returns its payment link. Plan holds no Dodo API key. `PLAN_BILLING_PORTAL_URL` supplies the hosted billing-management path. The checkout contract and provider configuration are documented in Cashier's README. Repeating the same pending tier resumes its committed link;
a competing tier or manageable subscription is rejected by Cashier.

Attached members have a self-service `/plan/members/leave` action. Plan forwards the user's access token with the member-removal command;
Cashier is responsible for allowing only the caller's own membership and for enforcing that the
billing owner cannot leave their own team.

Janitor is a scheduled one-shot process with MAS administration only. It completes pending
MAS deactivation/erasure requested by Cashier and emails signup digests. Cashier owns its
in-process maintenance loop, suspension, usage polling and bulk media deletion. The daily digest
uses a rolling 24-hour window at each run and reports accounts created within that window, including accounts without email. It has no persistent reporting cursor or catch-up guarantee for missed runs. Janitor has no
Synapse client, credential, storage sweep or billing relay.

Cashier rechecks current Synapse administrators and configured protected identities before returning due removals. Janitor follows the bounded feed's `next_after` cursor until empty; no single response grows with the total population. Missing MAS accounts are reported as unresolved discrepancies, never treated as proof of Synapse deactivation. Cashier independently reconciles exact native Synapse state on its next maintenance sweep. Janitor has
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
Free message limits use native Synapse `rc_message`. Cashier sets or clears native per-user
message-rate overrides when projecting Paid or Free access; the policy has no rate-limit hook.

The policy has no outbound HTTP client or Cashier credential. Cashier refreshes usage from
Synapse's native aggregate statistics during maintenance; Plan reads stored snapshots.

All file deletion, including cancelled uploads, uses the synchronous owner-only endpoint first.
Only after physical deletion succeeds does the client redact the attachment event. There is no
redaction hook, event-store scanner, background deletion queue or nightly media sweep. Physical filesystem work completes in the awaited Twisted threadpool before asynchronous
Synapse metadata cleanup removes uploader ownership, keeping failed deletions retryable.
The original bytes, thumbnails and metadata must be absent before success is returned.
An authenticated uploader deletes local media with
`DELETE /_matrix/client/unstable/io.telecrypt/media/{media_id}`. Synapse authenticates
an ordinary Matrix user token; only the exact stored uploader may delete it. The endpoint
uses the same verified original/thumbnail deletion helper: owner success is 200, another
user receives 403, malformed or unsupported ordinary media IDs 400 (`M_INVALID_PARAM`), absent ordinary media 404 (`M_NOT_FOUND`), and no credential 401. A physical deletion failure returns retryable 503; if bytes were removed but metadata cleanup failed, the 503 explicitly describes unconfirmed metadata cleanup; failed metadata transactions retain ownership for retry. Paid-only Storage room creation returns `M_FORBIDDEN` with the reason `org.telecrypt.reason: paid_storage_required`. Stock Synapse's leaf client
router requires registering the module at `/_telecrypt/media`; Matrix HAProxy maps only
the public client path above to it. Admin paths remain private.

## Private service endpoints

Janitor requires `MAS_ADMIN_URL`. Plan uses the mounted HAProxy Unix socket for Cashier and ordinary MAS token/revocation calls, and serves HTTP on its own Unix socket. Its dedicated pod has no network access.
Both point at the Matrix host's private ingress. Plan has no administrative
credentials. Set `modules[].module` to `tc_controller.TcController` with an empty config,
and `max_upload_size: 128M`. Salt installs the released standalone module using its SHA-256
source hash and mounts it read-only into pinned stock Synapse. All original and thumbnail deletion and filesystem checks use Twisted's threadpool; the HTTP response still waits for deletion.
Nothing is built on deployment VMs.

## Checks and releases

GitHub Actions runs the Go and policy checks on pull requests and pushes to
`main`. Pushing an annotated numeric `X.Y.Z` tag runs those checks, builds and
publishes the control-plane image to GHCR, smoke-tests the published image,
then creates a GitHub release containing only the standalone
`__init__.py` policy module and SHA-256 digest. GitHub native artifact attestations cover the image and policy assets. The workflow verifies the standalone module checksum, tag object, and
source commit and serializes publication for each tag.

The checks can also run locally with `scripts/check.sh`. Install the selected Go toolchain and Docker (or set `CONTAINER_ENGINE=podman`); set `TEST_DATABASE_URL` to a disposable PostgreSQL 17 database with database-creation permission. The script runs Go race tests and vet, then loads the standalone source directly inside the pinned stock Synapse image against SQLite and a disposable PostgreSQL database. The test inherits the supplied connection URL and creates/removes its own isolated database. No wheel is built or installed. Generated standalone assets stay in `dist/tc-controller`; release names remain `__init__.py` and `__init__.py.sha256`, with GitHub artifact attestations.

Plan uses Cashier's explicit `plan.state` and `can_attach_member` capabilities. Grace is displayed separately from an active subscription; Free teams have no attachment form. Billing ownership is independent of current membership: a recovered separate subscription remains visible through an explicit resolution message and portal link. Plan's Cashier HTTP client allows 35 seconds, beyond Cashier's 25-second serving budget. Ambiguous failures refresh the authoritative overview before retrying; definitive billing-input errors retain the form. Native forms use POST and unsupported non-JSON submissions are safely rejected without placing inputs in URLs.

Publishing a component release does not deploy or promote an environment.
Salt Pillar selects the published image for deployment, and Salt SSH pulls it
on the target host; image builds run in GitHub Actions.
