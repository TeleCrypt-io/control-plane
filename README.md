# TeleCrypt.io Controlplane

Public source for the Registration, Janitor and Plan services, plus the versioned Synapse policy
wheel. The public interfaces and package metadata are defined by the source and release assets.

The repository contains no payment credentials, billing migrations or populated runtime
configuration. See [`LICENSE`](./LICENSE) and [`NOTICE`](./NOTICE).

## Pricing transition boundaries

Plan uses ordinary MAS OIDC and its own bearer credential for the private Cashier contract. A signed,
secure HttpOnly cookie holds the MAS refresh token for at most seven days. Every protected request
introspects that token with Plan's ordinary client credentials; same-origin `POST /plan/logout`
revokes it before clearing the cookie. MAS outages prevent management actions and allow retries.
The session and transient OAuth cookies use `Path=/plan`. The former root-scoped session cookie
is deleted on Plan visits and login/logout; upgrading requires one fresh login. OAuth callback
cleanup is sent before the response body. MAS introspection and revocation use the same code in
Stage and Production; configure the ordinary Plan client and private MAS routes in both. Plan
has no MAS-admin or Synapse-admin credential, and exposes team membership, fixed plan state and
billing links only. Plan, Janitor, and Synapse receive distinct Cashier credentials; each process
must receive only its own credential.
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

Janitor is a scheduled one-shot process. It uses MAS and Synapse admin APIs for account
lifecycle work, its own bearer credential for Cashier's narrow lifecycle/reporting API, reads
Dodo once with a read-only key, and emails discrepancy reports without changing provider,
membership or billing state. It has no HTTP service or Cashier token exchange. Its daily 03:00 UTC run also asks Cashier to
reconcile stored bytes against complete Synapse media inventories. Cashier owns those ledger repairs
and quota projections; missed notifications recover on the next successful daily run, normally
within 24 hours. Account failures do not stop independent maintenance; any unfinished work fails
the run and retains its diagnostics.

Set `JANITOR_PROTECTED_MXIDS` to a comma-separated list of exact local managed identities in each
environment, including any user-backed Cashier administrator and LiveKit/appservice identities
that MAS enumerates. These accounts are skipped during lifecycle synchronization and before every
queued suspension, removal start and removal retry, including rows scheduled before the upgrade.
The list uses stable identities, not billing status or name-prefix guesses. Machine-only OAuth
clients do not appear in MAS user enumeration. List every managed user before enabling the sweep;
Janitor does not infer that an ordinary unpaid account is a service principal.

Registration logs only its finite failure code and safe upstream operation/status. Token-response
bodies and decoder body diagnostics never enter its service log.

Cashier owns the lifecycle timestamps and exposes only due actions and narrow command functions
to Janitor. The approved lifecycle rule is suspension after 48 hours for never-paid new accounts,
14 days of former-plan benefits after any loss of paid access including successful refunds, then
suspension, with removal eligibility after 90 days continuously suspended for every unpaid
account. The updated policy is being implemented in Cashier; Janitor executes Cashier's
authoritative due actions and does not invent a second clock. Paid entitlement restoration is
projected by Cashier's signed provider webhook. Operator MAS locks remain separate and are
never cleared by this run.

The `tc_controller.TcController` policy runs on stock upstream Synapse 1.166.0. It reads
native local `user_type` (`free`, `paid`, or `paid_over_quota`): only `paid` accounts may
upload, up to 128 MiB per file, or enable a Storage vault. Vaults use the state event
`org.matrix.msc3088.purpose`, state key `org.matrix.msc3089.data_tree`, with
`org.matrix.msc3088.enabled: true`. Both room creation and subsequent state events enforce
this capability. Rooms require encryption; plaintext messages and stickers are rejected.
Free message limits are 0.5/s with burst 10; paid and over-quota limits are 1/s with burst 20.

The policy sends media accounting to Cashier with its own bearer credential at the private
`/internal/cashier/file_upload_webhook` and `/internal/cashier/file_delete_webhook` routes.
The media spam callback collects candidates; a background lookup reports only committed local
originals, using their stored uploader and byte length. Failed or incomplete uploads are never
billed. Missed upload notifications recover through Cashier's daily inventory reconciliation.

Clients delete an attachment through a standard `m.room.redaction` targeting its event and
carrying `io.telecrypt.media_id` in `content`. Only ordinary local media IDs are accepted;
URL-preview cache IDs, remote media and paths are excluded. The redaction sender must be both
the attachment-event sender and the local media uploader. Room administration alone grants
no right to delete another user's bytes.

Deletion runs immediately in a background task and recovers shortly after startup and
nightly through Synapse's native background scheduler. The sweep reads persisted
`m.room.redaction` events carrying `io.telecrypt.media_id` from Synapse's own event store,
using the same query on SQLite and PostgreSQL. There is no separate journal, cursor or
module-owned persistent file. Every deletion rechecks the local sender, target room and
sender, and uploader metadata. It removes thumbnails with error reporting before
calling stock `MediaRepository.delete_local_media_ids`, preserving uploader metadata
for an ownership-verified retry if thumbnail cleanup fails.
The original, thumbnail directory and metadata must be absent before notifying Cashier.
Uploader metadata is required: sender/target matching alone cannot authorize orphan-file
cleanup after the uploader row has disappeared.
If Cashier is unavailable after deletion, Janitor's nightly full media-inventory
reconciliation repairs the accounting from Synapse's remaining media inventory.

## Private service endpoints

Janitor requires `MAS_ADMIN_URL` and `SYNAPSE_ADMIN_URL`. Plan requires
`MAS_INTERNAL_URL` for its ordinary OIDC calls and receives no administrative
credentials. Configure these URLs to the Matrix host's private ingress. The Synapse
module requires `cashier_internal_url` in its module configuration, pointing to
Cashier's private ingress. Configure `modules[].module` as `tc_controller.TcController`,
with only `cashier_internal_url` under `modules[].config`. When upgrading, remove
`pending_deletion_journal_path` from that block in the `infra-salt` homeserver template;
no module-owned journal directory is required. Set `max_upload_size: 128M`
in `homeserver.yaml` as well. Synapse receives only `CASHIER_SYNAPSE_TOKEN` (64 lowercase
hexadecimal characters), never the Plan or Janitor credentials.
Per-service bearer credentials remain distinct.
Plan and Registration listen on all container interfaces; Salt publishes their
ports only on host loopback behind the private application ingress.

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
