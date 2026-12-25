# TeleCrypt Control Plane

This repository owns TeleCrypt's consolidated, zero-database control-plane services:

- **Cashier (`cmd/controlplane cashier`):** Private webhook-only Dodo Payments worker colocated on the Matrix host. Verifies signed Dodo webhooks, binds subscriptions via private Matrix checkout references (`io.telecrypt.checkout`) into Synapse `external_ids`, updates Synapse `user_type` (`free`, `team`, `business`, `business_plus`, `max`), and unlocks `billing_locked` accounts in MAS immediately on recovery. Never serves browser traffic.
- **Janitor (`cmd/controlplane janitor`):** Scheduled one-shot lifecycle worker using MAS `created_at`/`locked_at` and Synapse `user_type` (`billing_locked`) for 48-hour unpaid locking, 90-day permanent removal + media cleanup, and the optional rolling 24-hour signup digest.
- **Synapse policy module (`synapse-policy/__init__.py`):** Standalone `tc_controller.TcController` mounted read-only into pinned stock upstream Synapse (`v1.166.0`). Enforces paid tiers, mutual-consent teams (`io.telecrypt.team`), seat limits, live team upload quotas directly against Synapse's media datastore, mandatory room encryption, and synchronous owner-only media deletion.
- **Static Plan Web (`plan-web/`):** Unprivileged static browser app published to GitHub Pages (`plan.telecrypt.io`). Uses MAS OIDC PKCE and standard Matrix Client-Server `account_data` to manage mutual-consent teams and launch static Dodo Payment Links / Dodo Customer Portal.

## Local checks

```sh
TEST_DATABASE_URL="postgres://..." ./scripts/check.sh
```
