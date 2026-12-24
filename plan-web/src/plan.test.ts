import { describe, expect, it } from "vitest";
import { loadConfig } from "./config";
import {
  buildStaticCheckoutUrl,
  generateCheckoutRef,
  isValidLocalMXID,
  normalizeMembers,
  normalizeOwner,
} from "./plan";

describe("plan helpers", () => {
  it("validates local MXIDs strictly for the configured server", () => {
    expect(isValidLocalMXID("@alice:telecrypt.io", "telecrypt.io")).toBe(true);
    expect(isValidLocalMXID("@alice:other.example", "telecrypt.io")).toBe(false);
    expect(isValidLocalMXID("alice:telecrypt.io", "telecrypt.io")).toBe(false);
    expect(isValidLocalMXID("@ALICE:telecrypt.io", "telecrypt.io")).toBe(false);
  });

  it("normalizes deduplicated team members excluding self and foreign accounts", () => {
    expect(
      normalizeMembers(
        ["@alice:telecrypt.io", "@bob:telecrypt.io", "@bob:telecrypt.io", "@remote:evil.test", " @carol:telecrypt.io "],
        "@alice:telecrypt.io",
        "telecrypt.io",
      ),
    ).toEqual(["@bob:telecrypt.io", "@carol:telecrypt.io"]);
    expect(normalizeOwner("@alice:telecrypt.io", "@alice:telecrypt.io", "telecrypt.io")).toBe("");
    expect(normalizeOwner("@owner:telecrypt.io", "@bob:telecrypt.io", "telecrypt.io")).toBe("@owner:telecrypt.io");
  });

  it("builds static Dodo checkout links with metadata_user and metadata_checkout_ref", () => {
    const ref = generateCheckoutRef();
    expect(ref).toMatch(/^[0-9a-f]{64}$/);
    const cfg = loadConfig({
      VITE_SERVER_NAME: "stage.telecrypt.io",
      VITE_BILLING_ENVIRONMENT: "test",
      VITE_DODO_PRODUCT_ID_TEAM: "pdt_team_123",
    });
    const url = new URL(
      buildStaticCheckoutUrl(cfg.dodoCheckoutBase, "pdt_team_123", "@alice:stage.telecrypt.io", ref, "https://plan.telecrypt.io/"),
    );
    expect(url.origin).toBe("https://test.checkout.dodopayments.com");
    expect(url.pathname).toBe("/buy/pdt_team_123");
    expect(url.searchParams.get("metadata_user")).toBe("@alice:stage.telecrypt.io");
    expect(url.searchParams.get("metadata_checkout_ref")).toBe(ref);
    expect(url.searchParams.get("redirect_url")).toBe("https://plan.telecrypt.io/");
  });
});
