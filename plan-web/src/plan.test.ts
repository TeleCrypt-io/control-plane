import { afterEach, describe, expect, it, vi } from "vitest";
import { loadConfig } from "./config";
import { readTeamAccountData, SessionExpiredError } from "./matrix";
import { logout, type Session } from "./oidc";
import {
  buildStaticCheckoutUrl,
  generateCheckoutRef,
  isValidLocalMXID,
  normalizeMembers,
  normalizeOwner,
} from "./plan";

function installSessionStorage() {
  const store = new Map<string, string>();
  const storage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => {
      store.set(k, v);
    },
    removeItem: (k: string) => {
      store.delete(k);
    },
  };
  vi.stubGlobal("sessionStorage", storage);
  return store;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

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

  it("refreshes expired access tokens on 401 and throws SessionExpiredError when refresh fails", async () => {
    installSessionStorage();
    const session: Session = {
      userId: "@alice:telecrypt.io",
      accessToken: "expired-token",
      refreshToken: "refresh-1",
      clientId: "cid",
      issuer: "https://backend.telecrypt.io/",
      tokenEndpoint: "https://backend.telecrypt.io/oauth2/token",
      revocationEndpoint: "https://backend.telecrypt.io/oauth2/revoke",
    };

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response("unauthorized", { status: 401 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ access_token: "fresh-token", refresh_token: "refresh-2" }), { status: 200 }),
      )
      .mockResolvedValueOnce(new Response(JSON.stringify({ members: ["@bob:telecrypt.io"] }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    const updated: Session[] = [];
    const data = await readTeamAccountData("https://backend.telecrypt.io", session, (next) => {
      updated.push(next);
    });
    expect(data).toEqual({ members: ["@bob:telecrypt.io"] });
    expect(updated[0]?.accessToken).toBe("fresh-token");
    expect(updated[0]?.refreshToken).toBe("refresh-2");

    // Failed refresh clears session and raises SessionExpiredError.
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(new Response("unauthorized", { status: 401 }))
        .mockResolvedValueOnce(new Response("invalid_grant", { status: 400 })),
    );
    await expect(readTeamAccountData("https://backend.telecrypt.io", session)).rejects.toBeInstanceOf(SessionExpiredError);
  });

  it("revokes both refresh and access tokens on logout", async () => {
    installSessionStorage();
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        calls.push(String(init?.body));
        return new Response("", { status: 200 });
      }),
    );
    await logout({
      userId: "@alice:telecrypt.io",
      accessToken: "acc-1",
      refreshToken: "ref-1",
      clientId: "cid",
      issuer: "https://backend.telecrypt.io/",
      revocationEndpoint: "https://backend.telecrypt.io/oauth2/revoke",
    });
    expect(calls).toHaveLength(2);
    expect(calls.some((c) => c.includes("token=ref-1"))).toBe(true);
    expect(calls.some((c) => c.includes("token=acc-1"))).toBe(true);
  });
});
