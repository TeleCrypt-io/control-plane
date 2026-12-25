import { afterEach, describe, expect, it, vi } from "vitest";
import { loadConfig } from "./config";
import { readTeamAccountData, SessionExpiredError } from "./matrix";
import { completeLoginIfCallback, logout, type Session } from "./oidc";
import {
  buildStaticCheckoutUrl,
  generateCheckoutRef,
  isValidLocalMXID,
  mergeCheckoutReference,
  normalizeLocalInputToMXID,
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

  it("revokes both refresh and access tokens on logout and retains session when revocation fails", async () => {
    const store = installSessionStorage();
    const session: Session = {
      userId: "@alice:telecrypt.io",
      accessToken: "acc-1",
      refreshToken: "ref-1",
      clientId: "cid",
      issuer: "https://backend.telecrypt.io/",
      revocationEndpoint: "https://backend.telecrypt.io/oauth2/revoke",
    };

    // Failure retains local session so user can retry or choose local sign-out.
    store.set("telecrypt-plan:session", JSON.stringify(session));
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("server error", { status: 502 })),
    );
    await expect(logout(session)).rejects.toThrow(/502/);
    expect(store.has("telecrypt-plan:session")).toBe(true);

    // Missing revocation endpoint also fails closed and retains local session.
    await expect(logout({ ...session, revocationEndpoint: undefined })).rejects.toThrow(/unavailable/i);
    expect(store.has("telecrypt-plan:session")).toBe(true);

    // Successful revocation clears local session after revoking both tokens.
    const calls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: string, init?: RequestInit) => {
        calls.push(String(init?.body));
        return new Response("", { status: 200 });
      }),
    );
    await logout(session);
    expect(calls).toHaveLength(2);
    expect(calls.some((c) => c.includes("token=ref-1"))).toBe(true);
    expect(calls.some((c) => c.includes("token=acc-1"))).toBe(true);
    expect(store.has("telecrypt-plan:session")).toBe(false);
  });

  it("enforces allowed deployment profiles, https portal URL, and rejects stage+live", () => {
    expect(loadConfig({ VITE_SERVER_NAME: "stage.telecrypt.io", VITE_BILLING_ENVIRONMENT: "test" }).billingEnvironment).toBe("test");
    expect(loadConfig({ VITE_SERVER_NAME: "telecrypt.io", VITE_BILLING_ENVIRONMENT: "test" }).billingEnvironment).toBe("test");
    expect(loadConfig({ VITE_SERVER_NAME: "telecrypt.io", VITE_BILLING_ENVIRONMENT: "live" }).billingEnvironment).toBe("live");
    expect(
      loadConfig({
        VITE_SERVER_NAME: "telecrypt.io",
        VITE_BILLING_ENVIRONMENT: "test",
        VITE_DODO_PORTAL_URL: "https://test.customer.dodopayments.com/login/bus_123",
      }).dodoPortalUrl,
    ).toBe("https://test.customer.dodopayments.com/login/bus_123");
    expect(() =>
      loadConfig({
        VITE_SERVER_NAME: "telecrypt.io",
        VITE_BILLING_ENVIRONMENT: "test",
        VITE_DODO_PORTAL_URL: "javascript:alert(1)",
      }),
    ).toThrow(/https/i);
    expect(() =>
      loadConfig({
        VITE_SERVER_NAME: "telecrypt.io",
        VITE_BILLING_ENVIRONMENT: "test",
        VITE_DODO_PORTAL_URL: "http://insecure.example/login",
      }),
    ).toThrow(/https/i);
    expect(() => loadConfig({ VITE_SERVER_NAME: "stage.telecrypt.io", VITE_BILLING_ENVIRONMENT: "live" })).toThrow(/profile/i);
    expect(() => loadConfig({ VITE_SERVER_NAME: "example.invalid", VITE_BILLING_ENVIRONMENT: "test" })).toThrow(/profile/i);
  });

  it("clears cached OIDC client_id when MAS rejects it with invalid_client", async () => {
    const sess = installSessionStorage();
    const local = new Map<string, string>();
    vi.stubGlobal("localStorage", {
      getItem: (k: string) => local.get(k) ?? null,
      setItem: (k: string, v: string) => {
        local.set(k, v);
      },
      removeItem: (k: string) => {
        local.delete(k);
      },
    });
    vi.stubGlobal("document", { title: "Plan" });
    vi.stubGlobal("window", {
      location: { origin: "https://plan.telecrypt.io", pathname: "/", search: "?code=abc&state=st-1" },
      history: { replaceState: vi.fn() },
    });
    const cacheKey = "telecrypt-plan:client:https://backend.stage.telecrypt.io/:https://plan.telecrypt.io/";
    local.set(cacheKey, "stale-client-id");
    sess.set(
      "telecrypt-plan:oidc-pending",
      JSON.stringify({
        verifier: "ver",
        state: "st-1",
        clientId: "stale-client-id",
        redirectUri: "https://plan.telecrypt.io/",
        issuer: "https://backend.stage.telecrypt.io/",
      }),
    );
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(
          new Response(
            JSON.stringify({
              issuer: "https://backend.stage.telecrypt.io/",
              authorization_endpoint: "https://backend.stage.telecrypt.io/auth/authorize",
              token_endpoint: "https://backend.stage.telecrypt.io/auth/token",
            }),
            { status: 200 },
          ),
        )
        .mockResolvedValueOnce(new Response(JSON.stringify({ error: "invalid_client" }), { status: 400 })),
    );
    await expect(completeLoginIfCallback("https://backend.stage.telecrypt.io")).rejects.toThrow(/400/);
    expect(local.has(cacheKey)).toBe(false);
  });

  it("rejects duplicate product IDs, preserves session on transient 5xx refresh, revokes on callback failure, and merges pending checkout refs", async () => {
    expect(() =>
      loadConfig({
        VITE_SERVER_NAME: "telecrypt.io",
        VITE_BILLING_ENVIRONMENT: "test",
        VITE_DODO_PRODUCT_ID_TEAM: "pdt_dup",
        VITE_DODO_PRODUCT_ID_BUSINESS: "pdt_dup",
      }),
    ).toThrow(/duplicate/i);

    // Multi-ref checkout append retains recent refs while trimming expired ones.
    const now = Date.parse("2026-12-25T12:00:00Z");
    const first = { ref: "ref-1-0123456789abcdef", product_id: "pdt_team", created_at: "2026-12-25T11:00:00Z" };
    const second = { ref: "ref-2-0123456789abcdef", product_id: "pdt_business", created_at: "2026-12-25T11:30:00Z" };
    const merged = mergeCheckoutReference(first, second, now);
    expect(merged.ref).toBe(second.ref);
    expect(merged.refs?.map((r) => r.ref)).toEqual([second.ref, first.ref]);

    // Signed-out unlock URL omits metadata_checkout_ref and normalizes bare username.
    expect(normalizeLocalInputToMXID("alice", "telecrypt.io")).toBe("@alice:telecrypt.io");
    const unlockUrl = new URL(
      buildStaticCheckoutUrl("https://test.checkout.dodopayments.com/buy/", "pdt_team", "@alice:telecrypt.io"),
    );
    expect(unlockUrl.searchParams.get("metadata_user")).toBe("@alice:telecrypt.io");
    expect(unlockUrl.searchParams.has("metadata_checkout_ref")).toBe(false);

    // Transient 503 during token refresh must NOT clear the stored session.
    const store = installSessionStorage();
    const session: Session = {
      userId: "@alice:telecrypt.io",
      accessToken: "expired-token",
      refreshToken: "refresh-1",
      clientId: "cid",
      issuer: "https://backend.telecrypt.io/",
      tokenEndpoint: "https://backend.telecrypt.io/oauth2/token",
      revocationEndpoint: "https://backend.telecrypt.io/oauth2/revoke",
    };
    store.set("telecrypt-plan:session", JSON.stringify(session));
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValueOnce(new Response("unauthorized", { status: 401 }))
        .mockResolvedValueOnce(new Response("unavailable", { status: 503 })),
    );
    await expect(readTeamAccountData("https://backend.telecrypt.io", session)).rejects.toThrow(/503/);
    expect(store.has("telecrypt-plan:session")).toBe(true);

    // Callback whoami failure revokes newly obtained tokens.
    const revoked: string[] = [];
    vi.stubGlobal("document", { title: "Plan" });
    vi.stubGlobal("window", {
      location: { origin: "https://plan.telecrypt.io", pathname: "/", search: "?code=abc&state=st-2" },
      history: { replaceState: vi.fn() },
    });
    store.set(
      "telecrypt-plan:oidc-pending",
      JSON.stringify({
        verifier: "ver",
        state: "st-2",
        clientId: "cid",
        redirectUri: "https://plan.telecrypt.io/",
        issuer: "https://backend.telecrypt.io/",
      }),
    );
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string, init?: RequestInit) => {
        if (url.endsWith("/openid-configuration")) {
          return new Response(
            JSON.stringify({
              issuer: "https://backend.telecrypt.io/",
              authorization_endpoint: "https://backend.telecrypt.io/authorize",
              token_endpoint: "https://backend.telecrypt.io/oauth2/token",
              revocation_endpoint: "https://backend.telecrypt.io/oauth2/revoke",
            }),
            { status: 200 },
          );
        }
        if (url.endsWith("/oauth2/token")) {
          return new Response(JSON.stringify({ access_token: "new-acc", refresh_token: "new-ref" }), { status: 200 });
        }
        if (url.endsWith("/whoami")) {
          return new Response("upstream down", { status: 502 });
        }
        if (url.endsWith("/oauth2/revoke")) {
          revoked.push(String(init?.body));
          return new Response("", { status: 200 });
        }
        return new Response("not found", { status: 404 });
      }),
    );
    await expect(completeLoginIfCallback("https://backend.telecrypt.io")).rejects.toThrow(/502/);
    expect(revoked).toHaveLength(2);
  });
});
