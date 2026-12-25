export interface OidcMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint?: string;
  revocation_endpoint?: string;
}

export interface Session {
  userId: string;
  accessToken: string;
  refreshToken?: string;
  clientId: string;
  issuer: string;
  tokenEndpoint?: string;
  revocationEndpoint?: string;
}

const SESSION_KEY = "telecrypt-plan:session";
const PENDING_KEY = "telecrypt-plan:oidc-pending";
const CLIENT_PREFIX = "telecrypt-plan:client:";

function base64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomToken(numBytes = 32): string {
  const bytes = new Uint8Array(numBytes);
  crypto.getRandomValues(bytes);
  return base64Url(bytes);
}

async function sha256Challenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64Url(new Uint8Array(digest));
}

export function currentRedirectUri(): string {
  return `${window.location.origin}${window.location.pathname}`;
}

export async function discoverOidc(backendOrigin: string): Promise<OidcMetadata> {
  const res = await fetch(`${backendOrigin}/.well-known/openid-configuration`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) throw new Error(`OIDC discovery failed (${res.status})`);
  const meta = (await res.json()) as OidcMetadata;
  const expected = new URL(backendOrigin).origin;
  for (const endpoint of [meta.authorization_endpoint, meta.token_endpoint, meta.registration_endpoint, meta.revocation_endpoint]) {
    if (endpoint && new URL(endpoint).origin !== expected) {
      throw new Error("OIDC endpoint origin mismatch");
    }
  }
  return meta;
}

function clientCacheKey(issuer: string, redirectUri: string): string {
  return `${CLIENT_PREFIX}${issuer}:${redirectUri}`;
}

function clearCachedClientId(issuer: string, redirectUri: string): void {
  localStorage.removeItem(clientCacheKey(issuer, redirectUri));
}

async function getOrRegisterClientId(meta: OidcMetadata, redirectUri: string): Promise<string> {
  const cacheKey = clientCacheKey(meta.issuer, redirectUri);
  const cached = localStorage.getItem(cacheKey);
  if (cached) return cached;
  if (!meta.registration_endpoint) {
    throw new Error("MAS dynamic client registration endpoint is unavailable");
  }
  const res = await fetch(meta.registration_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      client_name: "TeleCrypt Plan",
      client_uri: window.location.origin,
      redirect_uris: [redirectUri],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      application_type: "web",
    }),
  });
  if (!res.ok) throw new Error(`OIDC client registration failed (${res.status})`);
  const reg = (await res.json()) as { client_id?: string };
  if (!reg.client_id) throw new Error("OIDC registration returned no client_id");
  localStorage.setItem(cacheKey, reg.client_id);
  return reg.client_id;
}

export async function startLogin(backendOrigin: string): Promise<void> {
  const meta = await discoverOidc(backendOrigin);
  const redirectUri = currentRedirectUri();
  const clientId = await getOrRegisterClientId(meta, redirectUri);
  const verifier = randomToken(32);
  const state = randomToken(24);
  const challenge = await sha256Challenge(verifier);
  sessionStorage.setItem(
    PENDING_KEY,
    JSON.stringify({ verifier, state, clientId, redirectUri, issuer: meta.issuer }),
  );
  const authUrl = new URL(meta.authorization_endpoint);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("scope", "openid urn:matrix:org.matrix.msc2967.client:api:*");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge", challenge);
  authUrl.searchParams.set("code_challenge_method", "S256");
  window.location.assign(authUrl.toString());
}

export async function completeLoginIfCallback(backendOrigin: string): Promise<Session | null> {
  const params = new URLSearchParams(window.location.search);
  const code = params.get("code");
  const state = params.get("state");
  const error = params.get("error");
  if (!code && !error) return null;

  // Scrub OAuth parameters from the URL immediately.
  window.history.replaceState({}, document.title, currentRedirectUri());
  const rawPending = sessionStorage.getItem(PENDING_KEY);
  sessionStorage.removeItem(PENDING_KEY);
  interface PendingLogin {
    verifier: string;
    state: string;
    clientId: string;
    redirectUri: string;
    issuer: string;
  }
  let pending: PendingLogin | null = null;
  if (rawPending) {
    try {
      pending = JSON.parse(rawPending) as PendingLogin;
    } catch {
      pending = null;
    }
  }
  if (error) {
    if (pending && (error === "invalid_client" || error === "unauthorized_client")) {
      clearCachedClientId(pending.issuer, pending.redirectUri);
    }
    throw new Error(error === "access_denied" ? "Sign-in was cancelled." : "Sign-in failed.");
  }
  if (!pending) throw new Error("Missing pending sign-in state.");
  if (!state || state !== pending.state) throw new Error("Sign-in state mismatch.");

  const meta = await discoverOidc(backendOrigin);
  if (meta.issuer !== pending.issuer) throw new Error("OIDC issuer mismatch.");

  const tokenRes = await fetch(meta.token_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: code!,
      redirect_uri: pending.redirectUri,
      client_id: pending.clientId,
      code_verifier: pending.verifier,
    }),
  });
  if (!tokenRes.ok) {
    const errBody = (await tokenRes.json().catch(() => null)) as { error?: string } | null;
    if (
      (tokenRes.status === 400 || tokenRes.status === 401) &&
      (errBody?.error === "invalid_client" || errBody?.error === "unauthorized_client")
    ) {
      clearCachedClientId(pending.issuer, pending.redirectUri);
    }
    throw new Error(`Token exchange failed (${tokenRes.status})`);
  }
  const tokens = (await tokenRes.json()) as { access_token?: string; refresh_token?: string };
  if (!tokens.access_token) throw new Error("Token exchange returned no access_token");

  const revokeNewlyIssued = async () => {
    if (!meta.revocation_endpoint) return;
    const issued = [tokens.refresh_token, tokens.access_token].filter((t): t is string => Boolean(t));
    await Promise.all(
      issued.map((token) =>
        fetch(meta.revocation_endpoint!, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ token, client_id: pending!.clientId }),
        }).catch(() => undefined),
      ),
    );
  };

  try {
    const whoRes = await fetch(`${backendOrigin}/_matrix/client/v3/account/whoami`, {
      headers: { Authorization: `Bearer ${tokens.access_token}`, Accept: "application/json" },
    });
    if (!whoRes.ok) throw new Error(`Matrix identity check failed (${whoRes.status})`);
    const who = (await whoRes.json()) as { user_id?: string };
    if (!who.user_id) throw new Error("Matrix whoami returned no user_id");

    const session: Session = {
      userId: who.user_id,
      accessToken: tokens.access_token,
      refreshToken: tokens.refresh_token,
      clientId: pending.clientId,
      issuer: meta.issuer,
      tokenEndpoint: meta.token_endpoint,
      revocationEndpoint: meta.revocation_endpoint,
    };
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
    return session;
  } catch (err) {
    await revokeNewlyIssued();
    throw err;
  }
}

export function clearSession(): void {
  sessionStorage.removeItem(SESSION_KEY);
  sessionStorage.removeItem(PENDING_KEY);
}

export async function refreshSession(backendOrigin: string, session: Session): Promise<Session | null> {
  if (!session.refreshToken) {
    clearSession();
    return null;
  }
  let tokenEndpoint = session.tokenEndpoint;
  let revocationEndpoint = session.revocationEndpoint;
  if (!tokenEndpoint) {
    const meta = await discoverOidc(backendOrigin);
    if (meta.issuer !== session.issuer) {
      clearSession();
      return null;
    }
    tokenEndpoint = meta.token_endpoint;
    revocationEndpoint = revocationEndpoint ?? meta.revocation_endpoint;
  }
  const res = await fetch(tokenEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: session.refreshToken,
      client_id: session.clientId,
    }),
  });
  if (!res.ok) {
    const errBody = (await res.json().catch(() => null)) as { error?: string } | null;
    const isAuthRejection = res.status === 400 || res.status === 401;
    if (isAuthRejection && (errBody?.error === "invalid_client" || errBody?.error === "unauthorized_client")) {
      clearCachedClientId(session.issuer, currentRedirectUri());
    }
    if (isAuthRejection) {
      clearSession();
      return null;
    }
    // Preserve session on temporary 5xx/rate-limit provider errors so the user can retry.
    throw new Error(`Temporary authentication error (${res.status}). Please retry.`);
  }
  const tokens = (await res.json()) as { access_token?: string; refresh_token?: string };
  if (!tokens.access_token) {
    throw new Error("Token refresh returned an incomplete response. Please retry.");
  }
  const updated: Session = {
    ...session,
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token ?? session.refreshToken,
    tokenEndpoint,
    revocationEndpoint,
  };
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(updated));
  return updated;
}

export function loadSession(): Session | null {
  const raw = sessionStorage.getItem(SESSION_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as Session;
  } catch {
    sessionStorage.removeItem(SESSION_KEY);
    return null;
  }
}

export async function logout(session: Session): Promise<void> {
  if (!session.revocationEndpoint) {
    throw new Error("Server sign-out could not be confirmed: revocation endpoint is unavailable.");
  }
  const tokens = [session.refreshToken, session.accessToken].filter((t): t is string => Boolean(t));
  const failures: string[] = [];
  await Promise.all(
    tokens.map(async (token) => {
      try {
        const res = await fetch(session.revocationEndpoint!, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            token,
            client_id: session.clientId,
          }),
        });
        if (!res.ok) {
          failures.push(`HTTP ${res.status}`);
        }
      } catch (err) {
        failures.push(err instanceof Error ? err.message : "network error");
      }
    }),
  );
  if (failures.length > 0) {
    throw new Error(`Server sign-out failed (${failures.join(", ")}). Retry or clear this browser session locally.`);
  }
  clearSession();
}
