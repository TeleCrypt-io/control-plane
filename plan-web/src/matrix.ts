import { refreshSession, type Session } from "./oidc";
import {
  CHECKOUT_ACCOUNT_DATA_TYPE,
  mergeCheckoutReference,
  TEAM_ACCOUNT_DATA_TYPE,
  type CheckoutAccountData,
  type CheckoutReference,
  type TeamAccountData,
} from "./plan";

export class SessionExpiredError extends Error {
  constructor() {
    super("Your session expired. Please sign in again.");
    this.name = "SessionExpiredError";
  }
}

async function matrixFetch(
  backendOrigin: string,
  session: Session,
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string },
  onSessionUpdate?: (next: Session) => void,
): Promise<Response> {
  const send = (accessToken: string) =>
    fetch(url, {
      method: init.method ?? "GET",
      headers: { ...init.headers, Authorization: `Bearer ${accessToken}` },
      body: init.body,
    });

  const res = await send(session.accessToken);
  if (res.status !== 401) return res;

  const refreshed = await refreshSession(backendOrigin, session);
  if (!refreshed) throw new SessionExpiredError();
  onSessionUpdate?.(refreshed);
  const retried = await send(refreshed.accessToken);
  if (retried.status === 401) throw new SessionExpiredError();
  return retried;
}

export async function readTeamAccountData(
  backendOrigin: string,
  session: Session,
  onSessionUpdate?: (next: Session) => void,
): Promise<TeamAccountData> {
  const url = `${backendOrigin}/_matrix/client/v3/user/${encodeURIComponent(session.userId)}/account_data/${encodeURIComponent(TEAM_ACCOUNT_DATA_TYPE)}`;
  const res = await matrixFetch(backendOrigin, session, url, { headers: { Accept: "application/json" } }, onSessionUpdate);
  if (res.status === 404) return {};
  if (!res.ok) throw new Error(`Could not load team settings (${res.status})`);
  return (await res.json()) as TeamAccountData;
}

export async function writeTeamAccountData(
  backendOrigin: string,
  session: Session,
  data: TeamAccountData,
  onSessionUpdate?: (next: Session) => void,
): Promise<void> {
  const url = `${backendOrigin}/_matrix/client/v3/user/${encodeURIComponent(session.userId)}/account_data/${encodeURIComponent(TEAM_ACCOUNT_DATA_TYPE)}`;
  const res = await matrixFetch(
    backendOrigin,
    session,
    url,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
    },
    onSessionUpdate,
  );
  if (!res.ok) throw new Error(`Could not save team settings (${res.status})`);
}

export async function writeCheckoutReference(
  backendOrigin: string,
  session: Session,
  ref: CheckoutReference,
  onSessionUpdate?: (next: Session) => void,
): Promise<CheckoutAccountData> {
  const url = `${backendOrigin}/_matrix/client/v3/user/${encodeURIComponent(session.userId)}/account_data/${encodeURIComponent(CHECKOUT_ACCOUNT_DATA_TYPE)}`;
  let currentSession = session;
  const track = (next: Session) => {
    currentSession = next;
    onSessionUpdate?.(next);
  };
  let existing: unknown = null;
  const readRes = await matrixFetch(backendOrigin, currentSession, url, { headers: { Accept: "application/json" } }, track);
  if (readRes.ok) {
    existing = await readRes.json().catch(() => null);
  } else if (readRes.status !== 404) {
    throw new Error(`Could not load existing checkout state (${readRes.status})`);
  }
  const merged = mergeCheckoutReference(existing, ref);
  const res = await matrixFetch(
    backendOrigin,
    currentSession,
    url,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(merged),
    },
    track,
  );
  if (!res.ok) throw new Error(`Could not record checkout reference (${res.status})`);
  return merged;
}
