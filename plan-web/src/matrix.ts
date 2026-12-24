import type { Session } from "./oidc";
import { CHECKOUT_ACCOUNT_DATA_TYPE, TEAM_ACCOUNT_DATA_TYPE, type CheckoutReference, type TeamAccountData } from "./plan";

export async function readTeamAccountData(backendOrigin: string, session: Session): Promise<TeamAccountData> {
  const url = `${backendOrigin}/_matrix/client/v3/user/${encodeURIComponent(session.userId)}/account_data/${encodeURIComponent(TEAM_ACCOUNT_DATA_TYPE)}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${session.accessToken}`, Accept: "application/json" },
  });
  if (res.status === 404) return {};
  if (!res.ok) throw new Error(`Could not load team settings (${res.status})`);
  return (await res.json()) as TeamAccountData;
}

export async function writeTeamAccountData(
  backendOrigin: string,
  session: Session,
  data: TeamAccountData,
): Promise<void> {
  const url = `${backendOrigin}/_matrix/client/v3/user/${encodeURIComponent(session.userId)}/account_data/${encodeURIComponent(TEAM_ACCOUNT_DATA_TYPE)}`;
  const res = await fetch(url, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${session.accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(data),
  });
  if (!res.ok) throw new Error(`Could not save team settings (${res.status})`);
}

export async function writeCheckoutReference(
  backendOrigin: string,
  session: Session,
  ref: CheckoutReference,
): Promise<void> {
  const url = `${backendOrigin}/_matrix/client/v3/user/${encodeURIComponent(session.userId)}/account_data/${encodeURIComponent(CHECKOUT_ACCOUNT_DATA_TYPE)}`;
  const res = await fetch(url, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${session.accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(ref),
  });
  if (!res.ok) throw new Error(`Could not record checkout reference (${res.status})`);
}
