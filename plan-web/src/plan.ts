export const TEAM_ACCOUNT_DATA_TYPE = "io.telecrypt.team";
export const CHECKOUT_ACCOUNT_DATA_TYPE = "io.telecrypt.checkout";

export interface TeamAccountData {
  owner?: string;
  members?: string[];
}

export interface CheckoutReference {
  ref: string;
  product_id: string;
  created_at: string;
}

const LOCALPART_RE = /^[0-9a-z=_+\-./]+$/;

export function isValidLocalMXID(mxid: string, serverName: string): boolean {
  if (!serverName || mxid.length > 255 || !mxid.startsWith("@")) return false;
  const body = mxid.slice(1);
  const idx = body.indexOf(":");
  if (idx <= 0) return false;
  const localpart = body.slice(0, idx);
  const domain = body.slice(idx + 1);
  return domain === serverName && LOCALPART_RE.test(localpart);
}

export function normalizeMembers(raw: unknown, selfMXID: string, serverName: string): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (trimmed === selfMXID || seen.has(trimmed) || !isValidLocalMXID(trimmed, serverName)) {
      continue;
    }
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

export function normalizeOwner(raw: unknown, selfMXID: string, serverName: string): string {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (trimmed === selfMXID || !isValidLocalMXID(trimmed, serverName)) return "";
  return trimmed;
}

export function generateCheckoutRef(cryptoObj: Crypto = crypto): string {
  const bytes = new Uint8Array(32);
  cryptoObj.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function buildStaticCheckoutUrl(
  checkoutBase: string,
  productId: string,
  userMXID: string,
  checkoutRef: string,
  returnUrl?: string,
): string {
  if (!productId) throw new Error("Checkout link is not configured for this plan.");
  const url = new URL(encodeURIComponent(productId), checkoutBase.endsWith("/") ? checkoutBase : `${checkoutBase}/`);
  url.searchParams.set("quantity", "1");
  url.searchParams.set("metadata_user", userMXID);
  url.searchParams.set("metadata_checkout_ref", checkoutRef);
  if (returnUrl) {
    url.searchParams.set("redirect_url", returnUrl);
  }
  return url.toString();
}
