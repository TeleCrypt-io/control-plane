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

export interface CheckoutAccountData extends CheckoutReference {
  refs?: CheckoutReference[];
}

const MAX_PENDING_CHECKOUT_REFS = 5;
const CHECKOUT_REF_RETENTION_MS = 48 * 60 * 60 * 1000;

export function mergeCheckoutReference(
  existing: unknown,
  next: CheckoutReference,
  nowMs: number = Date.now(),
): CheckoutAccountData {
  const candidates: CheckoutReference[] = [next];
  const pushValid = (item: unknown) => {
    if (!item || typeof item !== "object") return;
    const obj = item as Record<string, unknown>;
    if (
      typeof obj.ref !== "string" ||
      typeof obj.product_id !== "string" ||
      typeof obj.created_at !== "string" ||
      obj.ref === next.ref
    ) {
      return;
    }
    const createdMs = Date.parse(obj.created_at);
    if (!Number.isFinite(createdMs) || nowMs - createdMs > CHECKOUT_REF_RETENTION_MS) return;
    if (candidates.some((c) => c.ref === obj.ref)) return;
    candidates.push({ ref: obj.ref, product_id: obj.product_id, created_at: obj.created_at });
  };
  if (existing && typeof existing === "object") {
    const obj = existing as Record<string, unknown>;
    pushValid(obj);
    if (Array.isArray(obj.refs)) {
      for (const entry of obj.refs) pushValid(entry);
    }
  }
  const refs = candidates.slice(0, MAX_PENDING_CHECKOUT_REFS);
  return { ...next, refs };
}

export function normalizeLocalInputToMXID(input: string, serverName: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) return null;
  const candidate = trimmed.startsWith("@") ? trimmed : `@${trimmed}:${serverName}`;
  return isValidLocalMXID(candidate, serverName) ? candidate : null;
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
  checkoutRef?: string,
  returnUrl?: string,
): string {
  if (!productId) throw new Error("Checkout link is not configured for this plan.");
  const url = new URL(encodeURIComponent(productId), checkoutBase.endsWith("/") ? checkoutBase : `${checkoutBase}/`);
  url.searchParams.set("quantity", "1");
  url.searchParams.set("metadata_user", userMXID);
  if (checkoutRef) {
    url.searchParams.set("metadata_checkout_ref", checkoutRef);
  }
  if (returnUrl) {
    url.searchParams.set("redirect_url", returnUrl);
  }
  return url.toString();
}
