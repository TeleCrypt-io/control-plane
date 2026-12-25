import plansCatalog from "../../internal/team/plans.json" with { type: "json" };

export interface PlanTierDef {
  key: "team" | "business" | "business_plus" | "max";
  name: string;
  priceLabel: string;
  storageLabel: string;
  seatLimit: number;
  productId: string;
}

const PRODUCT_ID_ENV: Record<PlanTierDef["key"], string> = {
  team: "VITE_DODO_PRODUCT_ID_TEAM",
  business: "VITE_DODO_PRODUCT_ID_BUSINESS",
  business_plus: "VITE_DODO_PRODUCT_ID_BUSINESS_PLUS",
  max: "VITE_DODO_PRODUCT_ID_MAX",
};

export interface RuntimeConfig {
  serverName: string;
  backendOrigin: string;
  billingEnvironment: "test" | "live";
  dodoCheckoutBase: string;
  dodoPortalUrl: string;
  tiers: readonly PlanTierDef[];
}

export function loadConfig(env: Record<string, string | undefined> = import.meta.env): RuntimeConfig {
  const serverName = (env.VITE_SERVER_NAME ?? "telecrypt.io").trim();
  const rawBillingEnv = (env.VITE_BILLING_ENVIRONMENT ?? "test").trim();
  if (rawBillingEnv !== "test" && rawBillingEnv !== "live") {
    throw new Error(`Unsupported VITE_BILLING_ENVIRONMENT: ${rawBillingEnv}`);
  }
  const allowedProfile =
    (serverName === "telecrypt.io" && (rawBillingEnv === "test" || rawBillingEnv === "live")) ||
    (serverName === "stage.telecrypt.io" && rawBillingEnv === "test");
  if (!allowedProfile) {
    throw new Error(
      `Unsupported deployment profile (${serverName}, ${rawBillingEnv}); allowed: telecrypt.io+test, telecrypt.io+live, stage.telecrypt.io+test`,
    );
  }
  const billingEnvironment = rawBillingEnv;
  const dodoCheckoutBase =
    billingEnvironment === "live"
      ? "https://checkout.dodopayments.com/buy/"
      : "https://test.checkout.dodopayments.com/buy/";
  const dodoPortalUrl = (env.VITE_DODO_PORTAL_URL ?? "").trim();
  if (dodoPortalUrl) {
    let parsed: URL;
    try {
      parsed = new URL(dodoPortalUrl);
    } catch {
      throw new Error("VITE_DODO_PORTAL_URL must be a valid HTTPS URL");
    }
    if (parsed.protocol !== "https:") {
      throw new Error("VITE_DODO_PORTAL_URL must use https:");
    }
  }

  const tiers: PlanTierDef[] = plansCatalog.map((entry) => {
    const key = entry.key as PlanTierDef["key"];
    return {
      key,
      name: entry.name,
      priceLabel: entry.priceLabel,
      storageLabel: entry.storageLabel,
      seatLimit: entry.seatLimit,
      productId: (env[PRODUCT_ID_ENV[key]] ?? "").trim(),
    };
  });
  const seenProducts = new Set<string>();
  for (const tier of tiers) {
    if (!tier.productId) continue;
    if (seenProducts.has(tier.productId)) {
      throw new Error(`Duplicate Dodo product ID configured: ${tier.productId}`);
    }
    seenProducts.add(tier.productId);
  }

  return {
    serverName,
    backendOrigin: `https://backend.${serverName}`,
    billingEnvironment,
    dodoCheckoutBase,
    dodoPortalUrl,
    tiers,
  };
}
