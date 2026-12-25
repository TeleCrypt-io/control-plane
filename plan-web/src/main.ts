import "./plan.css";
import { loadConfig, type PlanTierDef } from "./config";
import { enforceFrameGuard } from "./frameGuard";
import { readTeamAccountData, SessionExpiredError, writeCheckoutReference, writeTeamAccountData } from "./matrix";
import { clearSession, completeLoginIfCallback, currentRedirectUri, loadSession, logout, startLogin, type Session } from "./oidc";
import {
  buildStaticCheckoutUrl,
  generateCheckoutRef,
  isValidLocalMXID,
  normalizeLocalInputToMXID,
  normalizeMembers,
  normalizeOwner,
  type TeamAccountData,
} from "./plan";

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string>,
  ...children: (Node | string)[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
  }
  node.append(...children);
  return node;
}

function renderCardHeading(eyebrow: string, title: string, titleTag: "h1" | "h2" = "h2"): HTMLElement {
  return el("div", { class: "card-heading" }, el("div", undefined, el("p", { class: "eyebrow" }, eyebrow), el(titleTag, undefined, title)));
}

function withBrowserAccountDataLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const locks = typeof navigator !== "undefined" ? navigator.locks : undefined;
  if (locks && typeof locks.request === "function") {
    return locks.request(key, fn);
  }
  return fn();
}

if (!enforceFrameGuard()) {
  const cfg = loadConfig();
  const root = document.getElementById("root")!;

  let session: Session | null = null;
  let teamData: TeamAccountData = {};
  let statusError = "";
  let statusNotice = "";
  let unlockError = "";
  let unlockDraft = "";
  let addMemberDraft = "";
  let joinOwnerDraft: string | null = null;
  let logoutFailed = false;
  let busy = false;

  const renderTierList = (
    buttonLabel: string,
    buttonClass: string,
    onSelect: (tier: PlanTierDef) => void | Promise<void>,
  ): HTMLUListElement => {
    const list = document.createElement("ul");
    list.className = "member-list";
    for (const tier of cfg.tiers) {
      const li = document.createElement("li");
      const info = el(
        "span",
        undefined,
        el("strong", undefined, tier.name),
        ` — ${tier.priceLabel} · ${tier.storageLabel} · up to ${tier.seatLimit} members`,
      );
      const btn = document.createElement("button");
      btn.className = buttonClass;
      btn.textContent = buttonLabel;
      btn.disabled = busy || !tier.productId;
      btn.onclick = () => void onSelect(tier);
      li.append(info, btn);
      list.append(li);
    }
    return list;
  };

  const renderTopbar = (): HTMLElement => {
    const header = document.createElement("header");
    header.className = "topbar";

    const brand = el(
      "a",
      { class: "brand", href: "https://www.telecrypt.io" },
      el("img", { class: "tc-brand-mark", src: "https://www.telecrypt.io/logo-mark.png", alt: "" }),
      el("span", undefined, "TeleCrypt", el("span", { class: "brand-tld" }, ".io")),
      el("span", { class: "brand-section" }, "Plan"),
    );
    header.append(brand);

    if (session) {
      const user = document.createElement("span");
      user.className = "user";
      user.textContent = session.userId;
      const signOutBtn = document.createElement("button");
      signOutBtn.className = "btn btn-sm";
      signOutBtn.textContent = "Sign out";
      signOutBtn.disabled = busy;
      signOutBtn.onclick = async () => {
        if (!session || busy) return;
        statusError = "";
        statusNotice = "";
        logoutFailed = false;
        busy = true;
        render();
        try {
          await logout(session);
          session = null;
          teamData = {};
          addMemberDraft = "";
          joinOwnerDraft = null;
        } catch (err) {
          logoutFailed = true;
          statusError = err instanceof Error ? err.message : "Server sign-out failed.";
        } finally {
          busy = false;
          render();
        }
      };
      header.append(user, signOutBtn);
    }
    return header;
  };

  const renderSandboxBanner = (): HTMLElement | null => {
    if (cfg.billingEnvironment !== "test") return null;
    return el(
      "div",
      { class: "sandbox-banner" },
      el("strong", undefined, "TEST BILLING MODE"),
      el("span", undefined, `Payments use Dodo test checkout (${cfg.serverName}).`),
    );
  };

  const render = () => {
    root.replaceChildren();
    const app = document.createElement("div");
    app.className = "plan-app";
    app.append(renderTopbar());
    const banner = renderSandboxBanner();
    if (banner) app.append(banner);

    const main = document.createElement("main");
    main.className = "plan-main";

    if (!session) {
      const card = document.createElement("section");
      card.className = "tc-surface auth-card";
      const h1 = document.createElement("h1");
      h1.textContent = "Manage your TeleCrypt plan & team";
      const intro = document.createElement("p");
      intro.className = "intro";
      intro.textContent =
        "Sign in with your TeleCrypt Matrix account to choose a paid plan, manage your team, or open Dodo's billing portal.";
      const actions = document.createElement("div");
      actions.className = "actions";
      const loginBtn = document.createElement("button");
      loginBtn.className = "btn btn-primary";
      loginBtn.textContent = "Sign in with TeleCrypt";
      loginBtn.disabled = busy;
      loginBtn.onclick = async () => {
        statusError = "";
        unlockError = "";
        busy = true;
        render();
        try {
          await startLogin(cfg.backendOrigin);
        } catch (err) {
          statusError = err instanceof Error ? err.message : "Could not start sign-in.";
          busy = false;
          render();
        }
      };
      actions.append(loginBtn);
      if (cfg.dodoPortalUrl) {
        const portal = document.createElement("a");
        portal.className = "btn";
        portal.href = cfg.dodoPortalUrl;
        portal.target = "_blank";
        portal.rel = "noopener noreferrer";
        portal.textContent = "Open Dodo Billing Portal";
        actions.append(portal);
      }
      card.append(h1, intro, actions);
      if (statusNotice) {
        const notice = document.createElement("p");
        notice.className = "notice";
        notice.textContent = statusNotice;
        card.append(notice);
      }
      if (statusError) {
        const err = document.createElement("p");
        err.className = "error";
        err.textContent = statusError;
        card.append(err);
      }
      main.append(card);

      // Signed-out self-service unlock for billing-locked accounts via verified email match.
      const unlockCard = document.createElement("section");
      unlockCard.className = "tc-surface card";
      unlockCard.style.marginTop = "1.25rem";
      unlockCard.append(
        renderCardHeading("Suspended Account", "Unlock a Billing-Locked Account"),
        el(
          "p",
          { class: "muted" },
          "If your account was locked after the unpaid period, enter your TeleCrypt username or Matrix ID and pay on Dodo using the same verified email address registered on your TeleCrypt account.",
        ),
      );
      const unlockInput = el("input", {
        class: "tc-field",
        type: "text",
        placeholder: `username or @user:${cfg.serverName}`,
      });
      const unlockInputWrap = el(
        "div",
        { class: "add-member" },
        el("label", undefined, "TeleCrypt username or Matrix ID", el("div", undefined, unlockInput)),
      );
      unlockInput.value = unlockDraft;
      unlockInput.oninput = () => {
        unlockDraft = unlockInput.value;
      };
      unlockCard.append(unlockInputWrap);
      if (unlockError) {
        const err = document.createElement("p");
        err.className = "error";
        err.textContent = unlockError;
        unlockCard.append(err);
      }
      unlockCard.append(
        renderTierList("Unlock & Buy", "btn btn-sm", (tier) => {
          unlockDraft = unlockInput.value;
          const mxid = normalizeLocalInputToMXID(unlockDraft, cfg.serverName);
          if (!mxid) {
            unlockError = `Enter a valid local username or Matrix ID like @user:${cfg.serverName}.`;
            render();
            return;
          }
          unlockError = "";
          const returnUrl = new URL(currentRedirectUri());
          returnUrl.searchParams.set("checkout", "submitted");
          const url = buildStaticCheckoutUrl(cfg.dodoCheckoutBase, tier.productId, mxid, undefined, returnUrl.toString());
          window.location.assign(url);
        }),
      );
      main.append(unlockCard);

      app.append(main);
      root.append(app);
      return;
    }

    const heading = el(
      "div",
      { class: "page-heading" },
      el("div", undefined, el("p", { class: "eyebrow" }, "Account & Team"), el("h1", undefined, "Plan & Membership")),
    );
    if (cfg.dodoPortalUrl) {
      const portal = document.createElement("a");
      portal.className = "btn";
      portal.href = cfg.dodoPortalUrl;
      portal.target = "_blank";
      portal.rel = "noopener noreferrer";
      portal.textContent = "Manage Subscription in Dodo Portal";
      heading.append(portal);
    }
    main.append(heading);

    if (statusError) {
      const p = document.createElement("p");
      p.className = "notice error";
      p.textContent = statusError;
      if (logoutFailed) {
        const forceBtn = document.createElement("button");
        forceBtn.className = "btn btn-danger btn-sm";
        forceBtn.style.marginLeft = "0.75rem";
        forceBtn.textContent = "Sign out locally anyway";
        forceBtn.onclick = () => {
          clearSession();
          session = null;
          teamData = {};
          addMemberDraft = "";
          joinOwnerDraft = null;
          statusError = "";
          statusNotice = "";
          logoutFailed = false;
          render();
        };
        p.append(forceBtn);
      }
      main.append(p);
    }
    if (statusNotice) {
      const p = document.createElement("p");
      p.className = "notice";
      p.textContent = statusNotice;
      main.append(p);
    }

    const grid = document.createElement("div");
    grid.className = "plan-grid";

    // Card 1: Buy / Upgrade Plan (Owners only)
    const plansCard = document.createElement("section");
    plansCard.className = "tc-surface card";
    plansCard.append(
      renderCardHeading("Owners", "Choose a Paid Plan"),
      el(
        "p",
        { class: "muted" },
        "Only the team owner buys a subscription. Clicking Buy records a one-time checkout reference in your private Matrix account data and opens Dodo checkout.",
      ),
    );
    plansCard.append(
      renderTierList("Buy", "btn btn-primary btn-sm", async (tier) => {
        if (!session || busy) return;
        statusError = "";
        statusNotice = "";
        busy = true;
        render();
        try {
          const ref = generateCheckoutRef();
          const currentSession = session;
          await withBrowserAccountDataLock(`telecrypt-plan:checkout:${currentSession.userId}`, () =>
            writeCheckoutReference(
              cfg.backendOrigin,
              session!,
              {
                ref,
                product_id: tier.productId,
                created_at: new Date().toISOString(),
              },
              (next) => {
                session = next;
              },
            ),
          );
          const returnUrl = new URL(currentRedirectUri());
          returnUrl.searchParams.set("checkout", "submitted");
          const url = buildStaticCheckoutUrl(
            cfg.dodoCheckoutBase,
            tier.productId,
            session.userId,
            ref,
            returnUrl.toString(),
          );
          window.location.assign(url);
        } catch (err) {
          if (err instanceof SessionExpiredError) {
            session = null;
            teamData = {};
          }
          statusError = err instanceof Error ? err.message : "Could not start checkout.";
          busy = false;
          render();
        }
      }),
    );

    // Card 2: Mutual-Consent Team Membership
    const teamCard = document.createElement("section");
    teamCard.className = "tc-surface card";
    teamCard.append(renderCardHeading("Mutual Consent", "Team Membership"));

    const members = normalizeMembers(teamData.members, session.userId, cfg.serverName);
    const owner = normalizeOwner(teamData.owner, session.userId, cfg.serverName);

    const ownerSub = document.createElement("p");
    ownerSub.className = "muted";
    ownerSub.textContent =
      "As a paying owner, list the Matrix IDs allowed to share your plan. Each listed person must also confirm your Matrix ID below.";
    teamCard.append(ownerSub);

    const memberList = document.createElement("ul");
    memberList.className = "member-list";
    if (members.length === 0) {
      const empty = document.createElement("li");
      empty.className = "empty-state";
      empty.textContent = "No team members listed yet.";
      memberList.append(empty);
    } else {
      for (const mxid of members) {
        const li = document.createElement("li");
        const span = document.createElement("span");
        span.textContent = mxid;
        const rm = document.createElement("button");
        rm.className = "btn btn-danger btn-sm";
        rm.textContent = "Remove";
        rm.disabled = busy;
        rm.onclick = async () => {
          if (!session) return;
          await mutateTeam(
            (fresh, selfId) => ({
              ...fresh,
              members: normalizeMembers(fresh.members, selfId, cfg.serverName).filter((m) => m !== mxid),
            }),
            "Team member removed.",
          );
        };
        li.append(span, rm);
        memberList.append(li);
      }
    }
    teamCard.append(memberList);

    const addInput = el("input", { class: "tc-field", type: "text", placeholder: `@member:${cfg.serverName}` });
    const addSubmit = el("button", { class: "btn btn-sm", type: "submit" }, "Add");
    const addForm = el(
      "form",
      { class: "add-member" },
      el("label", undefined, "Add team member Matrix ID", el("div", undefined, addInput, addSubmit)),
    );
    addInput.value = addMemberDraft;
    addInput.oninput = () => {
      addMemberDraft = addInput.value;
    };
    addInput.disabled = busy;
    addSubmit.disabled = busy;
    addForm.onsubmit = async (e) => {
      e.preventDefault();
      if (!session || busy) return;
      addMemberDraft = addInput.value;
      const candidate = addMemberDraft.trim();
      if (!isValidLocalMXID(candidate, cfg.serverName) || candidate === session.userId) {
        statusError = `Enter a valid local Matrix ID like @user:${cfg.serverName}.`;
        render();
        return;
      }
      if (members.includes(candidate)) {
        statusNotice = "That account is already listed.";
        render();
        return;
      }
      const saved = await mutateTeam(
        (fresh, selfId) => {
          const current = normalizeMembers(fresh.members, selfId, cfg.serverName);
          return current.includes(candidate) ? fresh : { ...fresh, members: [...current, candidate] };
        },
        "Member added. Ask them to confirm your Matrix ID in Plan.",
      );
      if (saved) {
        addMemberDraft = "";
        render();
      }
    };
    teamCard.append(addForm);

    const sep = document.createElement("hr");
    sep.className = "team-sep";
    teamCard.append(sep);

    const joinInput = el("input", { class: "tc-field", type: "text", placeholder: `@owner:${cfg.serverName}` });
    const joinSubmit = el("button", { class: "btn btn-sm", type: "submit" }, "Save");
    const joinForm = el(
      "form",
      { class: "add-member" },
      el("label", undefined, "Join a paying owner's team (your consent)", el("div", undefined, joinInput, joinSubmit)),
    );
    joinInput.value = joinOwnerDraft ?? owner;
    joinInput.oninput = () => {
      joinOwnerDraft = joinInput.value;
    };
    joinInput.disabled = busy;
    joinSubmit.disabled = busy;
    joinForm.onsubmit = async (e) => {
      e.preventDefault();
      if (!session || busy) return;
      joinOwnerDraft = joinInput.value;
      const candidate = joinOwnerDraft.trim();
      if (candidate === "") {
        const saved = await mutateTeam((fresh) => {
          const next: TeamAccountData = { ...fresh };
          delete next.owner;
          return next;
        }, "Cleared team owner.");
        if (saved) {
          joinOwnerDraft = null;
          render();
        }
        return;
      }
      if (!isValidLocalMXID(candidate, cfg.serverName) || candidate === session.userId) {
        statusError = `Enter a valid local owner Matrix ID like @owner:${cfg.serverName}.`;
        render();
        return;
      }
      const saved = await mutateTeam((fresh) => ({ ...fresh, owner: candidate }), `Confirmed team owner ${candidate}.`);
      if (saved) {
        joinOwnerDraft = null;
        render();
      }
    };
    teamCard.append(joinForm);

    grid.append(plansCard, teamCard);
    main.append(grid);
    app.append(main);
    root.append(app);
  };

  // Serialize same-browser read-modify-write mutations via Web Locks so concurrent tabs
  // merge their intended delta instead of overwriting each other.
  const mutateTeam = async (apply: (fresh: TeamAccountData, selfId: string) => TeamAccountData, message: string): Promise<boolean> => {
    if (!session) return false;
    statusError = "";
    statusNotice = "";
    busy = true;
    render();
    try {
      const currentSession = session;
      await withBrowserAccountDataLock(`telecrypt-plan:team:${currentSession.userId}`, async () => {
        const fresh = await readTeamAccountData(cfg.backendOrigin, session!, (updated) => {
          session = updated;
        });
        const next = apply(fresh, session!.userId);
        await writeTeamAccountData(cfg.backendOrigin, session!, next, (updated) => {
          session = updated;
        });
        teamData = next;
      });
      statusNotice = message;
      return true;
    } catch (err) {
      if (err instanceof SessionExpiredError) {
        session = null;
        teamData = {};
      }
      statusError = err instanceof Error ? err.message : "Could not save team data.";
      return false;
    } finally {
      busy = false;
      render();
    }
  };

  const init = async () => {
    busy = true;
    const params = new URLSearchParams(window.location.search);
    if (params.get("checkout") === "submitted") {
      statusNotice = "Checkout submitted. Your plan updates automatically once payment confirms.";
      params.delete("checkout");
      const clean = params.toString() ? `${currentRedirectUri()}?${params.toString()}` : currentRedirectUri();
      window.history.replaceState({}, document.title, clean);
    }
    render();
    try {
      session = (await completeLoginIfCallback(cfg.backendOrigin)) ?? loadSession();
      if (session) {
        teamData = await readTeamAccountData(cfg.backendOrigin, session, (updated) => {
          session = updated;
        });
      }
    } catch (err) {
      statusError = err instanceof Error ? err.message : "Sign-in failed.";
      if (err instanceof SessionExpiredError) {
        session = null;
        teamData = {};
      }
    } finally {
      busy = false;
      render();
    }
  };

  void init();
}
