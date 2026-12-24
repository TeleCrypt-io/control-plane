import "./plan.css";
import { loadConfig } from "./config";
import { enforceFrameGuard } from "./frameGuard";
import { readTeamAccountData, SessionExpiredError, writeCheckoutReference, writeTeamAccountData } from "./matrix";
import { clearSession, completeLoginIfCallback, currentRedirectUri, loadSession, logout, startLogin, type Session } from "./oidc";
import {
  buildStaticCheckoutUrl,
  generateCheckoutRef,
  isValidLocalMXID,
  normalizeMembers,
  normalizeOwner,
  type TeamAccountData,
} from "./plan";

if (!enforceFrameGuard()) {
  const cfg = loadConfig();
  const root = document.getElementById("root")!;

  let session: Session | null = null;
  let teamData: TeamAccountData = {};
  let statusError = "";
  let statusNotice = "";
  let logoutFailed = false;
  let busy = false;

  const renderTopbar = (): HTMLElement => {
    const header = document.createElement("header");
    header.className = "topbar";

    const brand = document.createElement("a");
    brand.className = "brand";
    brand.href = "https://www.telecrypt.io";
    brand.innerHTML = `<img class="tc-brand-mark" src="https://www.telecrypt.io/logo-mark.png" alt="" /><span>TeleCrypt<span class="brand-tld">.io</span></span><span class="brand-section">Plan</span>`;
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
    const banner = document.createElement("div");
    banner.className = "sandbox-banner";
    banner.innerHTML = `<strong>TEST BILLING MODE</strong><span>Payments use Dodo test checkout (${cfg.serverName}).</span>`;
    return banner;
  };

  const render = () => {
    root.innerHTML = "";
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
      if (statusError) {
        const err = document.createElement("p");
        err.className = "error";
        err.textContent = statusError;
        card.append(err);
      }
      main.append(card);
      app.append(main);
      root.append(app);
      return;
    }

    const heading = document.createElement("div");
    heading.className = "page-heading";
    heading.innerHTML = `<div><p class="eyebrow">Account & Team</p><h1>Plan & Membership</h1></div>`;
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
    plansCard.innerHTML = `<div class="card-heading"><div><p class="eyebrow">Owners</p><h2>Choose a Paid Plan</h2></div></div><p class="muted">Only the team owner buys a subscription. Clicking Buy records a one-time checkout reference in your private Matrix account data and opens Dodo checkout.</p>`;
    const tierList = document.createElement("ul");
    tierList.className = "member-list";
    for (const tier of cfg.tiers) {
      const li = document.createElement("li");
      const info = document.createElement("span");
      info.innerHTML = `<strong>${tier.name}</strong> — ${tier.priceLabel} · ${tier.storageLabel} · up to ${tier.seatLimit} members`;
      const btn = document.createElement("button");
      btn.className = "btn btn-primary btn-sm";
      btn.textContent = "Buy";
      btn.disabled = busy || !tier.productId;
      btn.onclick = async () => {
        if (!session) return;
        statusError = "";
        statusNotice = "";
        busy = true;
        render();
        try {
          const ref = generateCheckoutRef();
          await writeCheckoutReference(
            cfg.backendOrigin,
            session,
            {
              ref,
              product_id: tier.productId,
              created_at: new Date().toISOString(),
            },
            (next) => {
              session = next;
            },
          );
          const url = buildStaticCheckoutUrl(
            cfg.dodoCheckoutBase,
            tier.productId,
            session.userId,
            ref,
            currentRedirectUri(),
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
      };
      li.append(info, btn);
      tierList.append(li);
    }
    plansCard.append(tierList);

    // Card 2: Mutual-Consent Team Membership
    const teamCard = document.createElement("section");
    teamCard.className = "tc-surface card";
    teamCard.innerHTML = `<div class="card-heading"><div><p class="eyebrow">Mutual Consent</p><h2>Team Membership</h2></div></div>`;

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
          await saveTeam({ ...teamData, members: members.filter((m) => m !== mxid) }, "Team member removed.");
        };
        li.append(span, rm);
        memberList.append(li);
      }
    }
    teamCard.append(memberList);

    const addForm = document.createElement("form");
    addForm.className = "add-member";
    addForm.innerHTML = `<label>Add team member Matrix ID<div><input class="tc-field" type="text" placeholder="@member:${cfg.serverName}" /><button class="btn btn-sm" type="submit">Add</button></div></label>`;
    const addInput = addForm.querySelector("input")!;
    const addSubmit = addForm.querySelector("button")!;
    addInput.disabled = busy;
    addSubmit.disabled = busy;
    addForm.onsubmit = async (e) => {
      e.preventDefault();
      if (!session || busy) return;
      const candidate = addInput.value.trim();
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
      await saveTeam({ ...teamData, members: [...members, candidate] }, "Member added. Ask them to confirm your Matrix ID in Plan.");
    };
    teamCard.append(addForm);

    const sep = document.createElement("hr");
    sep.className = "team-sep";
    teamCard.append(sep);

    const joinForm = document.createElement("form");
    joinForm.className = "add-member";
    joinForm.innerHTML = `<label>Join a paying owner's team (your consent)<div><input class="tc-field" type="text" placeholder="@owner:${cfg.serverName}" /><button class="btn btn-sm" type="submit">Save</button></div></label>`;
    const joinInput = joinForm.querySelector("input")!;
    const joinSubmit = joinForm.querySelector("button")!;
    joinInput.value = owner;
    joinInput.disabled = busy;
    joinSubmit.disabled = busy;
    joinForm.onsubmit = async (e) => {
      e.preventDefault();
      if (!session || busy) return;
      const candidate = joinInput.value.trim();
      if (candidate === "") {
        const next: TeamAccountData = { ...teamData };
        delete next.owner;
        await saveTeam(next, "Cleared team owner.");
        return;
      }
      if (!isValidLocalMXID(candidate, cfg.serverName) || candidate === session.userId) {
        statusError = `Enter a valid local owner Matrix ID like @owner:${cfg.serverName}.`;
        render();
        return;
      }
      await saveTeam({ ...teamData, owner: candidate }, `Confirmed team owner ${candidate}.`);
    };
    teamCard.append(joinForm);

    grid.append(plansCard, teamCard);
    main.append(grid);
    app.append(main);
    root.append(app);
  };

  const saveTeam = async (next: TeamAccountData, message: string) => {
    if (!session) return;
    statusError = "";
    statusNotice = "";
    busy = true;
    render();
    try {
      await writeTeamAccountData(cfg.backendOrigin, session, next, (updated) => {
        session = updated;
      });
      teamData = next;
      statusNotice = message;
    } catch (err) {
      if (err instanceof SessionExpiredError) {
        session = null;
        teamData = {};
      }
      statusError = err instanceof Error ? err.message : "Could not save team data.";
    } finally {
      busy = false;
      render();
    }
  };

  const init = async () => {
    busy = true;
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
      session = null;
      teamData = {};
    } finally {
      busy = false;
      render();
    }
  };

  void init();
}
