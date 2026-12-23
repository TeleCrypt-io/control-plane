// Every command reports a rejected request as well as an HTTP error.
function reportFailure(action) {
  return async (...args) => {
    try { await action(...args); }
    catch (error) {
      const refresh = error.refreshState !== false;
      alert(error.message + (refresh ? " The result may be incomplete; refreshing your current plan." : ""));
      if (refresh) location.reload();
    }
  };
}

async function addMember(e) {
  e.preventDefault();
  const r = await fetch("/plan/members/add", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mxid: e.target.mxid.value.trim() }),
  });
  await reportMemberResponse(r);
  return false;
}

async function removeMember(mxid) {
  const r = await fetch("/plan/members/" + encodeURIComponent(mxid) + "/remove", { method: "POST" });
  await reportMemberResponse(r);
}

async function leaveTeam() {
  const r = await fetch("/plan/members/leave", { method: "POST" });
  await reportMemberResponse(r);
}

async function reportMemberResponse(response) {
  if (response.ok) {
    location.reload();
    return;
  }
  alert(await response.text());
  if (response.status >= 500 || response.headers.get("X-TeleCrypt-Membership-Changed") === "true") location.reload();
}

document.querySelector("#add-member")?.addEventListener("submit", reportFailure(addMember));
document.querySelectorAll("[data-leave-team]").forEach((button) => {
  button.addEventListener("click", reportFailure(leaveTeam));
});
document.querySelectorAll("[data-remove-member]").forEach((button) => {
	button.addEventListener("click", reportFailure(() => removeMember(button.dataset.mxid)));
});

document.querySelectorAll("[data-checkout]").forEach((form) => {
 form.addEventListener("submit", reportFailure(async (event) => {
  event.preventDefault();
  const button = form.querySelector("button");
  button.disabled = true;
  try {
   const response = await fetch("/plan/checkout", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tier: form.tier.value, email: form.email.value.trim(), country: form.country.value.toUpperCase() }),
   });
   if (!response.ok) {
    const error = new Error(await response.text());
    error.refreshState = response.status >= 500;
    throw error;
   }
   const result = await response.json();
   location.assign(result.payment_link);
  } finally { button.disabled = false; }
 }));
});
