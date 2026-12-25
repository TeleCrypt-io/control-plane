export function isFramed(win: Window = window): boolean {
  try {
    return win.self !== win.top;
  } catch {
    return true;
  }
}

export function enforceFrameGuard(win: Window = window, doc: Document = document): boolean {
  if (!isFramed(win)) return false;
  doc.title = "418 I'm a teapot";
  doc.body.replaceChildren();
  doc.body.style.background = "#ffffff";
  doc.body.style.color = "#000000";
  doc.body.style.margin = "24px";
  const h1 = doc.createElement("h1");
  h1.textContent = "418 I'm a teapot";
  const p = doc.createElement("p");
  p.textContent = "TeleCrypt Plan must be opened directly in a top-level browser tab.";
  doc.body.append(h1, p);
  return true;
}
