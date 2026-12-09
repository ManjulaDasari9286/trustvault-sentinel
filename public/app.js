const state = { user: null, csrfToken: null, documents: [], selected: null };
const $ = (selector) => document.querySelector(selector);
const authScreen = $("#auth-screen");
const vaultScreen = $("#vault-screen");
const toastNode = $("#toast");
let toastTimer;

function toast(message, isError = false) {
  toastNode.textContent = message;
  toastNode.classList.toggle("error", isError);
  toastNode.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastNode.classList.remove("show"), 3800);
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && typeof options.body !== "string") {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(options.body);
  }
  if (options.method && !["GET", "HEAD"].includes(options.method)) headers["X-CSRF-Token"] = state.csrfToken || "";
  const response = await fetch(path, { ...options, headers });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error || "Request failed");
  return body;
}

function formatDate(value) {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
}

function size(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function fileType(name) {
  const item = name.split(".").pop().toUpperCase();
  return item.length < 6 ? item : "FILE";
}

function button(label, action, extraClass = "") {
  const node = document.createElement("button");
  node.type = "button";
  node.className = `small-button ${extraClass}`;
  node.textContent = label;
  node.dataset.action = action;
  return node;
}

function card(doc) {
  const node = document.createElement("article");
  node.className = "document-card";
  const top = document.createElement("div");
  top.className = "document-top";
  const icon = document.createElement("div");
  icon.className = "file-icon";
  icon.textContent = fileType(doc.filename);
  const details = document.createElement("div");
  details.className = "document-details";
  const name = document.createElement("p");
  name.className = "file-name";
  name.textContent = doc.filename;
  name.title = doc.filename;
  const meta = document.createElement("p");
  meta.className = "file-meta";
  meta.textContent = `${size(doc.sizeBytes)} · ${formatDate(doc.createdAt)}`;
  details.append(name, meta);
  const permission = document.createElement("span");
  permission.className = "permission-badge";
  permission.textContent = doc.isOwner ? "OWNER" : doc.permission;
  top.append(icon, details, permission);
  const actions = document.createElement("div");
  actions.className = "document-actions";
  actions.append(button("View", "view"));
  if (doc.permission === "DOWNLOAD") actions.append(button("Download", "download"));
  if (doc.isOwner || state.user.role === "ADMIN") {
    actions.append(button("Share", "share"));
    actions.append(button("Audit", "audit"));
    actions.append(button("Proof", "proof"));
    if (doc.isOwner || state.user.role === "ADMIN") actions.append(button("Delete", "delete", "danger"));
  }
  actions.addEventListener("click", async (event) => {
    const action = event.target.dataset.action;
    if (!action) return;
    if (action === "view") window.open(`/api/documents/${encodeURIComponent(doc.id)}/view`, "_blank", "noopener");
    if (action === "download") window.location.assign(`/api/documents/${encodeURIComponent(doc.id)}/download`);
    if (action === "share") openShare(doc);
    if (action === "audit") openAudit(doc);
    if (action === "proof") window.location.assign(`/api/documents/${encodeURIComponent(doc.id)}/audit-proof`);
    if (action === "delete") await deleteDocument(doc);
  });
  node.append(top, actions);
  return node;
}

function empty(message) {
  const node = document.createElement("div");
  node.className = "empty-card";
  node.textContent = message;
  return node;
}

function ownerEmptyState() {
  const node = document.createElement("div");
  node.className = "empty-card empty-workspace";
  const eyebrow = document.createElement("span");
  eyebrow.className = "empty-kicker";
  eyebrow.textContent = "YOUR VAULT IS READY";
  const heading = document.createElement("strong");
  heading.textContent = "Protect your first document";
  const copy = document.createElement("p");
  copy.textContent = "Upload a file to encrypt it, keep it private by default, and create signed evidence from the first security event.";
  const action = document.createElement("button");
  action.type = "button";
  action.className = "primary-button empty-upload";
  action.textContent = "Upload your first document";
  action.addEventListener("click", () => $("#upload-dialog").showModal());
  node.append(eyebrow, heading, copy, action);
  return node;
}

function renderDocuments() {
  const owned = state.documents.filter((document) => document.isOwner);
  const shared = state.documents.filter((document) => !document.isOwner);
  const ownedContainer = $("#owned-documents");
  const sharedContainer = $("#shared-documents");
  ownedContainer.replaceChildren(...(owned.length ? owned.map(card) : [ownerEmptyState()]));
  sharedContainer.replaceChildren(...(shared.length ? shared.map(card) : [empty("No active documents have been shared with you.")]));
  $("#owned-count").textContent = `${owned.length} ${owned.length === 1 ? "file" : "files"}`;
  $("#shared-count").textContent = `${shared.length} ${shared.length === 1 ? "file" : "files"}`;
  $("#stat-owned").textContent = String(owned.length);
  $("#stat-shared").textContent = String(shared.length);
}

async function refreshDocuments() {
  const result = await api("/api/documents");
  state.documents = result.documents;
  renderDocuments();
}

function setSignedIn(user, csrfToken) {
  state.user = user;
  state.csrfToken = csrfToken;
  state.documents = [];
  authScreen.hidden = true;
  vaultScreen.hidden = false;
  $("#logout-button").hidden = false;
  $("#integrity-button").hidden = false;
  $("#session-indicator").hidden = false;
  $("#account-chip").hidden = false;
  $("#account-initial").textContent = user.email.slice(0, 1).toUpperCase();
  $("#account-email").textContent = user.email;
  $("#welcome-copy").textContent = `${user.email} · ${user.role === "ADMIN" ? "Administrator access" : "Your security perimeter is active"}`;
  // Render a complete workspace immediately. If the document request is slow or
  // fails, the user still sees useful next actions instead of a blank page.
  renderDocuments();
  refreshDocuments().catch((error) => toast(`Workspace refresh failed: ${error.message}`, true));
}

function setSignedOut() {
  state.user = null;
  state.csrfToken = null;
  state.documents = [];
  vaultScreen.hidden = true;
  authScreen.hidden = false;
  $("#logout-button").hidden = true;
  $("#integrity-button").hidden = true;
  $("#session-indicator").hidden = true;
  $("#account-chip").hidden = true;
}

function showTab(tab) {
  document.querySelectorAll(".auth-tab").forEach((button) => {
    const selected = button.dataset.authTab === tab;
    button.classList.toggle("active", selected);
    button.setAttribute("aria-selected", String(selected));
  });
  $("#login-form").hidden = tab !== "login";
  $("#register-form").hidden = tab !== "register";
}

async function submitAuth(event, endpoint) {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector("button[type=submit]");
  submit.disabled = true;
  try {
    const data = await api(endpoint, { method: "POST", body: Object.fromEntries(new FormData(form)) });
    setSignedIn(data.user, data.csrfToken);
    form.reset();
    toast(endpoint === "/api/register" ? "Secure account created." : "Secure session opened.");
  } catch (error) {
    toast(error.message, true);
  } finally {
    submit.disabled = false;
  }
}

function openShare(doc) {
  state.selected = doc;
  $("#share-document-name").textContent = doc.filename;
  $("#share-email").value = "";
  renderShares();
  $("#share-dialog").showModal();
}

function renderShares() {
  const list = $("#share-list");
  const shares = state.selected?.shares || [];
  if (!shares.length) {
    list.replaceChildren(empty("No one has been granted access yet."));
    return;
  }
  list.replaceChildren(...shares.map((share) => {
    const row = document.createElement("div");
    row.className = "share-row";
    const email = document.createElement("span");
    email.textContent = share.email;
    email.title = share.email;
    const level = document.createElement("b");
    level.textContent = share.active ? share.permission : "REVOKED";
    row.append(email, level);
    if (share.active) {
      const revoke = document.createElement("button");
      revoke.type = "button";
      revoke.textContent = "Revoke";
      revoke.addEventListener("click", async () => {
        try {
          await api(`/api/documents/${encodeURIComponent(state.selected.id)}/shares/${encodeURIComponent(share.user_id)}`, { method: "DELETE" });
          toast(`Access for ${share.email} was revoked immediately.`);
          await refreshDocuments();
          state.selected = state.documents.find((item) => item.id === state.selected.id);
          renderShares();
        } catch (error) { toast(error.message, true); }
      });
      row.append(revoke);
    }
    return row;
  }));
}

async function openAudit(doc) {
  try {
    const data = await api(`/api/documents/${encodeURIComponent(doc.id)}/audit`);
    renderIntegrity($("#audit-integrity"), data.integrity);
    const list = $("#audit-list");
    list.replaceChildren(...data.entries.map((entry) => {
      const row = document.createElement("div");
      row.className = "audit-row";
      const sequence = document.createElement("span");
      sequence.className = "audit-seq";
      sequence.textContent = `#${entry.sequence_number}`;
      const content = document.createElement("div");
      const action = document.createElement("div");
      action.className = "audit-action";
      action.textContent = entry.action.replaceAll("_", " ");
      const metadata = document.createElement("div");
      metadata.className = "audit-meta";
      metadata.textContent = JSON.stringify(entry.metadata);
      content.append(action, metadata);
      const time = document.createElement("time");
      time.className = "audit-time";
      time.textContent = formatDate(entry.occurred_at);
      row.append(sequence, content, time);
      return row;
    }));
    if (!data.entries.length) list.replaceChildren(empty("No evidence exists for this document yet."));
    $("#audit-dialog").showModal();
  } catch (error) { toast(error.message, true); }
}

function renderIntegrity(container, integrity) {
  container.classList.toggle("invalid", !integrity.valid);
  container.replaceChildren();
  const heading = document.createElement("strong");
  heading.textContent = integrity.valid ? "Ledger integrity verified" : "Ledger integrity failed";
  const copy = document.createElement("span");
  copy.textContent = integrity.valid
    ? `${integrity.checked} signed event${integrity.checked === 1 ? "" : "s"} verified through the current ledger head.`
    : `${integrity.reason} after ${integrity.checked} checked events.`;
  container.append(heading, copy);
}

async function deleteDocument(doc) {
  if (!confirm(`Permanently delete “${doc.filename}”? This cannot be undone.`)) return;
  try {
    await api(`/api/documents/${encodeURIComponent(doc.id)}`, { method: "DELETE" });
    toast("Document deleted. The audit evidence remains.");
    await refreshDocuments();
  } catch (error) { toast(error.message, true); }
}

document.querySelectorAll(".auth-tab").forEach((button) => button.addEventListener("click", () => showTab(button.dataset.authTab)));
$("#login-form").addEventListener("submit", (event) => submitAuth(event, "/api/login"));
$("#register-form").addEventListener("submit", (event) => submitAuth(event, "/api/register"));
$("#open-upload").addEventListener("click", () => $("#upload-dialog").showModal());
$("#upload-file").addEventListener("change", (event) => {
  const file = event.target.files[0];
  $("#selected-file").textContent = file ? `${file.name} · ${size(file.size)}` : "No file selected";
});
$("#upload-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = $("#upload-file").files[0];
  if (!file) return toast("Choose a file first.", true);
  if (file.size > 8 * 1024 * 1024) return toast("Files must be 8 MB or smaller.", true);
  const submit = event.currentTarget.querySelector("button[type=submit]");
  submit.disabled = true;
  try {
    const dataUrl = await new Promise((resolve, reject) => { const reader = new FileReader(); reader.onload = () => resolve(reader.result); reader.onerror = reject; reader.readAsDataURL(file); });
    await api("/api/documents", { method: "POST", body: { filename: file.name, mimeType: file.type || "application/octet-stream", contentBase64: String(dataUrl).split(",")[1] } });
    event.currentTarget.reset();
    $("#selected-file").textContent = "No file selected";
    $("#upload-dialog").close();
    toast("Document encrypted, stored, and audited.");
    await refreshDocuments();
  } catch (error) { toast(error.message, true); } finally { submit.disabled = false; }
});
$("#share-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!state.selected) return;
  const submit = event.currentTarget.querySelector("button[type=submit]");
  submit.disabled = true;
  try {
    await api(`/api/documents/${encodeURIComponent(state.selected.id)}/shares`, { method: "POST", body: { email: $("#share-email").value, permission: $("#share-permission").value } });
    toast("Access granted and signed in the audit ledger.");
    await refreshDocuments();
    state.selected = state.documents.find((item) => item.id === state.selected.id);
    renderShares();
    $("#share-email").value = "";
  } catch (error) { toast(error.message, true); } finally { submit.disabled = false; }
});
$("#close-audit").addEventListener("click", () => $("#audit-dialog").close());
$("#close-integrity").addEventListener("click", () => $("#integrity-dialog").close());
$("#integrity-button").addEventListener("click", async () => {
  try { const integrity = await api("/api/integrity"); renderIntegrity($("#global-integrity"), integrity); $("#integrity-dialog").showModal(); } catch (error) { toast(error.message, true); }
});
$("#logout-button").addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST" }); } catch { /* Clear visual session even if network is gone. */ }
  setSignedOut();
  toast("Signed out of the secure vault.");
});

(async function boot() {
  try {
    const session = await api("/api/session");
    if (session.user) setSignedIn(session.user, session.csrfToken);
  } catch { toast("Could not establish a secure connection.", true); }
}());
