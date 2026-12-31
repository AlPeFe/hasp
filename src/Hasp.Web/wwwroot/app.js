(() => {
  "use strict";

  const SESSION_TOKEN_KEY = "hasp_admin_token";
  const THEME_STORAGE_KEY = "hasp_theme";

  const state = {
    view: "secrets",
    token: sessionStorage.getItem(SESSION_TOKEN_KEY) || "",
    secrets: [],
    profiles: [],
    auditEvents: [],
    auditVerify: null,
    auditSummary: null,
    lastFocused: null,
  };

  const els = {
    daemonStatus: document.getElementById("daemon-status"),
    healthDot: document.getElementById("health-dot"),
    bindLabel: document.getElementById("bind-label"),
    viewTitle: document.getElementById("view-title"),
    viewMeta: document.getElementById("view-meta"),
    headerActions: document.getElementById("header-actions"),
    toast: document.getElementById("toast"),
    navItems: Array.from(document.querySelectorAll(".nav-item")),
    views: {
      secrets: document.getElementById("view-secrets"),
      profiles: document.getElementById("view-profiles"),
      approvals: document.getElementById("view-approvals"),
      audit: document.getElementById("view-audit"),
      export: document.getElementById("view-export"),
      settings: document.getElementById("view-settings"),
    },
    navApprovalsBadge: document.getElementById("nav-approvals-badge"),
    approvalsTbody: document.getElementById("approvals-tbody"),
    approvalsPendingOnly: document.getElementById("approvals-pending-only"),
    bwStatusBox: document.getElementById("bw-status-box"),
    bwSessionForm: document.getElementById("bw-session-form"),
    bwSessionInput: document.getElementById("bw-session-input"),
    tgSettingsForm: document.getElementById("tg-settings-form"),
    tgEnabled: document.getElementById("tg-enabled"),
    tgChatId: document.getElementById("tg-chat-id"),
    tgBotToken: document.getElementById("tg-bot-token"),
    tgTokenHint: document.getElementById("tg-token-hint"),
    publicUrlForm: document.getElementById("public-url-form"),
    publicUrlInput: document.getElementById("public-url-input"),
    requestPage: document.getElementById("request-page"),
    secretSearch: document.getElementById("secret-search"),
    secretScopeFilter: document.getElementById("secret-scope-filter"),
    secretsTbody: document.getElementById("secrets-tbody"),
    profileSearch: document.getElementById("profile-search"),
    profilesTbody: document.getElementById("profiles-tbody"),
    tokenReveal: document.getElementById("token-reveal"),
    tokenRevealName: document.getElementById("token-reveal-name"),
    tokenRevealValue: document.getElementById("token-reveal-value"),
    integrityStrip: document.getElementById("integrity-strip"),
    chainDot: document.getElementById("chain-dot"),
    chainStatusTitle: document.getElementById("chain-status-title"),
    chainStatusDetail: document.getElementById("chain-status-detail"),
    anomalyBar: document.getElementById("anomaly-bar"),
    auditSummaryPanel: document.getElementById("audit-summary-panel"),
    summaryTotals: document.getElementById("summary-totals"),
    summaryTbody: document.getElementById("summary-tbody"),
    auditFilterForm: document.getElementById("audit-filter-form"),
    auditFilterAgent: document.getElementById("audit-filter-agent"),
    auditFilterSecret: document.getElementById("audit-filter-secret"),
    auditFilterDecision: document.getElementById("audit-filter-decision"),
    auditFilterLimit: document.getElementById("audit-filter-limit"),
    auditTbody: document.getElementById("audit-tbody"),
    exportForm: document.getElementById("export-form"),
    exportScope: document.getElementById("export-scope"),
    exportPassphraseFields: document.getElementById("export-passphrase-fields"),
    exportPassphrase: document.getElementById("export-passphrase"),
    exportPassphraseConfirm: document.getElementById("export-passphrase-confirm"),
    btnRunExport: document.getElementById("btn-run-export"),
    importForm: document.getElementById("import-form"),
    importFile: document.getElementById("import-file"),
    importPassphrase: document.getElementById("import-passphrase"),
    importConflict: document.getElementById("import-conflict"),
    importResult: document.getElementById("import-result"),
    drawerBackdrop: document.getElementById("drawer-backdrop"),
    drawer: document.getElementById("drawer"),
    drawerTitle: document.getElementById("drawer-title"),
    drawerBody: document.getElementById("drawer-body"),
    drawerClose: document.getElementById("drawer-close"),
    authGate: document.getElementById("auth-gate"),
    authForm: document.getElementById("auth-form"),
    authTitle: document.getElementById("auth-title"),
    authDesc: document.getElementById("auth-desc"),
    authInputLabel: document.getElementById("auth-input-label"),
    authTokenInput: document.getElementById("auth-token-input"),
    authError: document.getElementById("auth-error"),
    adminPwdForm: document.getElementById("admin-pwd-form"),
    adminPwdCurrentWrap: document.getElementById("admin-pwd-current-wrap"),
    adminPwdCurrent: document.getElementById("admin-pwd-current"),
    adminPwdNew: document.getElementById("admin-pwd-new"),
    adminPwdConfirm: document.getElementById("admin-pwd-confirm"),
    themeToggle: document.getElementById("theme-toggle"),
    themeLabel: document.getElementById("theme-label"),
    lockBtn: document.getElementById("lock-btn"),
  };

  let toastTimer = null;

  function showToast(message, type) {
    els.toast.textContent = message;
    els.toast.className = "toast";
    if (type === "ok") els.toast.classList.add("is-ok");
    if (type === "err") els.toast.classList.add("is-err");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      els.toast.classList.add("hidden");
    }, 4500);
  }

  function applyTheme(theme) {
    const normalized = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", normalized);
    localStorage.setItem(THEME_STORAGE_KEY, normalized);
    els.themeLabel.textContent = normalized === "dark" ? "Light" : "Dark";
  }

  function initTheme() {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved) {
      applyTheme(saved);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      applyTheme("dark");
    } else {
      applyTheme("light");
    }
  }

  function applyAuthModeUi() {
    if (state.authMode && state.authMode.passwordEnabled) {
      if (els.authTitle) els.authTitle.textContent = "Unlock Hasp vault";
      if (els.authDesc) els.authDesc.textContent = "Enter your master password to open an ephemeral admin session (revoked on lock).";
      if (els.authInputLabel) els.authInputLabel.textContent = "Master password";
      els.authTokenInput.placeholder = "Enter master password";
      els.authTokenInput.classList.remove("mono");
      els.authTokenInput.setAttribute("autocomplete", "current-password");
      if (els.adminPwdCurrentWrap) els.adminPwdCurrentWrap.classList.remove("hidden");
    } else {
      if (els.authTitle) els.authTitle.textContent = "Unlock admin console";
      if (els.authDesc) els.authDesc.textContent = "Enter the admin session token printed by haspd. The token stays in this tab session only.";
      if (els.authInputLabel) els.authInputLabel.textContent = "Admin session token";
      els.authTokenInput.placeholder = "hsp_admin_...";
      els.authTokenInput.classList.add("mono");
      els.authTokenInput.setAttribute("autocomplete", "off");
      if (els.adminPwdCurrentWrap) els.adminPwdCurrentWrap.classList.add("hidden");
    }
  }

  async function loadAuthMode() {
    try {
      const r = await fetch("/auth/mode", { credentials: "same-origin" });
      if (r.ok) {
        state.authMode = await r.json();
      }
    } catch {
      state.authMode = { passwordEnabled: false, tokenAuthEnabled: true };
    }
    applyAuthModeUi();
  }

  function showAuthGate(message) {
    applyAuthModeUi();
    els.authGate.classList.remove("hidden");
    if (message) {
      els.authError.textContent = message;
      els.authError.classList.remove("hidden");
    } else {
      els.authError.classList.add("hidden");
    }
    els.authTokenInput.focus();
  }

  function hideAuthGate() {
    els.authGate.classList.add("hidden");
    els.authError.classList.add("hidden");
  }

  async function apiFetch(path, options) {
    const opts = options || {};
    const headers = Object.assign(
      {
        "X-Hasp-Request": "1",
      },
      opts.headers || {}
    );
    if (state.token) {
      headers["Authorization"] = "Bearer " + state.token;
    }
    if (opts.json !== undefined) {
      headers["Content-Type"] = "application/json";
    }

    const response = await fetch(path, {
      method: opts.method || "GET",
      headers,
      body: opts.json !== undefined ? JSON.stringify(opts.json) : opts.body,
      credentials: "same-origin",
    });

    if (response.status === 401 || response.status === 403) {
      if (path !== "/api/health") {
        showAuthGate("Admin session token missing or invalid.");
      }
      const errBody = await safeReadJson(response);
      throw new Error((errBody && errBody.error) || "Unauthorized");
    }

    if (!response.ok) {
      const errBody = await safeReadJson(response);
      throw new Error((errBody && errBody.error) || "Request failed (" + response.status + ")");
    }

    if (opts.rawResponse) {
      return response;
    }
    if (response.status === 204) {
      return null;
    }
    return response.json();
  }

  async function safeReadJson(res) {
    try {
      return await res.json();
    } catch {
      return null;
    }
  }

  function formatUtc(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().replace("T", " ").slice(0, 19);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function makeChipList(items, mono) {
    const wrap = el("div", "chip-list");
    if (!items || items.length === 0) {
      wrap.appendChild(el("span", "muted-text", "None"));
      return wrap;
    }
    for (const item of items) {
      wrap.appendChild(el("span", mono ? "chip chip-mono" : "chip", item));
    }
    return wrap;
  }

  function openDrawer(title, buildContent) {
    state.lastFocused = document.activeElement;
    els.drawerTitle.textContent = title;
    els.drawerBody.textContent = "";
    buildContent(els.drawerBody);
    els.drawerBackdrop.classList.remove("hidden");
    els.drawer.classList.remove("hidden");
    const firstInput = els.drawerBody.querySelector("input, select, textarea, button");
    if (firstInput) firstInput.focus();
  }

  function closeDrawer() {
    els.drawerBackdrop.classList.add("hidden");
    els.drawer.classList.add("hidden");
    els.drawerBody.textContent = "";
    if (state.lastFocused && typeof state.lastFocused.focus === "function") {
      state.lastFocused.focus();
    }
  }

  function switchView(viewName) {
    state.view = viewName;
    for (const item of els.navItems) {
      const active = item.dataset.view === viewName;
      item.classList.toggle("is-active", active);
      if (active) {
        item.setAttribute("aria-current", "page");
      } else {
        item.removeAttribute("aria-current");
      }
    }

    for (const key of Object.keys(els.views)) {
      els.views[key].classList.toggle("hidden", key !== viewName);
    }

    renderHeader();

    if (viewName === "secrets") loadSecrets();
    if (viewName === "profiles") loadProfiles();
    if (viewName === "approvals") loadApprovals();
    if (viewName === "audit") loadAuditAll();
    if (viewName === "settings") loadSettings();
  }

  function renderHeader() {
    els.headerActions.textContent = "";
    if (state.view === "secrets") {
      els.viewTitle.textContent = "Secrets";
      const count = state.secrets.length;
      els.viewMeta.textContent = count + " secret" + (count === 1 ? "" : "s") + " · local vault.enc & Bitwarden Free";
      const btn = el("button", "btn btn-primary", "Add secret");
      btn.type = "button";
      btn.addEventListener("click", openAddSecretDrawer);
      els.headerActions.appendChild(btn);
    } else if (state.view === "profiles") {
      els.viewTitle.textContent = "Agent Profiles";
      const active = state.profiles.filter((p) => !p.revoked).length;
      els.viewMeta.textContent = active + " active of " + state.profiles.length + " configured profiles";
      const btn = el("button", "btn btn-primary", "Create profile");
      btn.type = "button";
      btn.addEventListener("click", openAddProfileDrawer);
      els.headerActions.appendChild(btn);
    } else if (state.view === "approvals") {
      els.viewTitle.textContent = "Human Approvals";
      els.viewMeta.textContent = "Approve or deny blind actions (ask) and one-time break-glass raw reads (ask_raw)";
    } else if (state.view === "audit") {
      els.viewTitle.textContent = "Agentic Audit";
      els.viewMeta.textContent = "Tamper-evident SHA-256 ledger anchored in vault.enc";
    } else if (state.view === "export") {
      els.viewTitle.textContent = "Export & Backup";
      els.viewMeta.textContent = "Portable PBKDF2-SHA512 + AES-256-GCM bundles and safe metadata inventory";
    } else if (state.view === "settings") {
      els.viewTitle.textContent = "Settings";
      els.viewMeta.textContent = "Bitwarden Free CLI, optional Telegram approvals, and remote Cloudflare Access URL";
    }
  }

  async function loadHealth() {
    try {
      const data = await apiFetch("/api/health");
      els.daemonStatus.textContent = "v" + (data.version || "0.2.0") + " · " + (data.status || "ok");
      els.healthDot.className = "status-dot is-ok";
      if (data.bindAddress) {
        els.bindLabel.textContent = data.bindAddress;
      }
      const pending = data.pendingApprovalsCount || 0;
      if (els.navApprovalsBadge) {
        els.navApprovalsBadge.textContent = String(pending);
        els.navApprovalsBadge.classList.toggle("hidden", pending === 0);
      }
    } catch (err) {
      if (err && err.message === "Unauthorized") {
        els.daemonStatus.textContent = "Locked";
        els.healthDot.className = "status-dot is-warn";
      } else {
        els.daemonStatus.textContent = "Offline";
        els.healthDot.className = "status-dot is-err";
      }
    }
  }

  /* ================= Secrets ================= */

  async function loadSecrets() {
    try {
      const data = await apiFetch("/api/secrets");
      state.secrets = Array.isArray(data) ? data : (data.secrets || []);
      populateScopeFilter();
      renderSecrets();
      if (state.view === "secrets") renderHeader();
    } catch (err) {
      if (err.message !== "Unauthorized") {
        showToast("Failed to load secrets: " + err.message, "err");
      }
    }
  }

  function populateScopeFilter() {
    const scopes = new Set();
    for (const s of state.secrets) {
      for (const sc of s.scopes || []) scopes.add(sc);
    }
    const prev = els.secretScopeFilter.value;
    els.secretScopeFilter.textContent = "";
    const allOpt = el("option", "", "All scopes");
    allOpt.value = "";
    els.secretScopeFilter.appendChild(allOpt);
    for (const sc of Array.from(scopes).sort()) {
      const opt = el("option", "", sc);
      opt.value = sc;
      els.secretScopeFilter.appendChild(opt);
    }
    els.secretScopeFilter.value = scopes.has(prev) ? prev : "";
  }

  function renderSecrets() {
    const q = (els.secretSearch.value || "").trim().toLowerCase();
    const scope = els.secretScopeFilter.value;

    const filtered = state.secrets.filter((s) => {
      if (scope && !(s.scopes || []).includes(scope)) return false;
      if (!q) return true;
      const hay = [
        s.name || "",
        s.description || "",
        (s.allowedHosts || []).join(" "),
        (s.scopes || []).join(" "),
      ].join(" ").toLowerCase();
      return hay.includes(q);
    });

    els.secretsTbody.textContent = "";
    if (filtered.length === 0) {
      const tr = el("tr");
      const td = el("td", "table-empty", state.secrets.length === 0
        ? "No secrets stored yet. Add your first secret handle."
        : "No secrets match the active filter.");
      td.colSpan = 8;
      tr.appendChild(td);
      els.secretsTbody.appendChild(tr);
      return;
    }

    for (const s of filtered) {
      const tr = el("tr");

      const handleTd = el("td");
      const stack = el("div", "cell-stack");
      stack.appendChild(el("span", "mono", s.name));
      if (s.description) {
        stack.appendChild(el("span", "cell-sub", s.description));
      }
      handleTd.appendChild(stack);
      tr.appendChild(handleTd);

      const backendTd = el("td");
      const backendStack = el("div", "cell-stack");
      const isBw = String(s.backend || "Local").toLowerCase() === "bitwarden";
      backendStack.appendChild(el("span", isBw ? "badge badge-allow" : "badge badge-neutral", isBw ? "Bitwarden" : "vault.enc"));
      if (isBw && s.externalRef) {
        backendStack.appendChild(el("span", "cell-sub mono", s.externalRef));
      }
      backendTd.appendChild(backendStack);
      tr.appendChild(backendTd);

      const scopesTd = el("td");
      scopesTd.appendChild(makeChipList(s.scopes, false));
      tr.appendChild(scopesTd);

      const hostsTd = el("td");
      const hostStack = el("div", "cell-stack");
      hostStack.appendChild(makeChipList(s.allowedHosts, true));
      if ((s.allowedMethods && s.allowedMethods.length) || (s.allowedPaths && s.allowedPaths.length)) {
        const ruleText = [
          s.allowedMethods && s.allowedMethods.length ? s.allowedMethods.join(",") : "*",
          s.allowedPaths && s.allowedPaths.length ? s.allowedPaths.join(", ") : "/**"
        ].join(" ");
        hostStack.appendChild(el("span", "cell-sub mono", ruleText));
      }
      hostsTd.appendChild(hostStack);
      tr.appendChild(hostsTd);

      const aprTd = el("td");
      const aprChips = el("div", "chip-list");
      if (s.allowLocalExec) aprChips.appendChild(el("span", "badge badge-allow", "Local-Exec"));
      if (s.requireApproval) aprChips.appendChild(el("span", "badge badge-redact", "Ask"));
      if (s.allowApprovalRawRead) aprChips.appendChild(el("span", "badge badge-redact", "Raw-Ask"));
      if (s.allowRawRead) aprChips.appendChild(el("span", "badge badge-deny", "Raw-Auto"));
      if (!s.allowLocalExec && !s.requireApproval && !s.allowApprovalRawRead && !s.allowRawRead) {
        aprChips.appendChild(el("span", "badge badge-neutral", "Blind auto"));
      }
      aprTd.appendChild(aprChips);
      tr.appendChild(aprTd);

      tr.appendChild(el("td", "num", s.rotationCount ?? 0));
      tr.appendChild(el("td", "tabular muted-text", formatUtc(s.updatedAt || s.createdAt)));

      const actTd = el("td", "col-actions");
      const actions = el("div", "row-actions");

      const editBtn = el("button", "btn btn-ghost btn-sm", "Policy");
      editBtn.type = "button";
      editBtn.addEventListener("click", () => openEditSecretPolicyDrawer(s));
      actions.appendChild(editBtn);

      if (!isBw) {
        const rotateBtn = el("button", "btn btn-ghost btn-sm", "Rotate");
        rotateBtn.type = "button";
        rotateBtn.addEventListener("click", () => openRotateSecretDrawer(s));
        actions.appendChild(rotateBtn);
      }

      const delBtn = el("button", "btn btn-danger-ghost btn-sm", "Delete");
      delBtn.type = "button";
      delBtn.addEventListener("click", () => openDeleteSecretDrawer(s));

      actions.appendChild(delBtn);
      actTd.appendChild(actions);
      tr.appendChild(actTd);

      els.secretsTbody.appendChild(tr);
    }
  }

  function makeField(labelText, inputEl, hintText) {
    const group = el("div", "field-group");
    const label = el("label", "field-label", labelText);
    if (inputEl.id) label.htmlFor = inputEl.id;
    group.appendChild(label);
    group.appendChild(inputEl);
    if (hintText) {
      group.appendChild(el("span", "field-hint", hintText));
    }
    return group;
  }

  function parseCsvList(value) {
    return (value || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function openAddSecretDrawer() {
    openDrawer("Add secret", (container) => {
      const form = el("form", "form-stack");

      const notice = el("div", "notice-box", "Choose Local (AES-256-GCM vault.enc) or Bitwarden Free (bw:// reference, value stays in Bitwarden). Values are never returned to the browser.");
      form.appendChild(notice);

      const nameInput = el("input", "input mono");
      nameInput.id = "new-secret-name";
      nameInput.required = true;
      nameInput.placeholder = "github_token";
      nameInput.autocomplete = "off";
      form.appendChild(makeField("Secret handle", nameInput, "Letters, digits, hyphens, or underscores."));

      const backendSelect = el("select", "select");
      backendSelect.id = "new-secret-backend";
      const optLocal = el("option", "", "Local encrypted vault (vault.enc)");
      optLocal.value = "Local";
      const optBw = el("option", "", "Bitwarden Free (bw:// reference)");
      optBw.value = "Bitwarden";
      backendSelect.appendChild(optLocal);
      backendSelect.appendChild(optBw);
      form.appendChild(makeField("Storage backend", backendSelect));

      const valInput = el("input", "input mono");
      valInput.id = "new-secret-value";
      valInput.type = "password";
      valInput.required = true;
      valInput.autocomplete = "new-password";
      valInput.placeholder = "Paste secret value";
      const valGroup = makeField("Secret value", valInput);
      form.appendChild(valGroup);

      const bwRefInput = el("input", "input mono");
      bwRefInput.id = "new-secret-bw-ref";
      bwRefInput.placeholder = "bw://GitHub API/password or bw://Stripe/fields.API_KEY";
      bwRefInput.autocomplete = "off";
      const bwGroup = makeField("Bitwarden reference", bwRefInput, "Format: bw://<item-name-or-id>/password | username | notes | totp | fields.<Name>");
      bwGroup.classList.add("hidden");
      form.appendChild(bwGroup);

      backendSelect.addEventListener("change", () => {
        const isBw = backendSelect.value === "Bitwarden";
        valGroup.classList.toggle("hidden", isBw);
        bwGroup.classList.toggle("hidden", !isBw);
        valInput.required = !isBw;
        bwRefInput.required = isBw;
      });

      const scopesInput = el("input", "input");
      scopesInput.id = "new-secret-scopes";
      scopesInput.value = "shared";
      scopesInput.placeholder = "shared, t3";
      form.appendChild(makeField("Scopes (comma-separated)", scopesInput));

      const hostsInput = el("input", "input mono");
      hostsInput.id = "new-secret-hosts";
      hostsInput.placeholder = "api.github.com, *.example.internal";
      form.appendChild(makeField("Allowed hosts for HTTP injection", hostsInput, "Empty blocks hasp_http injection for this secret."));

      const methodsInput = el("input", "input mono");
      methodsInput.id = "new-secret-methods";
      methodsInput.placeholder = "GET, POST (optional; blank = any)";
      form.appendChild(makeField("Allowed HTTP methods (optional)", methodsInput));

      const pathsInput = el("input", "input mono");
      pathsInput.id = "new-secret-paths";
      pathsInput.placeholder = "/repos/myorg/** (optional; blank = any)";
      form.appendChild(makeField("Allowed URL path globs (optional)", pathsInput, "Blocks '..', '%2F', '%5C', and '%25' automatically."));

      const envInput = el("input", "input mono");
      envInput.id = "new-secret-env";
      envInput.placeholder = "GITHUB_TOKEN";
      form.appendChild(makeField("Env var name (optional)", envInput));

      const descInput = el("input", "input");
      descInput.id = "new-secret-desc";
      descInput.placeholder = "Short purpose note";
      form.appendChild(makeField("Description (optional)", descInput));

      const aprChecks = el("div", "checkbox-group");
      const localExecCb = makeCheckbox("new-secret-local-exec", "Allow blind local subprocess injection (hasp run / hasp_local_exec)", false);
      const askCb = makeCheckbox("new-secret-ask", "Require human approval on each blind use (ask)", false);
      const rawAskCb = makeCheckbox("new-secret-raw-ask", "Allow one-time human-approved raw read (break-glass)", false);
      const rawCb = makeCheckbox("new-secret-raw", "Allow automatic raw read via hasp_get (requires profile opt-in)", false);
      aprChecks.appendChild(localExecCb.label);
      aprChecks.appendChild(askCb.label);
      aprChecks.appendChild(rawAskCb.label);
      aprChecks.appendChild(rawCb.label);
      form.appendChild(aprChecks);

      const errBox = el("p", "form-error hidden");
      form.appendChild(errBox);

      const actions = el("div", "form-actions");
      const cancelBtn = el("button", "btn btn-ghost", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", closeDrawer);
      const submitBtn = el("button", "btn btn-primary", "Store secret");
      submitBtn.type = "submit";
      actions.appendChild(cancelBtn);
      actions.appendChild(submitBtn);
      form.appendChild(actions);

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        errBox.classList.add("hidden");
        submitBtn.disabled = true;
        try {
          const isBw = backendSelect.value === "Bitwarden";
          await apiFetch("/api/secrets", {
            method: "POST",
            json: {
              name: nameInput.value.trim(),
              backend: backendSelect.value,
              value: isBw ? "" : valInput.value,
              externalRef: isBw ? bwRefInput.value.trim() : null,
              description: descInput.value.trim(),
              scopes: parseCsvList(scopesInput.value),
              allowedHosts: parseCsvList(hostsInput.value),
              allowedMethods: parseCsvList(methodsInput.value),
              allowedPaths: parseCsvList(pathsInput.value),
              envVarName: envInput.value.trim() || null,
              requireApproval: askCb.input.checked,
              allowApprovalRawRead: rawAskCb.input.checked,
              allowRawRead: rawCb.input.checked,
              allowLocalExec: localExecCb.input.checked,
            },
          });
          closeDrawer();
          showToast("Stored secret handle " + nameInput.value.trim() + " (" + backendSelect.value + ").", "ok");
          await loadSecrets();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove("hidden");
        } finally {
          submitBtn.disabled = false;
        }
      });

      container.appendChild(form);
    });
  }

  function openEditSecretPolicyDrawer(secret) {
    openDrawer("Edit secret policy", (container) => {
      const form = el("form", "form-stack");
      form.appendChild(el(
        "div",
        "notice-box",
        "Updating policy for " + secret.name + ". Stored secret value is untouched and never displayed."
      ));

      const scopesInput = el("input", "input");
      scopesInput.id = "edit-secret-scopes";
      scopesInput.value = (secret.scopes || ["shared"]).join(", ");
      form.appendChild(makeField("Scopes (comma-separated)", scopesInput));

      const hostsInput = el("input", "input mono");
      hostsInput.id = "edit-secret-hosts";
      hostsInput.value = (secret.allowedHosts || []).join(", ");
      hostsInput.placeholder = "api.github.com (blank = none)";
      form.appendChild(makeField("Allowed hosts", hostsInput));

      const methodsInput = el("input", "input mono");
      methodsInput.id = "edit-secret-methods";
      methodsInput.value = (secret.allowedMethods || []).join(", ");
      methodsInput.placeholder = "GET, POST (optional)";
      form.appendChild(makeField("Allowed HTTP methods", methodsInput));

      const pathsInput = el("input", "input mono");
      pathsInput.id = "edit-secret-paths";
      pathsInput.value = (secret.allowedPaths || []).join(", ");
      pathsInput.placeholder = "/v1/** (optional)";
      form.appendChild(makeField("Allowed URL paths", pathsInput));

      const envInput = el("input", "input mono");
      envInput.id = "edit-secret-env";
      envInput.value = secret.envVarName || "";
      form.appendChild(makeField("Env var name", envInput));

      const descInput = el("input", "input");
      descInput.id = "edit-secret-desc";
      descInput.value = secret.description || "";
      form.appendChild(makeField("Description", descInput));

      const checks = el("div", "checkbox-group");
      const localExecCb = makeCheckbox("edit-secret-local-exec", "Allow blind local subprocess injection (hasp run / hasp_local_exec)", Boolean(secret.allowLocalExec));
      const askCb = makeCheckbox("edit-secret-ask", "Require human approval on each blind use (ask)", Boolean(secret.requireApproval));
      const rawAskCb = makeCheckbox("edit-secret-raw-ask", "Allow one-time human-approved raw read (break-glass)", Boolean(secret.allowApprovalRawRead));
      const rawCb = makeCheckbox("edit-secret-raw", "Allow automatic raw read via hasp_get (requires profile opt-in)", Boolean(secret.allowRawRead));
      checks.appendChild(localExecCb.label);
      checks.appendChild(askCb.label);
      checks.appendChild(rawAskCb.label);
      checks.appendChild(rawCb.label);
      form.appendChild(checks);

      const errBox = el("p", "form-error hidden");
      form.appendChild(errBox);

      const actions = el("div", "form-actions");
      const cancelBtn = el("button", "btn btn-ghost", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", closeDrawer);
      const submitBtn = el("button", "btn btn-primary", "Save policy");
      submitBtn.type = "submit";
      actions.appendChild(cancelBtn);
      actions.appendChild(submitBtn);
      form.appendChild(actions);

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        errBox.classList.add("hidden");
        submitBtn.disabled = true;
        try {
          await apiFetch("/api/secrets/" + encodeURIComponent(secret.name), {
            method: "PATCH",
            json: {
              description: descInput.value.trim(),
              scopes: parseCsvList(scopesInput.value),
              allowedHosts: parseCsvList(hostsInput.value),
              allowedMethods: parseCsvList(methodsInput.value),
              allowedPaths: parseCsvList(pathsInput.value),
              envVarName: envInput.value.trim(),
              allowLocalExec: localExecCb.input.checked,
              requireApproval: askCb.input.checked,
              allowApprovalRawRead: rawAskCb.input.checked,
              allowRawRead: rawCb.input.checked,
            },
          });
          closeDrawer();
          showToast("Updated policy for " + secret.name + ".", "ok");
          await loadSecrets();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove("hidden");
        } finally {
          submitBtn.disabled = false;
        }
      });

      container.appendChild(form);
    });
  }

  function openRotateSecretDrawer(secret) {
    openDrawer("Rotate secret", (container) => {
      const form = el("form", "form-stack");
      form.appendChild(el(
        "div",
        "notice-box",
        "Rotating " + secret.name + " replaces the encrypted value atomically and increments rotation count from " + (secret.rotationCount ?? 0) + "."
      ));

      const valInput = el("input", "input mono");
      valInput.id = "rotate-secret-value";
      valInput.type = "password";
      valInput.required = true;
      valInput.autocomplete = "new-password";
      valInput.placeholder = "New secret value";
      form.appendChild(makeField("New value for " + secret.name, valInput));

      const errBox = el("p", "form-error hidden");
      form.appendChild(errBox);

      const actions = el("div", "form-actions");
      const cancelBtn = el("button", "btn btn-ghost", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", closeDrawer);
      const submitBtn = el("button", "btn btn-primary", "Rotate value");
      submitBtn.type = "submit";
      actions.appendChild(cancelBtn);
      actions.appendChild(submitBtn);
      form.appendChild(actions);

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        errBox.classList.add("hidden");
        submitBtn.disabled = true;
        try {
          await apiFetch("/api/secrets/" + encodeURIComponent(secret.name) + "/rotate", {
            method: "POST",
            json: { value: valInput.value },
          });
          closeDrawer();
          showToast("Rotated secret " + secret.name + ".", "ok");
          await loadSecrets();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove("hidden");
        } finally {
          submitBtn.disabled = false;
        }
      });

      container.appendChild(form);
    });
  }

  function openDeleteSecretDrawer(secret) {
    openDrawer("Delete secret", (container) => {
      const box = el("div", "form-stack");
      box.appendChild(el(
        "div",
        "notice-box",
        "Remove handle " + secret.name + " permanently from vault.enc. Agents referencing this handle will fail until it is recreated."
      ));

      const errBox = el("p", "form-error hidden");
      box.appendChild(errBox);

      const actions = el("div", "form-actions");
      const cancelBtn = el("button", "btn btn-ghost", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", closeDrawer);
      const delBtn = el("button", "btn btn-primary", "Delete " + secret.name);
      delBtn.type = "button";
      delBtn.addEventListener("click", async () => {
        delBtn.disabled = true;
        try {
          await apiFetch("/api/secrets/" + encodeURIComponent(secret.name), { method: "DELETE" });
          closeDrawer();
          showToast("Deleted secret " + secret.name + ".", "ok");
          await loadSecrets();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove("hidden");
          delBtn.disabled = false;
        }
      });

      actions.appendChild(cancelBtn);
      actions.appendChild(delBtn);
      box.appendChild(actions);
      container.appendChild(box);
    });
  }

  /* ================= Agent Profiles ================= */

  async function loadProfiles() {
    try {
      const data = await apiFetch("/api/profiles");
      state.profiles = Array.isArray(data) ? data : (data.profiles || []);
      renderProfiles();
      if (state.view === "profiles") renderHeader();
    } catch (err) {
      if (err.message !== "Unauthorized") {
        showToast("Failed to load profiles: " + err.message, "err");
      }
    }
  }

  function renderProfiles() {
    const q = (els.profileSearch.value || "").trim().toLowerCase();
    const filtered = state.profiles.filter((p) => {
      if (!q) return true;
      const hay = [p.name || "", (p.scopes || []).join(" "), p.tokenPrefix || ""].join(" ").toLowerCase();
      return hay.includes(q);
    });

    els.profilesTbody.textContent = "";
    if (filtered.length === 0) {
      const tr = el("tr");
      const td = el("td", "table-empty", state.profiles.length === 0
        ? "No agent profiles configured yet."
        : "No profiles match the active filter.");
      td.colSpan = 7;
      tr.appendChild(td);
      els.profilesTbody.appendChild(tr);
      return;
    }

    for (const p of filtered) {
      const tr = el("tr");

      const nameTd = el("td");
      nameTd.appendChild(el("span", "mono", p.name));
      tr.appendChild(nameTd);

      const scopesTd = el("td");
      scopesTd.appendChild(makeChipList(p.scopes, false));
      tr.appendChild(scopesTd);

      const permTd = el("td");
      const perms = el("div", "chip-list");
      if (p.allowHttp) perms.appendChild(el("span", "badge badge-allow", "HTTP"));
      if (p.allowExec) perms.appendChild(el("span", "badge badge-neutral", "Exec"));
      if (p.allowLocalExec) perms.appendChild(el("span", "badge badge-allow", "Local-Exec"));
      if (p.allowRawRead) perms.appendChild(el("span", "badge badge-redact", "Raw"));
      if (!p.allowHttp && !p.allowExec && !p.allowLocalExec && !p.allowRawRead) {
        perms.appendChild(el("span", "muted-text", "List only"));
      }
      permTd.appendChild(perms);
      tr.appendChild(permTd);

      tr.appendChild(el("td", "num", (p.maxRequestsPerMinute ?? 60) + " / min"));
      tr.appendChild(el("td", "mono muted-text", p.tokenPrefix ? p.tokenPrefix + "..." : "-"));

      const statusTd = el("td");
      statusTd.appendChild(el(
        "span",
        p.revoked ? "badge badge-deny" : "badge badge-allow",
        p.revoked ? "Revoked" : "Active"
      ));
      tr.appendChild(statusTd);

      const actTd = el("td", "col-actions");
      if (!p.revoked) {
        const revBtn = el("button", "btn btn-danger-ghost btn-sm", "Revoke");
        revBtn.type = "button";
        revBtn.addEventListener("click", () => openRevokeProfileDrawer(p));
        actTd.appendChild(revBtn);
      } else {
        actTd.appendChild(el("span", "muted-text", "Revoked"));
      }
      tr.appendChild(actTd);

      els.profilesTbody.appendChild(tr);
    }
  }

  function openAddProfileDrawer() {
    openDrawer("Create agent profile", (container) => {
      const form = el("form", "form-stack");

      const nameInput = el("input", "input mono");
      nameInput.id = "new-profile-name";
      nameInput.required = true;
      nameInput.placeholder = "t3";
      nameInput.autocomplete = "off";
      form.appendChild(makeField("Profile name", nameInput, "Use the agent harness identifier (t3, hermes, claude, codex)."));

      const scopesInput = el("input", "input");
      scopesInput.id = "new-profile-scopes";
      scopesInput.required = true;
      scopesInput.value = "shared";
      scopesInput.placeholder = "shared, t3";
      form.appendChild(makeField("Assigned scopes", scopesInput));

      const rpmInput = el("input", "input tabular");
      rpmInput.id = "new-profile-rpm";
      rpmInput.type = "number";
      rpmInput.min = "1";
      rpmInput.max = "10000";
      rpmInput.value = "60";
      form.appendChild(makeField("Rate limit (requests per minute)", rpmInput));

      const execCmdsInput = el("input", "input mono");
      execCmdsInput.id = "new-profile-exec-cmds";
      execCmdsInput.placeholder = "gh, git, curl (optional; blank = any if exec enabled)";
      form.appendChild(makeField("Allowed exec binaries (optional)", execCmdsInput, "Restrict hasp_exec to specific executable basenames (never sh/python)."));

      const permGroup = el("div", "checkbox-group");
      const httpCb = makeCheckbox("new-profile-http", "Allow HTTP injection (hasp_http)", true);
      const execCb = makeCheckbox("new-profile-exec", "Allow server subprocess env injection (hasp_exec)", false);
      const localExecCb = makeCheckbox("new-profile-local-exec", "Allow blind local subprocess injection (hasp run / hasp_local_exec)", false);
      const rawCb = makeCheckbox("new-profile-raw", "Allow automatic raw secret read (hasp_get)", false);
      permGroup.appendChild(httpCb.label);
      permGroup.appendChild(execCb.label);
      permGroup.appendChild(localExecCb.label);
      permGroup.appendChild(rawCb.label);
      form.appendChild(permGroup);

      const errBox = el("p", "form-error hidden");
      form.appendChild(errBox);

      const actions = el("div", "form-actions");
      const cancelBtn = el("button", "btn btn-ghost", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", closeDrawer);
      const submitBtn = el("button", "btn btn-primary", "Create & issue token");
      submitBtn.type = "submit";
      actions.appendChild(cancelBtn);
      actions.appendChild(submitBtn);
      form.appendChild(actions);

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        errBox.classList.add("hidden");
        submitBtn.disabled = true;
        try {
          const result = await apiFetch("/api/profiles", {
            method: "POST",
            json: {
              name: nameInput.value.trim(),
              scopes: parseCsvList(scopesInput.value),
              allowHttp: httpCb.input.checked,
              allowExec: execCb.input.checked,
              allowLocalExec: localExecCb.input.checked,
              allowRawRead: rawCb.input.checked,
              allowedExecCommands: parseCsvList(execCmdsInput.value),
              maxRequestsPerMinute: Number.parseInt(rpmInput.value, 10) || 60,
            },
          });
          closeDrawer();
          if (result && result.token) {
            els.tokenRevealName.textContent = nameInput.value.trim();
            els.tokenRevealValue.textContent = result.token;
            els.tokenReveal.classList.remove("hidden");
          }
          showToast("Created profile " + nameInput.value.trim() + ".", "ok");
          await loadProfiles();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove("hidden");
        } finally {
          submitBtn.disabled = false;
        }
      });

      container.appendChild(form);
    });
  }

  function makeCheckbox(id, text, checked) {
    const label = el("label", "checkbox-option");
    const input = document.createElement("input");
    input.type = "checkbox";
    input.id = id;
    input.checked = Boolean(checked);
    label.appendChild(input);
    label.appendChild(el("span", "", text));
    return { label, input };
  }

  function openRevokeProfileDrawer(profile) {
    openDrawer("Revoke profile", (container) => {
      const box = el("div", "form-stack");
      box.appendChild(el(
        "div",
        "notice-box",
        "Revoking " + profile.name + " immediately invalidates its HASP_TOKEN. Active agent calls will be rejected."
      ));
      const errBox = el("p", "form-error hidden");
      box.appendChild(errBox);

      const actions = el("div", "form-actions");
      const cancelBtn = el("button", "btn btn-ghost", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", closeDrawer);
      const revBtn = el("button", "btn btn-primary", "Revoke " + profile.name);
      revBtn.type = "button";
      revBtn.addEventListener("click", async () => {
        revBtn.disabled = true;
        try {
          await apiFetch("/api/profiles/" + encodeURIComponent(profile.name) + "/revoke", { method: "POST" });
          closeDrawer();
          showToast("Revoked profile " + profile.name + ".", "ok");
          await loadProfiles();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.classList.remove("hidden");
          revBtn.disabled = false;
        }
      });
      actions.appendChild(cancelBtn);
      actions.appendChild(revBtn);
      box.appendChild(actions);
      container.appendChild(box);
    });
  }

  /* ================= Agentic Audit ================= */

  async function loadAuditAll() {
    await Promise.all([loadAuditVerify(), loadAuditSummary(), loadAuditEvents()]);
  }

  async function loadAuditVerify() {
    try {
      const data = await apiFetch("/api/audit/verify");
      state.auditVerify = data;
      renderChainBanner(data);
    } catch (err) {
      if (err.message !== "Unauthorized") {
        showToast("Chain verification failed: " + err.message, "err");
      }
    }
  }

  function renderChainBanner(result) {
    els.integrityStrip.classList.remove("is-verified", "is-tampered");
    const isValid = Boolean(result && (result.isValid ?? result.valid));
    if (isValid) {
      els.integrityStrip.classList.add("is-verified");
      els.chainDot.className = "status-dot is-ok";
      els.chainStatusTitle.textContent = "Hash chain verified";
      const total = result.totalEvents ?? result.checkedEvents ?? 0;
      els.chainStatusDetail.textContent = total + " event" + (total === 1 ? "" : "s") + " intact · SHA-256 chain continuous";
    } else {
      els.integrityStrip.classList.add("is-tampered");
      els.chainDot.className = "status-dot is-err";
      const brokenSeq = result && (result.firstBrokenSeq ?? result.brokenAtSeq ?? result.firstInvalidSeq);
      els.chainStatusTitle.textContent = brokenSeq
        ? "Tampering detected at sequence #" + brokenSeq
        : "Audit chain integrity failed";
      els.chainStatusDetail.textContent = (result && (result.errorMessage || result.reason || result.error)) || "Recomputed hash does not match ledger entry.";
    }
  }

  async function loadAuditSummary() {
    try {
      const data = await apiFetch("/api/audit/summary");
      state.auditSummary = data;
      renderAuditSummary(data);
    } catch {
      // Non-fatal
    }
  }

  function renderAuditSummary(summary) {
    els.anomalyBar.textContent = "";
    const anomalies = (summary && summary.anomalies) || [];
    if (anomalies.length > 0) {
      els.anomalyBar.classList.remove("hidden");
      for (const a of anomalies) {
        const text = typeof a === "string"
          ? a
          : ((a.agentProfile ? a.agentProfile + ": " : "") + (a.description || a.code || a.message || JSON.stringify(a)));
        const critical = /exfil|tamper|host|burst/i.test(text);
        els.anomalyBar.appendChild(el("span", critical ? "anomaly-chip is-critical" : "anomaly-chip", text));
      }
    } else {
      els.anomalyBar.classList.add("hidden");
    }

    const agents = (summary && (summary.perAgent || summary.agents || summary.byAgent)) || [];
    const agentRows = Array.isArray(agents)
      ? agents
      : Object.keys(agents).map((k) => Object.assign({ agentProfile: k }, agents[k]));

    if (agentRows.length === 0) {
      els.auditSummaryPanel.classList.add("hidden");
      return;
    }

    els.auditSummaryPanel.classList.remove("hidden");
    const totalEvents = summary.totalEvents ?? agentRows.reduce((acc, r) => acc + (r.totalRequests || r.total || 0), 0);
    const totalRedactions = summary.totalRedactions ?? agentRows.reduce((acc, r) => acc + (r.totalRedactions || r.redactionsCount || 0), 0);
    els.summaryTotals.textContent = totalEvents + " events · " + totalRedactions + " redactions";

    const anomaliesByAgent = new Map();
    for (const a of anomalies) {
      if (a && a.agentProfile) {
        const key = String(a.agentProfile).toLowerCase();
        if (!anomaliesByAgent.has(key)) anomaliesByAgent.set(key, []);
        anomaliesByAgent.get(key).push(a.code || a.description || "Anomaly");
      }
    }

    els.summaryTbody.textContent = "";
    for (const row of agentRows) {
      const tr = el("tr");
      const name = row.agentProfile || row.agent || "unknown";
      tr.appendChild(el("td", "mono", name));
      tr.appendChild(el("td", "num", row.totalRequests ?? row.total ?? 0));
      tr.appendChild(el("td", "num", row.allowedCount ?? row.allowed ?? 0));
      tr.appendChild(el("td", "num", row.deniedCount ?? row.denied ?? 0));
      tr.appendChild(el("td", "num", row.totalRedactions ?? row.redactionsCount ?? 0));

      const flagsTd = el("td");
      const flags = row.anomalies || row.flags || anomaliesByAgent.get(String(name).toLowerCase()) || [];
      if (flags.length > 0) {
        flagsTd.appendChild(makeChipList(flags, false));
      } else {
        flagsTd.appendChild(el("span", "muted-text", "Normal"));
      }
      tr.appendChild(flagsTd);
      els.summaryTbody.appendChild(tr);
    }
  }

  async function loadAuditEvents() {
    const params = new URLSearchParams();
    const agent = els.auditFilterAgent.value.trim();
    const secret = els.auditFilterSecret.value.trim();
    const decision = els.auditFilterDecision.value;
    const limit = els.auditFilterLimit.value;
    if (agent) params.set("agent", agent);
    if (secret) params.set("secret", secret);
    if (decision) params.set("decision", decision);
    if (limit) params.set("limit", limit);

    try {
      const data = await apiFetch("/api/audit" + (params.toString() ? "?" + params.toString() : ""));
      state.auditEvents = Array.isArray(data) ? data : (data.events || []);
      renderAuditEvents();
    } catch (err) {
      if (err.message !== "Unauthorized") {
        showToast("Failed to load audit events: " + err.message, "err");
      }
    }
  }

  function renderAuditEvents() {
    els.auditTbody.textContent = "";
    if (state.auditEvents.length === 0) {
      const tr = el("tr");
      const td = el("td", "table-empty", "No audit events recorded for the current filter.");
      td.colSpan = 10;
      tr.appendChild(td);
      els.auditTbody.appendChild(tr);
      return;
    }

    for (const ev of state.auditEvents.slice().reverse()) {
      const tr = el("tr");
      tr.appendChild(el("td", "num mono", ev.seq));
      tr.appendChild(el("td", "tabular muted-text col-time", formatUtc(ev.timestamp)));
      tr.appendChild(el("td", "mono", ev.agentProfile || "-"));
      tr.appendChild(el("td", "mono", ev.action || "-"));
      tr.appendChild(el("td", "mono", ev.secretName || "-"));
      tr.appendChild(el("td", "mono muted-text", ev.targetHost || "-"));

      const decTd = el("td");
      const dec = ev.decision || "Error";
      const decClass = dec === "Allow" ? "badge badge-allow" : "badge badge-deny";
      decTd.appendChild(el("span", decClass, dec));
      tr.appendChild(decTd);

      const redTd = el("td", "num");
      const redCount = ev.redactionsCount ?? 0;
      if (redCount > 0) {
        redTd.appendChild(el("span", "badge badge-redact", redCount));
      } else {
        redTd.appendChild(el("span", "muted-text", "0"));
      }
      tr.appendChild(redTd);

      tr.appendChild(el("td", "num muted-text", (ev.durationMs ?? 0) + " ms"));
      tr.appendChild(el("td", "muted-text col-note", ev.note || ""));

      els.auditTbody.appendChild(tr);
    }
  }

  async function downloadAuditExport(format) {
    try {
      const res = await apiFetch("/api/audit/export?format=" + encodeURIComponent(format), { rawResponse: true });
      const blob = await res.blob();
      triggerDownload(blob, "hasp-audit." + format);
      showToast("Exported audit log as " + format.toUpperCase() + ".", "ok");
    } catch (err) {
      showToast("Export failed: " + err.message, "err");
    }
  }

  /* ================= Export & Import ================= */

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function updateExportModeUi() {
    const selected = els.exportForm.querySelector('input[name="exportFormat"]:checked');
    const isEnc = !selected || selected.value === "enc";
    els.exportPassphraseFields.classList.toggle("hidden", !isEnc);
    els.btnRunExport.textContent = isEnc ? "Download encrypted backup" : "Download metadata JSON";
  }

  async function handleExportSubmit(e) {
    e.preventDefault();
    const selected = els.exportForm.querySelector('input[name="exportFormat"]:checked');
    const format = selected ? selected.value : "enc";
    const scope = els.exportScope.value.trim() || null;

    if (format === "enc") {
      const p1 = els.exportPassphrase.value;
      const p2 = els.exportPassphraseConfirm.value;
      if (!p1 || p1.length < 8) {
        showToast("Enter a backup passphrase (at least 8 characters).", "err");
        return;
      }
      if (p1 !== p2) {
        showToast("Passphrases do not match.", "err");
        return;
      }
    }

    els.btnRunExport.disabled = true;
    try {
      const res = await apiFetch("/api/export", {
        method: "POST",
        json: {
          format,
          scope,
          passphrase: format === "enc" ? els.exportPassphrase.value : null,
        },
        rawResponse: true,
      });
      const blob = await res.blob();
      const stamp = new Date().toISOString().slice(0, 10);
      const filename = format === "enc"
        ? "hasp-backup-" + stamp + ".hasp.enc"
        : "hasp-metadata-" + stamp + ".json";
      triggerDownload(blob, filename);
      els.exportPassphrase.value = "";
      els.exportPassphraseConfirm.value = "";
      showToast("Downloaded " + filename + ".", "ok");
    } catch (err) {
      showToast("Export failed: " + err.message, "err");
    } finally {
      els.btnRunExport.disabled = false;
    }
  }

  async function handleImportSubmit(e) {
    e.preventDefault();
    els.importResult.classList.add("hidden");
    const file = els.importFile.files && els.importFile.files[0];
    if (!file) {
      showToast("Select a .hasp.enc backup file first.", "err");
      return;
    }
    const passphrase = els.importPassphrase.value;
    if (!passphrase) {
      showToast("Enter the backup passphrase.", "err");
      return;
    }

    const btn = document.getElementById("btn-run-import");
    btn.disabled = true;
    try {
      const buffer = await file.arrayBuffer();
      const base64 = arrayBufferToBase64(buffer);
      const res = await apiFetch("/api/import", {
        method: "POST",
        json: {
          bundleBase64: base64,
          passphrase,
          overwrite: els.importConflict.value === "overwrite",
        },
      });
      els.importResult.textContent =
        "Import complete: " +
        (res.importedCount ?? res.imported ?? 0) + " imported, " +
        (res.overwrittenCount ?? res.updated ?? 0) + " overwritten, " +
        (res.skippedCount ?? res.skipped ?? 0) + " skipped.";
      els.importResult.className = "inline-result is-ok";
      els.importPassphrase.value = "";
      els.importFile.value = "";
      await loadSecrets();
    } catch (err) {
      els.importResult.textContent = "Import failed: " + err.message;
      els.importResult.className = "inline-result is-err";
    } finally {
      btn.disabled = false;
    }
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  /* ================= Approvals & Settings & One-Time Request Page ================= */

  async function loadApprovals() {
    if (!els.approvalsTbody) return;
    try {
      const pendingOnly = els.approvalsPendingOnly && els.approvalsPendingOnly.checked;
      const list = await apiFetch("/api/approvals?pendingOnly=" + (pendingOnly ? "true" : "false"));
      renderApprovals(Array.isArray(list) ? list : []);
      await loadHealth();
    } catch (err) {
      if (err.message !== "Unauthorized") {
        showToast("Failed to load approvals: " + err.message, "err");
      }
    }
  }

  function renderApprovals(list) {
    els.approvalsTbody.textContent = "";
    if (list.length === 0) {
      const tr = el("tr");
      const td = el("td", "table-empty", "No approval requests.");
      td.colSpan = 7;
      tr.appendChild(td);
      els.approvalsTbody.appendChild(tr);
      return;
    }

    for (const req of list) {
      const tr = el("tr");
      tr.appendChild(el("td", "mono", req.agentProfile));

      const typeTd = el("td");
      typeTd.appendChild(el(
        "span",
        req.isRawRead ? "badge badge-deny" : "badge badge-redact",
        req.isRawRead ? "RAW READ" : "BLIND " + String(req.action || "").toUpperCase()
      ));
      tr.appendChild(typeTd);

      tr.appendChild(el("td", "mono", req.secretName));

      const detailTd = el("td");
      const stack = el("div", "cell-stack");
      if (req.targetHost) {
        stack.appendChild(el("span", "mono", (req.httpMethod ? req.httpMethod + " " : "") + req.targetHost + (req.targetPath || "")));
      }
      if (req.reason) {
        stack.appendChild(el("span", "cell-sub", "Agent reason: " + req.reason));
      }
      if (!req.targetHost && !req.reason) {
        stack.appendChild(el("span", "muted-text", "-"));
      }
      detailTd.appendChild(stack);
      tr.appendChild(detailTd);

      const stTd = el("td");
      const st = String(req.status || "Pending");
      const stCls = st === "Approved" ? "badge badge-allow" : (st === "Pending" ? "badge badge-redact" : "badge badge-deny");
      stTd.appendChild(el("span", stCls, st));
      tr.appendChild(stTd);

      tr.appendChild(el("td", "tabular muted-text", formatUtc(req.expiresAt)));

      const actTd = el("td", "col-actions");
      if (st === "Pending") {
        const rowAct = el("div", "row-actions");
        const okBtn = el("button", "btn btn-primary btn-sm", "Approve");
        okBtn.type = "button";
        okBtn.addEventListener("click", () => decideApproval(req.id, true));

        const noBtn = el("button", "btn btn-danger-ghost btn-sm", "Deny");
        noBtn.type = "button";
        noBtn.addEventListener("click", () => decideApproval(req.id, false));

        rowAct.appendChild(okBtn);
        rowAct.appendChild(noBtn);
        actTd.appendChild(rowAct);
      } else {
        actTd.appendChild(el("span", "muted-text", req.decidedBy || "-"));
      }
      tr.appendChild(actTd);
      els.approvalsTbody.appendChild(tr);
    }
  }

  async function decideApproval(id, approve) {
    try {
      await apiFetch("/api/approvals/" + encodeURIComponent(id) + "/decide", {
        method: "POST",
        json: { approve },
      });
      showToast(approve ? "Approved request." : "Denied request.", "ok");
      await loadApprovals();
    } catch (err) {
      showToast("Decision failed: " + err.message, "err");
    }
  }

  async function loadSettings() {
    try {
      const [settings, bwStatus] = await Promise.all([
        apiFetch("/api/settings"),
        apiFetch("/api/bitwarden/status"),
      ]);
      if (settings) {
        els.publicUrlInput.value = settings.publicBaseUrl || "";
        const tg = settings.telegram || {};
        els.tgEnabled.checked = Boolean(tg.enabled);
        els.tgChatId.value = tg.chatId || "";
        els.tgTokenHint.textContent = tg.hasBotToken
          ? "Bot token: stored encrypted in vault.enc"
          : "Bot token: not configured";
      }
      if (bwStatus) {
        els.bwStatusBox.textContent = bwStatus.available
          ? "Bitwarden CLI status: " + bwStatus.status + (bwStatus.userEmail ? " (" + bwStatus.userEmail + ")" : "") +
            " · Server: " + (bwStatus.serverUrl || "bitwarden.com") +
            " · Stored session: " + (bwStatus.hasStoredSession ? "yes" : "no")
          : "Bitwarden CLI unavailable: " + (bwStatus.errorMessage || "install 'bw' CLI and unlock vault");
      }
    } catch (err) {
      if (err.message !== "Unauthorized") {
        showToast("Failed to load settings: " + err.message, "err");
      }
    }
  }

  function openKillswitchDrawer() {
    openDrawer("Emergency Killswitch", (container) => {
      const box = el("div", "form-stack");
      box.appendChild(el(
        "div",
        "notice-box",
        "Revoke ALL active agent profiles immediately? Every agent HASP_TOKEN will stop working at once. Stored secrets remain intact."
      ));
      const actions = el("div", "form-actions");
      const cancelBtn = el("button", "btn btn-ghost", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", closeDrawer);
      const goBtn = el("button", "btn btn-primary", "Revoke all tokens");
      goBtn.type = "button";
      goBtn.addEventListener("click", async () => {
        goBtn.disabled = true;
        try {
          const res = await apiFetch("/api/profiles/revoke-all", { method: "POST" });
          closeDrawer();
          showToast("Killswitch executed: revoked " + (res.revokedCount ?? 0) + " profile(s).", "ok");
          await loadProfiles();
        } catch (err) {
          showToast("Killswitch failed: " + err.message, "err");
          goBtn.disabled = false;
        }
      });
      actions.appendChild(cancelBtn);
      actions.appendChild(goBtn);
      box.appendChild(actions);
      container.appendChild(box);
    });
  }

  async function initOneTimeRequestPage(token) {
    const shell = document.querySelector(".app-shell");
    if (shell) shell.classList.add("hidden");
    els.authGate.classList.add("hidden");
    els.requestPage.classList.remove("hidden");

    const titleEl = document.getElementById("req-title");
    const metaEl = document.getElementById("req-meta");
    const formEl = document.getElementById("req-form");
    const doneEl = document.getElementById("req-done");
    const errEl = document.getElementById("req-error");
    const backendEl = document.getElementById("req-backend");
    const localWrap = document.getElementById("req-local-wrap");
    const bwWrap = document.getElementById("req-bw-wrap");
    const valueEl = document.getElementById("req-value");
    const bwRefEl = document.getElementById("req-bw-ref");
    const hostsEl = document.getElementById("req-hosts");
    const methodsEl = document.getElementById("req-methods");
    const pathsEl = document.getElementById("req-paths");
    const reqAprEl = document.getElementById("req-require-approval");
    const rawAprEl = document.getElementById("req-allow-raw-approval");
    const declineBtn = document.getElementById("req-decline");
    const submitBtn = document.getElementById("req-submit");

    backendEl.addEventListener("change", () => {
      const isBw = backendEl.value === "Bitwarden";
      localWrap.classList.toggle("hidden", isBw);
      bwWrap.classList.toggle("hidden", !isBw);
    });

    try {
      const res = await fetch("/request-api/" + encodeURIComponent(token), { credentials: "same-origin" });
      const data = await safeReadJson(res);
      if (!res.ok || !data) {
        metaEl.textContent = (data && data.error) || "This secret request link is invalid or has expired.";
        return;
      }

      titleEl.textContent = "Store secret: " + data.secretName;
      if (data.status !== "Pending") {
        metaEl.textContent = "This request is already " + data.status + " and cannot be submitted again.";
        return;
      }

      metaEl.textContent =
        "Requested by agent '" + data.agentProfile + "' · Scopes: " + (data.scopes || []).join(", ") +
        " · Expires: " + formatUtc(data.expiresAt) +
        " · Agent-authored reason (untrusted text): " + (data.reason || "-");

      hostsEl.value = (data.allowedHosts || []).join(", ");
      methodsEl.value = (data.allowedMethods || []).join(", ");
      pathsEl.value = (data.allowedPaths || []).join(", ");
      formEl.classList.remove("hidden");

      declineBtn.addEventListener("click", async () => {
        declineBtn.disabled = true;
        submitBtn.disabled = true;
        await fetch("/request-api/" + encodeURIComponent(token) + "/decline", {
          method: "POST",
          headers: { "X-Hasp-Request": "1" },
          credentials: "same-origin",
        });
        formEl.classList.add("hidden");
        doneEl.textContent = "Request declined. No secret was stored.";
        doneEl.className = "inline-result is-err";
      });

      formEl.addEventListener("submit", async (e) => {
        e.preventDefault();
        errEl.classList.add("hidden");
        submitBtn.disabled = true;
        try {
          const isBw = backendEl.value === "Bitwarden";
          const r = await fetch("/request-api/" + encodeURIComponent(token) + "/submit", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-Hasp-Request": "1",
            },
            credentials: "same-origin",
            body: JSON.stringify({
              backend: backendEl.value,
              value: isBw ? "" : valueEl.value,
              externalRef: isBw ? bwRefEl.value.trim() : null,
              allowedHosts: parseCsvList(hostsEl.value),
              allowedMethods: parseCsvList(methodsEl.value),
              allowedPaths: parseCsvList(pathsEl.value),
              requireApproval: reqAprEl.checked,
              allowApprovalRawRead: rawAprEl.checked,
              allowLocalExec: Boolean(document.getElementById("req-allow-local-exec")?.checked),
            }),
          });
          const body = await safeReadJson(r);
          if (!r.ok) {
            throw new Error((body && body.error) || "Failed to store secret.");
          }
          valueEl.value = "";
          formEl.classList.add("hidden");
          doneEl.textContent = "Saved '" + data.secretName + "' to Hasp (" + backendEl.value + "). You can close this tab and return to your agent.";
          doneEl.className = "inline-result is-ok";
        } catch (err) {
          errEl.textContent = err.message;
          errEl.classList.remove("hidden");
          submitBtn.disabled = false;
        }
      });
    } catch (err) {
      metaEl.textContent = "Error loading request: " + err.message;
    }
  }

  /* ================= Event Wiring ================= */

  function bindEvents() {
    for (const item of els.navItems) {
      item.addEventListener("click", () => switchView(item.dataset.view));
    }

    els.themeToggle.addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-theme");
      applyTheme(current === "dark" ? "light" : "dark");
    });

    els.lockBtn.addEventListener("click", async () => {
      const prevToken = state.token;
      state.token = "";
      sessionStorage.removeItem(SESSION_TOKEN_KEY);
      els.tokenReveal.classList.add("hidden");
      els.tokenRevealValue.textContent = "";
      if (prevToken && prevToken.startsWith("hsp_sess_")) {
        try {
          await fetch("/auth/logout", {
            method: "POST",
            headers: {
              "X-Hasp-Request": "1",
              "Authorization": "Bearer " + prevToken,
            },
            credentials: "same-origin",
          });
        } catch {
          // Best-effort server-side session revocation.
        }
      }
      showAuthGate("");
    });

    els.authForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const raw = els.authTokenInput.value;
      if (!raw) return;

      const usePassword = Boolean(state.authMode && state.authMode.passwordEnabled) &&
        !raw.trim().startsWith("hsp_admin_");

      if (usePassword) {
        try {
          const r = await fetch("/auth/login", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-Hasp-Request": "1",
            },
            credentials: "same-origin",
            body: JSON.stringify({ password: raw }),
          });
          const body = await safeReadJson(r);
          if (!r.ok || !body || !body.token) {
            throw new Error((body && body.error) || "Invalid master password.");
          }
          state.token = body.token;
          sessionStorage.setItem(SESSION_TOKEN_KEY, body.token);
          els.authTokenInput.value = "";
          hideAuthGate();
          await bootstrapData();
        } catch (err) {
          state.token = "";
          sessionStorage.removeItem(SESSION_TOKEN_KEY);
          showAuthGate(err.message || "Invalid master password.");
        }
        return;
      }

      const candidate = raw.trim();
      state.token = candidate;
      try {
        await apiFetch("/api/secrets");
        sessionStorage.setItem(SESSION_TOKEN_KEY, candidate);
        els.authTokenInput.value = "";
        hideAuthGate();
        await bootstrapData();
      } catch (err) {
        state.token = "";
        sessionStorage.removeItem(SESSION_TOKEN_KEY);
        showAuthGate(err.message || "Invalid admin token.");
      }
    });

    els.secretSearch.addEventListener("input", renderSecrets);
    els.secretScopeFilter.addEventListener("change", renderSecrets);
    document.getElementById("btn-refresh-secrets").addEventListener("click", loadSecrets);

    els.profileSearch.addEventListener("input", renderProfiles);
    document.getElementById("btn-refresh-profiles").addEventListener("click", loadProfiles);
    const killBtn = document.getElementById("btn-killswitch-profiles");
    if (killBtn) killBtn.addEventListener("click", openKillswitchDrawer);

    const refAprBtn = document.getElementById("btn-refresh-approvals");
    if (refAprBtn) refAprBtn.addEventListener("click", loadApprovals);
    if (els.approvalsPendingOnly) els.approvalsPendingOnly.addEventListener("change", loadApprovals);

    if (els.bwSessionForm) {
      els.bwSessionForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const session = els.bwSessionInput.value.trim();
        if (!session) return;
        try {
          await apiFetch("/api/bitwarden/session", { method: "POST", json: { session } });
          els.bwSessionInput.value = "";
          showToast("Stored encrypted BW_SESSION in vault.enc.", "ok");
          await loadSettings();
        } catch (err) {
          showToast("Failed: " + err.message, "err");
        }
      });
      document.getElementById("btn-bw-sync").addEventListener("click", async () => {
        try {
          await apiFetch("/api/bitwarden/sync", { method: "POST" });
          showToast("Bitwarden vault synced.", "ok");
          await loadSettings();
        } catch (err) {
          showToast("Sync failed: " + err.message, "err");
        }
      });
      document.getElementById("btn-bw-clear").addEventListener("click", async () => {
        try {
          await apiFetch("/api/bitwarden/session", { method: "POST", json: { clear: true } });
          showToast("Cleared stored Bitwarden session.", "ok");
          await loadSettings();
        } catch (err) {
          showToast("Failed: " + err.message, "err");
        }
      });
    }

    if (els.tgSettingsForm) {
      els.tgSettingsForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await apiFetch("/api/settings/telegram", {
            method: "POST",
            json: {
              enabled: els.tgEnabled.checked,
              chatId: els.tgChatId.value.trim(),
              botToken: els.tgBotToken.value.trim() || null,
            },
          });
          els.tgBotToken.value = "";
          showToast(els.tgEnabled.checked ? "Telegram approvals enabled." : "Telegram approvals disabled.", "ok");
          await loadSettings();
        } catch (err) {
          showToast("Telegram update failed: " + err.message, "err");
        }
      });
      document.getElementById("btn-tg-test").addEventListener("click", async () => {
        try {
          const res = await apiFetch("/api/settings/telegram/test", { method: "POST" });
          showToast((res && res.message) || "Test message sent.", "ok");
        } catch (err) {
          showToast("Telegram test failed: " + err.message, "err");
        }
      });
    }

    if (els.publicUrlForm) {
      els.publicUrlForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
          await apiFetch("/api/settings/public-url", {
            method: "POST",
            json: { publicBaseUrl: els.publicUrlInput.value.trim() || null },
          });
          showToast("Saved public base URL.", "ok");
        } catch (err) {
          showToast("Failed: " + err.message, "err");
        }
      });
    }

    if (els.adminPwdForm) {
      els.adminPwdForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const next = els.adminPwdNew.value;
        const confirm = els.adminPwdConfirm.value;
        if (next !== confirm) {
          showToast("New passwords do not match.", "err");
          return;
        }
        try {
          await apiFetch("/api/admin/password", {
            method: "POST",
            json: {
              currentPassword: els.adminPwdCurrent ? els.adminPwdCurrent.value : null,
              newPassword: next,
            },
          });
          if (els.adminPwdCurrent) els.adminPwdCurrent.value = "";
          els.adminPwdNew.value = "";
          els.adminPwdConfirm.value = "";
          await loadAuthMode();
          showToast("Master password updated. Other sessions revoked.", "ok");
        } catch (err) {
          showToast("Password update failed: " + err.message, "err");
        }
      });
    }

    document.getElementById("btn-copy-token").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(els.tokenRevealValue.textContent || "");
        showToast("Token copied to clipboard.", "ok");
      } catch {
        showToast("Select and copy the token manually.", "err");
      }
    });
    document.getElementById("btn-dismiss-token").addEventListener("click", () => {
      els.tokenReveal.classList.add("hidden");
      els.tokenRevealValue.textContent = "";
    });

    document.getElementById("btn-verify-chain").addEventListener("click", loadAuditVerify);
    document.getElementById("btn-export-audit-json").addEventListener("click", () => downloadAuditExport("json"));
    document.getElementById("btn-export-audit-csv").addEventListener("click", () => downloadAuditExport("csv"));

    els.auditFilterForm.addEventListener("submit", (e) => {
      e.preventDefault();
      loadAuditEvents();
    });
    document.getElementById("btn-reset-audit").addEventListener("click", () => {
      els.auditFilterAgent.value = "";
      els.auditFilterSecret.value = "";
      els.auditFilterDecision.value = "";
      els.auditFilterLimit.value = "100";
      loadAuditEvents();
    });

    for (const radio of els.exportForm.querySelectorAll('input[name="exportFormat"]')) {
      radio.addEventListener("change", updateExportModeUi);
    }
    els.exportForm.addEventListener("submit", handleExportSubmit);
    els.importForm.addEventListener("submit", handleImportSubmit);

    els.drawerClose.addEventListener("click", closeDrawer);
    els.drawerBackdrop.addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !els.drawer.classList.contains("hidden")) {
        closeDrawer();
      }
    });
  }

  async function bootstrapData() {
    await loadHealth();
    await loadSecrets();
    if (state.view === "profiles") await loadProfiles();
    if (state.view === "audit") await loadAuditAll();
  }

  async function init() {
    initTheme();
    const reqMatch = window.location.pathname.match(/^\/request\/([^/]+)$/);
    if (reqMatch) {
      await initOneTimeRequestPage(decodeURIComponent(reqMatch[1]));
      return;
    }
    bindEvents();
    renderHeader();
    updateExportModeUi();
    await loadAuthMode();
    await loadHealth();
    if (!state.token) {
      showAuthGate("");
      return;
    }
    await bootstrapData();
  }

  init();
})();
