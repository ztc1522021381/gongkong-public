/* ============================================================
   账户区与三级 RBAC 权限引擎（user / engineer / admin）

   安全底线：
     - 未知角色一律归一化为 "user"，绝不默认映射为 "admin"；
     - loginRequired() 仅看 AUTH.required，与 showBilling() 解耦；
     - 支持 data-min-role="engineer|admin" + data-deny-mode="hide|lock"，
       同时兼容旧版 data-admin="1"。
   ============================================================ */

const ROLE_RANK = {user: 1, engineer: 2, admin: 3};
const ROLE_LABELS = {user: "观察者", engineer: "工程师", admin: "管理员"};
const ROLE_DESCS = {
  user: "可查看项目、运行只读仿真与历史记录；写操作与硬件操作处于锁态。",
  engineer: "可导入工程、导出 PDF 验收报告、调用 L0/L1 外部工具并提交 L2 审批申请（仅看自己提交的单）。",
  admin: "拥有全部权限：审批/驳回 L2 真机烧录、触发 Kill Switch、配置模型/MCP、管理团队成员。",
};

const AUTH = {
  scope: null,
  ctx: null,
  balance: null,
  runCap: null,
  required: false,
  role: "user",
  canSwitchRole: false,
  vendorLoaded: false,
  vendorBusy: false,
  authNotice: null, // {kind: "warn"|"bad", text: string}
};

function normalizeRole(role) {
  const r = String(role || "").trim().toLowerCase();
  if (r === "admin") return "admin";
  if (r === "engineer") return "engineer";
  return "user";
}

function hasRole(minRole) {
  return (ROLE_RANK[normalizeRole(AUTH.role)] || 1) >= (ROLE_RANK[normalizeRole(minRole)] || 99);
}

function isEngineer() {
  return hasRole("engineer");
}

function isAdmin() {
  return hasRole("admin");
}

function _avatarColor(name) {
  const palette = ["#2563eb", "#4f46e5", "#0891b2", "#059669", "#d97706", "#7c3aed", "#0d9488", "#e11d48"];
  const s = String(name || "local");
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return palette[h % palette.length];
}

function _displayUsername() {
  if (AUTH.ctx && !AUTH.ctx.is_anonymous) {
    return AUTH.ctx.username || (AUTH.ctx.user_id ? String(AUTH.ctx.user_id).slice(0, 8) : "用户");
  }
  return "local";
}

function _applyMinRoleEl(el, minRole, mode) {
  const ok = hasRole(minRole);
  const label = ROLE_LABELS[normalizeRole(minRole)] || minRole;
  if (mode === "lock") {
    el.style.display = "";
    el.dataset.locked = ok ? "0" : "1";
    if ("disabled" in el) el.disabled = !ok;
    if (!ok) {
      if (!el.dataset.origTitle) el.dataset.origTitle = el.title || "";
      el.title = `需要 ${label}（${minRole}）及以上权限`;
    } else if (el.dataset.origTitle !== undefined) {
      el.title = el.dataset.origTitle;
    }
  } else {
    el.style.display = ok ? "" : "none";
  }
}

function applyRoleUI() {
  AUTH.role = normalizeRole(AUTH.role);
  const role = AUTH.role;
  const admin = isAdmin();
  document.documentElement.dataset.role = role;

  // 新版声明式三级权限：data-min-role + data-deny-mode (hide | lock)
  document.querySelectorAll("[data-min-role]").forEach((el) => {
    const minRole = el.dataset.minRole || "admin";
    const mode = el.dataset.denyMode || "hide";
    _applyMinRoleEl(el, minRole, mode);
  });

  // 兼容旧版 data-admin="1"
  document.querySelectorAll('[data-admin="1"]').forEach((el) => {
    el.style.display = admin ? "" : "none";
  });

  // 更新旧顶栏角色按钮（若存在）
  const btn = $("roleBtn");
  if (btn) {
    btn.textContent = ROLE_LABELS[role] || "观察者";
    btn.className = `role-btn is-${role}${AUTH.canSwitchRole ? "" : " locked"}`;
    btn.title = AUTH.canSwitchRole
      ? `当前：${ROLE_LABELS[role]}（点击切换三级权限）`
      : `当前：${ROLE_LABELS[role]}（由登录账号角色决定）`;
  }

  // 更新左下角用户资料胶囊卡
  const uname = _displayUsername();
  const av = $("acctAvatar");
  if (av) {
    av.textContent = (uname[0] || "U").toUpperCase();
    av.style.background = _avatarColor(uname);
  }
  if ($("acctName")) $("acctName").textContent = uname;
  const badge = $("acctRoleBadge");
  if (badge) {
    badge.textContent = ROLE_LABELS[role];
    badge.className = `role-badge role-${role}`;
  }
  if ($("popUserTitle")) $("popUserTitle").textContent = uname;
  if ($("popUserSub")) {
    const tid = (AUTH.ctx && AUTH.ctx.tenant_id) || "default";
    $("popUserSub").textContent = showBilling() && AUTH.balance != null
      ? `${tid} · ${AUTH.balance.toFixed(2)} 点`
      : `${tid} · ${ROLE_LABELS[role]}`;
  }
  const roleSwitchWrap = $("popRoleSwitch");
  if (roleSwitchWrap) {
    roleSwitchWrap.style.display = AUTH.canSwitchRole ? "" : "none";
    roleSwitchWrap.querySelectorAll("button[data-role]").forEach((b) => {
      b.classList.toggle("on", b.dataset.role === role);
    });
  }
  const outBtn = $("popAuthAction");
  if (outBtn) {
    const loggedIn = !!(AUTH.ctx && !AUTH.ctx.is_anonymous);
    outBtn.textContent = loggedIn ? "退出登录" : "登录账号";
  }

  // 无权限页面自动回跳工作台
  if (typeof showView === "function") {
    if (!admin && $("v-rsi") && $("v-rsi").classList.contains("active")) showView("summary");
    if (!admin && $("v-team") && $("v-team").classList.contains("active")) showView("summary");
    if (!isEngineer() && $("v-security") && $("v-security").classList.contains("active")) showView("summary");
  }
  if (S && Array.isArray(S.projects) && S.projects.length) {
    document.querySelectorAll("#projList .del").forEach((el) => { el.style.display = admin ? "" : "none"; });
  }
  const hasSpec = !!(S && S.spec && Array.isArray(S.spec.points));
  if (typeof renderPoints === "function" && hasSpec) renderPoints();
  if (typeof renderCode === "function" && hasSpec) renderCode();
  if (typeof renderTests === "function" && hasSpec) renderTests();
}

async function setPreviewRole(nextRole) {
  if (!AUTH.canSwitchRole) {
    speak("当前账号登录模式下，权限由账号角色决定", true);
    return;
  }
  const target = normalizeRole(nextRole);
  try {
    const r = await postJSON("/api/auth/role", {role: target});
    if (r.error) { speak(r.error, true); return; }
    AUTH.role = normalizeRole(r.role || target);
    applyRoleUI();
    speak(`已切换为「${ROLE_LABELS[AUTH.role]}」`);
  } catch (e) {
    speak("切换角色失败：" + e.message, true);
  }
}

async function toggleRole() {
  const order = ["user", "engineer", "admin"];
  const next = order[(order.indexOf(AUTH.role) + 1) % order.length];
  await setPreviewRole(next);
}

async function loadAuthStatus() {
  try {
    const r = await getJSON("/api/auth/status");
    AUTH.scope = r.scope || null;
    AUTH.required = !!r.required;
    AUTH.role = normalizeRole(r.role);
    AUTH.canSwitchRole = r.can_switch_role === true;
  } catch (e) {
    AUTH.scope = null;
    AUTH.required = false;
    AUTH.role = "user";
    AUTH.canSwitchRole = false;
  }
  applyAuthUI();
  applyRoleUI();
}

function loginRequired() {
  return !!AUTH.required;
}

function showBilling() {
  return !!(AUTH.scope && AUTH.scope.needs_identity);
}

function needsAccount() {
  return loginRequired() || showBilling();
}

function _renderAuthNotice() {
  const el = $("authNotice");
  if (!el) return;
  if (!AUTH.authNotice || !AUTH.authNotice.text) {
    el.style.display = "none";
    el.textContent = "";
    return;
  }
  el.style.display = "";
  el.className = `auth-notice ${AUTH.authNotice.kind || "warn"}`;
  el.textContent = AUTH.authNotice.text;
}

function showAuthScreen(notice) {
  if (notice) AUTH.authNotice = notice;
  _renderAuthNotice();
  const scr = $("authScreen");
  if (scr) {
    scr.style.display = "flex";
    setTimeout(() => { if ($("lgUser")) $("lgUser").focus(); }, 30);
  }
}

function hideAuthScreen() {
  const scr = $("authScreen");
  if (scr) scr.style.display = "none";
}

function applyAuthUI() {
  const box = $("acctBox");
  const vb = $("btnVendorBal");
  const balEl = $("acctBal");
  const billing = showBilling();
  const loggedIn = !!(AUTH.ctx && !AUTH.ctx.is_anonymous);
  const canQueryVendor = billing && (!AUTH.required || loggedIn) && isAdmin();

  if (vb) vb.style.display = canQueryVendor ? "" : "none";
  if (canQueryVendor && !AUTH.vendorLoaded && !AUTH.vendorBusy) {
    queryVendorBalance(true);
  }
  if (box) {
    box.style.display = needsAccount() ? "" : "none";
  }
  if (balEl) {
    balEl.style.display = billing ? "" : "none";
    balEl.textContent = AUTH.balance == null ? "—" : AUTH.balance.toFixed(2) + " 点";
  }
  if (AUTH.required && !loggedIn) {
    showAuthScreen();
  } else {
    hideAuthScreen();
  }
  // 兼容旧弹窗 ID（若存在）
  const legacyMask = $("loginMask");
  if (legacyMask) legacyMask.style.display = "none";
}

async function refreshMe() {
  if (!needsAccount()) return;
  try {
    const r = await getJSON("/api/auth/me");
    if (r.error) return;
    AUTH.ctx = r.context || null;
    AUTH.balance = r.balance;
    AUTH.runCap = r.run_cap ?? null;
    AUTH.scope = r.scope || AUTH.scope;
    if (AUTH.ctx && AUTH.ctx.role) {
      // 阶段 6.10：未知角色一律回落 "user"，绝不默认映射为 "admin"
      AUTH.role = normalizeRole(AUTH.ctx.role);
    }
    applyAuthUI();
    applyRoleUI();
    if (showBilling() && isAdmin() && !(AUTH.required && (!AUTH.ctx || AUTH.ctx.is_anonymous))) {
      queryVendorBalance(true);
    }
  } catch (e) { /* 拿不到就保持现状 */ }
}

async function doLogin() {
  const tenant = (($("lgTenant") && $("lgTenant").value) || "default").trim() || "default";
  const username = (($("lgUser") && $("lgUser").value) || "").trim();
  const password = ($("lgPass") && $("lgPass").value) || "";
  const st = $("lgStatus");
  if (!username || !password) {
    if (st) { st.textContent = "用户名和口令不能为空"; st.className = "auth-status err"; }
    return;
  }
  busy($("lgGo"), true, "登录中…");
  try {
    const r = await postJSON("/api/auth/login", {tenant, username, password});
    if (r.error) {
      if (st) { st.textContent = r.error; st.className = "auth-status err"; }
      return;
    }
    if (st) { st.textContent = ""; st.className = "auth-status"; }
    if ($("lgPass")) $("lgPass").value = "";
    AUTH.authNotice = null;
    AUTH.ctx = r.context || null;
    if (AUTH.ctx && AUTH.ctx.role) AUTH.role = normalizeRole(AUTH.ctx.role);
    await refreshMe();
    applyAuthUI();
    applyRoleUI();
    window.dispatchEvent(new CustomEvent("auth:login", {detail: AUTH.ctx}));
    if (typeof loadProjects === "function") { try { loadProjects(); } catch (e) {} }
    if (typeof refreshSecurityBadge === "function") { try { refreshSecurityBadge(); } catch (e) {} }
    speak("已登录 " + tenant + " / " + username);
  } catch (e) {
    if (st) { st.textContent = "登录失败：" + e.message; st.className = "auth-status err"; }
  } finally {
    busy($("lgGo"), false);
  }
}

async function doLogout() {
  try {
    await postJSON("/api/auth/logout", {});
    AUTH.ctx = null;
    AUTH.balance = null;
    AUTH.role = "user";
    closeAcctPopover();
    applyAuthUI();
    applyRoleUI();
    speak("已退出登录");
  } catch (e) {
    speak("登出失败：" + e.message, true);
  }
}

function _shortVendorErr(raw) {
  const s = String(raw || "查询失败");
  if (/401|authentication/i.test(s)) return "API Key 无效或未授权（401）";
  if (/403|forbidden/i.test(s)) return "无权查询厂商余额（403）";
  if (/429|rate.?limit/i.test(s)) return "请求过于频繁，请稍后重试（429）";
  if (/timeout|timed out/i.test(s)) return "请求超时，请稍后重试";
  const cleaned = s.replace(/\{[\s\S]*\}/, "").trim().replace(/[:：]+$/, "");
  return (cleaned || "厂商接口返回异常").slice(0, 32);
}

async function queryVendorBalance(silent) {
  if (silent && AUTH.role !== "admin") return;
  const btn = $("btnVendorBal");
  if (AUTH.vendorBusy) return;
  AUTH.vendorBusy = true;
  if (btn && !silent) { btn.textContent = "厂商余额：查询中…"; btn.disabled = true; }
  try {
    const r = await getJSON("/api/balance/vendor");
    AUTH.vendorLoaded = true;
    const total = r.ok ? (r.total == null ? "未返回数额" : `${r.total} ${r.currency || ""}`.trim()) : _shortVendorErr(r.reason || "查不了");
    if (btn) {
      btn.textContent = `厂商余额：${total}`;
      btn.title = r.ok ? `厂商余额：${total}` : String(r.reason || "查询失败");
      btn.className = `chip vendor-res ${r.ok ? "ok" : "bad"}`;
    }
    if ($("pfVendorBal")) {
      $("pfVendorBal").textContent = r.ok ? total : total;
      $("pfVendorBal").title = r.ok ? total : String(r.reason || "");
    }
  } catch (e) {
    const msg = _shortVendorErr(e.message || "");
    if (btn) { btn.textContent = `厂商余额：${msg}`; btn.title = String(e.message || ""); btn.className = "chip vendor-res bad"; }
    if ($("pfVendorBal")) $("pfVendorBal").textContent = msg;
  } finally {
    AUTH.vendorBusy = false;
    if (btn) btn.disabled = false;
  }
}

/* ---------- Account Popover & Profile Drawer ---------- */
function toggleAcctPopover(force) {
  const pop = $("acctPopover");
  if (!pop) return;
  const open = force === undefined ? !pop.classList.contains("open") : !!force;
  pop.classList.toggle("open", open);
}
function closeAcctPopover() {
  toggleAcctPopover(false);
}

function _buildPermRowsHtml() {
  const items = [
    ["user", "查看项目、只读仿真、运行记录"],
    ["user", "配置与测试模型 API（支持 22 个官方预设）"],
    ["engineer", "导入工程（.st / .ioc / TIA）、导出验收 PDF"],
    ["engineer", "调用嵌入式外部适配器（L0/L1）与提交 L2 审批"],
    ["engineer", "只读查看自己提交的烧录审批单"],
    ["admin", "批准/驳回 L2 真机烧录单"],
    ["admin", "触发 G2 真机一键急停（Kill Switch）"],
    ["admin", "模型接口 / MCP / 删除项目"],
    ["admin", "团队成员与三级 RBAC 权限管理"],
  ];
  return items.map(([minRole, label]) => {
    const ok = hasRole(minRole);
    return `<div class="perm-row ${ok ? "ok" : "locked"}">
      <span class="perm-ic">${ok ? "✓" : "🔒"}</span>
      <span class="perm-lbl">${esc(label)}</span>
      <span class="role-badge role-${minRole}">${esc(ROLE_LABELS[minRole])}</span>
    </div>`;
  }).join("");
}

function openProfileDrawer(focusTab) {
  closeAcctPopover();
  const dr = $("profileDrawer");
  if (!dr) return;
  const uname = _displayUsername();
  const uid = (AUTH.ctx && AUTH.ctx.user_id) || "anonymous";
  const tid = (AUTH.ctx && AUTH.ctx.tenant_id) || "default";
  const role = normalizeRole(AUTH.role);
  const av = $("pfAvatar");
  if (av) { av.textContent = (uname[0] || "U").toUpperCase(); av.style.background = _avatarColor(uname); }
  if ($("pfName")) $("pfName").textContent = uname;
  if ($("pfUid")) $("pfUid").textContent = uid;
  if ($("pfTenant")) $("pfTenant").textContent = tid;
  const badge = $("pfRoleBadge");
  if (badge) { badge.textContent = ROLE_LABELS[role]; badge.className = `role-badge role-${role}`; }
  if ($("pfRoleDesc")) $("pfRoleDesc").textContent = ROLE_DESCS[role] || "";
  if ($("pfBillingCard")) {
    $("pfBillingCard").style.display = showBilling() ? "" : "none";
    if ($("pfCredits")) $("pfCredits").textContent = AUTH.balance == null ? "—" : `${AUTH.balance.toFixed(2)} 点`;
    if ($("pfRunCap")) $("pfRunCap").textContent = AUTH.runCap == null ? "—" : `${AUTH.runCap} 点/次`;
    if ($("pfVendorRow")) $("pfVendorRow").style.display = isAdmin() ? "" : "none";
  }
  if ($("pfPwdCard")) {
    $("pfPwdCard").style.display = (AUTH.ctx && !AUTH.ctx.is_anonymous) ? "" : "none";
  }
  if ($("pfMustChangeBanner")) {
    $("pfMustChangeBanner").style.display = (AUTH.ctx && AUTH.ctx.must_change) ? "" : "none";
  }
  if ($("pfPermMatrix")) $("pfPermMatrix").innerHTML = _buildPermRowsHtml();
  if ($("pfPwdStatus")) { $("pfPwdStatus").textContent = ""; $("pfPwdStatus").className = "frow-status"; }
  dr.classList.add("open");
  if (focusTab === "perms" && $("pfPermMatrix")) {
    $("pfPermMatrix").scrollIntoView({behavior: "smooth", block: "nearest"});
  }
}

function closeProfileDrawer() {
  const dr = $("profileDrawer");
  if (dr) dr.classList.remove("open");
}

async function doChangePassword() {
  const oldPw = ($("pfOldPwd") && $("pfOldPwd").value) || "";
  const newPw = ($("pfNewPwd") && $("pfNewPwd").value) || "";
  const cfmPw = ($("pfCfmPwd") && $("pfCfmPwd").value) || "";
  const st = $("pfPwdStatus");
  if (!oldPw || !newPw) { if (st) { st.textContent = "请填写当前口令与新口令"; st.className = "frow-status err"; } return; }
  if (newPw.length < 8 || newPw.length > 64) { if (st) { st.textContent = "新口令长度需在 8–64 位之间"; st.className = "frow-status err"; } return; }
  if (!/[A-Za-z]/.test(newPw) || !/\d/.test(newPw)) { if (st) { st.textContent = "新口令必须同时包含字母与数字"; st.className = "frow-status err"; } return; }
  if (newPw !== cfmPw) { if (st) { st.textContent = "两次输入的新口令不一致"; st.className = "frow-status err"; } return; }
  busy($("pfPwdSave"), true, "更新中…");
  try {
    const r = await postJSON("/api/auth/password", {old_password: oldPw, new_password: newPw});
    if (r.error) { if (st) { st.textContent = r.error; st.className = "frow-status err"; } return; }
    if ($("pfOldPwd")) $("pfOldPwd").value = "";
    if ($("pfNewPwd")) $("pfNewPwd").value = "";
    if ($("pfCfmPwd")) $("pfCfmPwd").value = "";
    if (AUTH.ctx) AUTH.ctx.must_change = false;
    if ($("pfMustChangeBanner")) $("pfMustChangeBanner").style.display = "none";
    if (st) { st.textContent = r.message || "口令已更新，其他设备会话已失效"; st.className = "frow-status ok"; }
    speak("口令已更新");
  } catch (e) {
    if (st) { st.textContent = "修改失败：" + e.message; st.className = "frow-status err"; }
  } finally {
    busy($("pfPwdSave"), false);
  }
}

function bindAuthUI() {
  const rb = $("roleBtn");
  if (rb) rb.onclick = toggleRole;
  const go = $("lgGo");
  if (go) go.onclick = doLogin;
  const pass = $("lgPass");
  if (pass) pass.addEventListener("keydown", (e) => { if (e.key === "Enter") doLogin(); });
  const eye = $("lgPassEye");
  if (eye && pass) {
    eye.onclick = () => {
      const show = pass.type === "password";
      pass.type = show ? "text" : "password";
      eye.textContent = show ? "🙈" : "👁";
    };
  }
  const out = $("btnLogout");
  if (out) out.onclick = doLogout;
  const anchor = $("acctAnchorBtn");
  if (anchor) anchor.onclick = (e) => { e.stopPropagation(); toggleAcctPopover(); };
  document.addEventListener("click", (e) => {
    const pop = $("acctPopover");
    if (pop && pop.classList.contains("open") && !e.target.closest("#acctAnchor")) closeAcctPopover();
  });
  const popProfile = $("popProfile");
  if (popProfile) popProfile.onclick = () => openProfileDrawer("profile");
  const popPerms = $("popPerms");
  if (popPerms) popPerms.onclick = () => openProfileDrawer("perms");
  const popTour = $("popTour");
  if (popTour) popTour.onclick = () => { closeAcctPopover(); if (typeof startTour === "function") startTour(true); };
  const popAuth = $("popAuthAction");
  if (popAuth) popAuth.onclick = () => {
    if (AUTH.ctx && !AUTH.ctx.is_anonymous) doLogout();
    else { closeAcctPopover(); showAuthScreen({kind: "warn", text: "请使用管理员分配的账号登录"}); }
  };
  document.querySelectorAll("#popStyleSeg button[data-ui]").forEach((b) => {
    b.onclick = () => {
      if (typeof applyUiStyle === "function") applyUiStyle(b.dataset.ui);
      if (typeof refreshThemeCharts === "function") refreshThemeCharts();
    };
  });
  document.querySelectorAll("#popThemeSeg button[data-th]").forEach((b) => {
    b.onclick = () => {
      const pref = b.dataset.th;
      const eff = pref === "system"
        ? (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
        : pref;
      applyTheme(eff);
      try { localStorage.setItem("gk_theme_pref", pref); } catch (e) {}
      document.querySelectorAll("#popThemeSeg button").forEach(x => x.classList.toggle("on", x.dataset.th === pref));
    };
  });
  document.querySelectorAll("#popRoleSwitch button[data-role]").forEach((b) => {
    b.onclick = () => setPreviewRole(b.dataset.role);
  });
  if ($("pfClose")) $("pfClose").onclick = closeProfileDrawer;
  if ($("pfPwdSave")) $("pfPwdSave").onclick = doChangePassword;
  if ($("pfCopyUid")) $("pfCopyUid").onclick = () => {
    const uid = ($("pfUid") && $("pfUid").textContent) || "";
    if (navigator.clipboard && uid) navigator.clipboard.writeText(uid).then(() => speak("已复制用户 ID"));
  };
  if ($("pfVendorRefresh")) $("pfVendorRefresh").onclick = () => queryVendorBalance(false);
  const vb = $("btnVendorBal");
  if (vb) vb.onclick = () => queryVendorBalance(false);
  window.addEventListener("auth:expired", () => {
    if (!AUTH.required) return;
    AUTH.ctx = null;
    AUTH.role = "user";
    applyAuthUI();
    applyRoleUI();
    showAuthScreen({kind: "warn", text: "会话已过期或被踢下线，请重新登录以继续操作"});
  });
  window.addEventListener("auth:must_change", () => {
    openProfileDrawer("profile");
    if ($("pfMustChangeBanner")) $("pfMustChangeBanner").style.display = "";
    if ($("pfOldPwd")) setTimeout(() => $("pfOldPwd").focus(), 80);
  });
}
