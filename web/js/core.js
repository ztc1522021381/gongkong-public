/* ============================================================
   基础设施：DOM 小工具、请求封装、CSRF、会话 id。
   所有模块共用，不含任何业务判断。
   ============================================================ */
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const COLS = ["#22c55e","#3b82f6","#f59e0b","#ef4444","#06b6d4","#a855f7","#10b981","#f97316","#6366f1","#64748b"];
const isNum = (v) => typeof v === "number";
const bit = (v) => (isNum(v) ? (v >= 0.5 ? 1 : 0) : (v ? 1 : 0));

/* ================= 四套精选界面风格（液态玻璃 / 纸白工程台 / 触感仪表盘 / 暖琥珀玻璃） ================= */
const VALID_UI_STYLES = new Set(["clear", "paper", "tactile", "amber"]);
function normalizeUiStyle(style) {
  const s = String(style || "").trim().toLowerCase();
  if (s === "a") return "paper";
  if (s === "b") return "tactile";
  if (s === "d") return "amber";
  return VALID_UI_STYLES.has(s) ? s : "clear";
}
function updateThemeButtons() {
  const isLight = document.documentElement.dataset.theme === "light";
  const curUi = normalizeUiStyle(document.documentElement.dataset.ui);
  const tBtn = $("btnThemeToggle");
  if (tBtn) {
    tBtn.textContent = isLight ? "☾ 深色" : "☀ 浅色";
  }
  document.querySelectorAll("#popStyleSeg button[data-ui]").forEach(b => {
    b.classList.toggle("on", b.dataset.ui === curUi);
  });
}
function applyUiStyle(style) {
  const s = normalizeUiStyle(style);
  document.documentElement.dataset.ui = s;
  try { localStorage.setItem("gk_ui_style", s); } catch (e) {}
  updateThemeButtons();
}
function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("gk_theme", t); } catch (e) {}
  updateThemeButtons();
}
(() => {
  let th = "dark";
  let ui = "clear";
  try {
    const pref = localStorage.getItem("gk_theme_pref") || localStorage.getItem("gk_theme") || "dark";
    if (pref === "system") {
      th = (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) ? "light" : "dark";
    } else {
      th = pref === "light" ? "light" : "dark";
    }
    const savedUi = localStorage.getItem("gk_ui_style");
    ui = savedUi ? normalizeUiStyle(savedUi) : "clear";
  } catch (e) {}
  applyUiStyle(ui);
  applyTheme(th);
})();

document.addEventListener("pointermove", (e) => {
  if (document.documentElement.dataset.ui !== "clear") return;
  const el = e.target && e.target.closest && e.target.closest("button");
  if (!el) return;
  const r = el.getBoundingClientRect();
  el.style.setProperty("--mx", `${e.clientX - r.left}px`);
  el.style.setProperty("--my", `${e.clientY - r.top}px`);
});

/* ================= 自定义统一黑白/玻璃下拉组件 ================= */
const ENHANCED_SELECTS = new WeakMap();
function closeAllSelects() {
  document.querySelectorAll(".cselect.open").forEach(x => x.classList.remove("open"));
}
function syncEnhancedSelect(sel) {
  const wrap = ENHANCED_SELECTS.get(sel);
  if (!wrap) return;
  const label = wrap.querySelector(".cselect-val");
  const menu = wrap.querySelector(".cselect-menu");
  const opts = Array.from(sel.options || []);
  const active = opts.find(o => o.value === sel.value) || opts[0];
  label.textContent = active ? active.textContent : "";
  menu.innerHTML = "";
  opts.forEach(o => {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "cselect-opt" + (o.value === sel.value ? " active" : "");
    item.textContent = o.textContent;
    item.disabled = !!o.disabled;
    item.onclick = (e) => {
      e.stopPropagation();
      if (o.disabled) return;
      sel.value = o.value;
      closeAllSelects();
      syncEnhancedSelect(sel);
      sel.dispatchEvent(new Event("change", { bubbles: true }));
    };
    menu.appendChild(item);
  });
}
function enhanceSelect(sel) {
  if (!sel || ENHANCED_SELECTS.has(sel)) return;
  const wrap = document.createElement("div");
  wrap.className = "cselect";
  sel.parentNode.insertBefore(wrap, sel);
  sel.classList.add("cselect-native");
  wrap.appendChild(sel);
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "cselect-btn";
  btn.innerHTML = '<span class="cselect-val"></span><span class="cselect-arrow">▾</span>';
  const menu = document.createElement("div");
  menu.className = "cselect-menu";
  wrap.appendChild(btn);
  wrap.appendChild(menu);
  ENHANCED_SELECTS.set(sel, wrap);
  btn.onclick = (e) => {
    e.stopPropagation();
    const was = wrap.classList.contains("open");
    closeAllSelects();
    if (!was) { syncEnhancedSelect(sel); wrap.classList.add("open"); }
  };
  sel.addEventListener("change", () => syncEnhancedSelect(sel));
  new MutationObserver(() => syncEnhancedSelect(sel)).observe(sel, { childList: true, attributes: true, subtree: true });
  syncEnhancedSelect(sel);
}
document.addEventListener("click", closeAllSelects);
document.addEventListener("DOMContentLoaded", () => {
  updateThemeButtons();
  const tBtn = $("btnThemeToggle");
  if (tBtn) tBtn.onclick = () => {
    applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
    if (typeof refreshThemeCharts === "function") refreshThemeCharts();
  };
  ["dirSel", "projSel", "modelSel", "sigDs", "llmPreset", "mcpPreset"].forEach(id => enhanceSelect($(id)));
});

window.addEventListener("error", (e) => {
  const el = $("speak");
  if (el) { el.textContent = "脚本错误：" + e.message + " @" + (e.filename || "").split("/").pop() + ":" + e.lineno; el.className = "err"; }
});
window.addEventListener("unhandledrejection", (e) => {
  const el = $("speak");
  if (el) { el.textContent = "异步错误：" + (e.reason && e.reason.message || e.reason); el.className = "err"; }
});

/* 写接口要带启动时生成的令牌（后端注入在 index.html 的 meta 里）；别的网页读不到它 */
const CSRF = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";

/* 会话 id：使用 CSPRNG 生成，每个标签页一个，后端状态按 (session, task) 隔离 */
const SESSION = sessionStorage.getItem("gk_session") || (() => {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  const s = Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  sessionStorage.setItem("gk_session", s);
  return s;
})();

/* 所有请求自动带上 session */
function withSession(url) {
  if (!url || url.includes("session=")) return url;
  return url + (url.includes("?") ? "&" : "?") + "session=" + encodeURIComponent(SESSION);
}
async function getJSON(url) {
  const r = await fetch(withSession(url), {cache: "no-store"});
  if (r.status === 401 && typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("auth:expired", {detail: {url}}));
  }
  const reqHdr = r.headers.get("X-Request-Id") || "";
  const txt = await r.text();
  try {
    const d = txt ? JSON.parse(txt) : {};
    if (!r.ok && !d.error) d.error = "HTTP " + r.status + " " + r.statusText;
    if (!r.ok && !d.request_id && reqHdr) d.request_id = reqHdr;
    if (r.status === 403 && d.code === "PASSWORD_CHANGE_REQUIRED" && typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("auth:must_change", {detail: d}));
    }
    return d;
  } catch (e) { throw new Error("HTTP " + r.status + "：" + (txt || r.statusText).slice(0, 120)); }
}
async function postJSON(url, body) {
  const b = Object.assign({session: SESSION}, body || {});
  const r = await fetch(url, {method: "POST", headers: {"Content-Type": "application/json", "X-CSRF-Token": CSRF}, body: JSON.stringify(b)});
  if (r.status === 401 && typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("auth:expired", {detail: {url}}));
  }
  const reqHdr = r.headers.get("X-Request-Id") || "";
  const txt = await r.text();
  try {
    const d = txt ? JSON.parse(txt) : {};
    if (!r.ok && !d.error) d.error = "HTTP " + r.status + " " + r.statusText;
    if (!r.ok && !d.request_id && reqHdr) d.request_id = reqHdr;
    if (r.status === 403 && d.code === "PASSWORD_CHANGE_REQUIRED" && typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("auth:must_change", {detail: d}));
    }
    return d;
  } catch (e) { return {error: "HTTP " + r.status + "：" + (txt || r.statusText).slice(0, 120), request_id: reqHdr || ""}; }
}

/* ================= 大白话结构化错误卡（发生了什么 + 下一步 + 重试 + request_id） ================= */
function _errNextStep(errObj) {
  if (errObj && errObj.next_step) return String(errObj.next_step);
  const msg = String((errObj && errObj.error) || errObj || "");
  if (msg.includes("401") || msg.includes("未登录") || msg.includes("过期")) return "请重新登录后再试。";
  if (msg.includes("403") || msg.includes("无权")) return "如需此操作，请联系租户管理员授权。";
  if (msg.includes("网络") || msg.includes("Failed to fetch")) return "请检查本地服务是否正在运行，稍后点击重试。";
  if (msg.includes("口令")) return "请确认口令满足 8–64 位，且同时包含字母与数字。";
  return "可点击「重试」再执行一次；若仍失败，请将下方请求编号发给管理员排查。";
}
function formatErrText(errObj) {
  const raw = errObj && errObj.error;
  const what = (raw && typeof raw === "object")
    ? String(raw.message || raw.code || "操作未成功")
    : String(raw || errObj || "操作未成功");
  const next = (raw && typeof raw === "object" && raw.next_step) ? String(raw.next_step) : _errNextStep(errObj);
  const rid = (errObj && errObj.request_id) ? `（编号：${errObj.request_id}）` : "";
  return `${what} — ${next}${rid}`;
}
function showErrorCard(container, errObj, retryFn) {
  if (!container) return;
  const raw = errObj && errObj.error;
  const what = (raw && typeof raw === "object")
    ? String(raw.message || raw.code || "操作未能完成")
    : String(raw || errObj || "操作未能完成");
  const next = (raw && typeof raw === "object" && raw.next_step) ? String(raw.next_step) : _errNextStep(errObj);
  const rid = (errObj && errObj.request_id) ? String(errObj.request_id) : "";
  container.innerHTML = `<div class="err-card" role="alert">
    <div class="err-card-hd"><b>操作未完成</b>${rid ? `<span class="err-rid mono">${esc(rid)}</span>` : ""}</div>
    <div class="err-card-what">${esc(what)}</div>
    <div class="err-card-next">下一步：${esc(next)}</div>
    ${typeof retryFn === "function" ? '<div class="err-card-ft"><button type="button" class="ghost sm err-retry">重试</button></div>' : ""}
  </div>`;
  if (typeof retryFn === "function") {
    const btn = container.querySelector(".err-retry");
    if (btn) btn.onclick = retryFn;
  }
}

/* ================= 3 步可跳过新手引导（localStorage.gk_tour_done） ================= */
const TOUR_STEPS = [
  {
    title: "① 选方向与工程",
    body: "在左上角选择工程方向（PLC 或嵌入式）与当前项目，也可直接拖入 .st、.ioc 或 EPLAN .aml 文件开始。",
  },
  {
    title: "② 输入需求或点示例运行",
    body: "在首页输入框用大白话描述控制逻辑，或点击下方示例，按下右侧 ↑ 箭头即可自动生成、校验并逐周期仿真。",
  },
  {
    title: "③ 查看验收、实训评分与器件速查",
    body: "完成后可在右侧结果区或「Agent / 实训考核 / 器件速查」查看验收报告、自动评分与公开 IEC 端子规范。",
  },
];
let _TOUR_IDX = 0;
function _renderTourStep() {
  const s = TOUR_STEPS[_TOUR_IDX] || TOUR_STEPS[0];
  if ($("tourBadge")) $("tourBadge").textContent = `步骤 ${_TOUR_IDX + 1} / ${TOUR_STEPS.length}`;
  if ($("tourTitle")) $("tourTitle").textContent = s.title;
  if ($("tourBody")) $("tourBody").textContent = s.body;
  if ($("tourPrev")) $("tourPrev").style.display = _TOUR_IDX > 0 ? "" : "none";
  if ($("tourNext")) $("tourNext").textContent = _TOUR_IDX >= TOUR_STEPS.length - 1 ? "完成" : "下一步";
  const dots = $("tourDots");
  if (dots) {
    dots.querySelectorAll("i").forEach((el, i) => el.classList.toggle("on", i === _TOUR_IDX));
  }
}
function startTour(force) {
  try {
    if (!force && localStorage.getItem("gk_tour_done") === "1") return;
  } catch (e) {}
  const authScr = $("authScreen");
  if (!force && authScr && authScr.style.display !== "none" && window.getComputedStyle(authScr).display !== "none") return;
  _TOUR_IDX = 0;
  _renderTourStep();
  const mask = $("tourMask");
  if (mask) mask.style.display = "flex";
}
function closeTour(markDone) {
  const mask = $("tourMask");
  if (mask) mask.style.display = "none";
  if (markDone) {
    try { localStorage.setItem("gk_tour_done", "1"); } catch (e) {}
  }
}
document.addEventListener("DOMContentLoaded", () => {
  if ($("tourSkip")) $("tourSkip").onclick = () => closeTour(true);
  if ($("tourClose")) $("tourClose").onclick = () => closeTour(true);
  if ($("tourPrev")) $("tourPrev").onclick = () => { if (_TOUR_IDX > 0) { _TOUR_IDX--; _renderTourStep(); } };
  if ($("tourNext")) $("tourNext").onclick = () => {
    if (_TOUR_IDX < TOUR_STEPS.length - 1) { _TOUR_IDX++; _renderTourStep(); }
    else closeTour(true);
  };
  document.addEventListener("keydown", (e) => {
    const mask = $("tourMask");
    if (e.key === "Escape" && mask && mask.style.display === "flex") closeTour(true);
  });
  setTimeout(() => startTour(false), 900);
});

let _speakTimer = null;
function hideSpeakToast() {
  const t = $("speakToast");
  if (t) t.classList.remove("show");
  if (_speakTimer) { clearTimeout(_speakTimer); _speakTimer = null; }
}
function speak(msg, err) {
  const el = $("speak");
  if (el) {
    el.textContent = msg;
    el.className = err ? "err" : "";
    el.classList.remove("flash"); void el.offsetWidth; el.classList.add("flash");   // 每条消息都淡入一次
  }
  const dock = $("simDock");
  const visibleInDock = !!(el && dock && dock.classList.contains("open") && el.offsetParent !== null);
  const toast = $("speakToast");
  if (toast) {
    if (visibleInDock || !msg) {
      hideSpeakToast();
    } else {
      toast.textContent = msg;
      toast.className = "speak-toast show" + (err ? " err" : "");
      toast.onclick = hideSpeakToast;
      if (_speakTimer) clearTimeout(_speakTimer);
      _speakTimer = setTimeout(hideSpeakToast, err ? 6000 : 4200);
    }
  }
}
/* 按钮忙碌态：禁用 + 转圈，结束后恢复原文字 */
function busy(btn, on, label) {
  if (!btn) return;
  if (on) { btn.dataset.label = btn.textContent; btn.disabled = true; btn.innerHTML = '<span class="spin"></span>' + (label || "处理中"); }
  else { btn.disabled = false; if (btn.dataset.label) btn.textContent = btn.dataset.label; }
}
