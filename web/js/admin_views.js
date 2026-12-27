/* ============================================================
   管理与板级视图（Phase 3）：
     - 团队与权限管理台（#v-team · 仅 Admin）
     - 独立安全审批与 Kill Switch 控制台（#v-security · Engineer 只读本人 / Admin 审批与急停）
     - 嵌入式外部适配器健康面板（#v-adapters）
   ============================================================ */

let _TEAM_USERS = [];
let _TEAM_FILTER = "all";
let _APPR_CACHE = [];

function _genStrongPwd() {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnpqrstuvwxyz";
  const digits = "23456789";
  const syms = "!@#$%";
  const all = upper + lower + digits + syms;
  const pick = (pool) => {
    const b = new Uint8Array(1);
    crypto.getRandomValues(b);
    return pool[b[0] % pool.length];
  };
  const out = [pick(upper), pick(lower), pick(digits), pick(syms)];
  while (out.length < 16) out.push(pick(all));
  for (let i = out.length - 1; i > 0; i--) {
    const b = new Uint8Array(1);
    crypto.getRandomValues(b);
    const j = b[0] % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out.join("");
}

/* ---------- 1. 团队与权限管理台 ---------- */
async function loadAdminUsers() {
  if (!isAdmin()) return;
  const tbody = $("teamBody");
  if (!tbody) return;
  tbody.innerHTML = '<tr><td colspan="5" class="empty">加载中…</td></tr>';
  try {
    const r = await getJSON("/api/admin/users");
    if (r.error) {
      tbody.innerHTML = '<tr><td colspan="5" id="teamErrCell"></td></tr>';
      if (typeof showErrorCard === "function") showErrorCard($("teamErrCell"), r, loadAdminUsers);
      else $("teamErrCell").textContent = r.error;
      return;
    }
    _TEAM_USERS = r.users || [];
    renderAdminUsers();
  } catch (e) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty">加载失败：${esc(e.message)}</td></tr>`;
  }
}

function renderAdminUsers() {
  const tbody = $("teamBody");
  if (!tbody) return;
  const q = (($("teamSearch") && $("teamSearch").value) || "").trim().toLowerCase();
  const activeAdmins = {};
  _TEAM_USERS.forEach((u) => {
    if (u.role === "admin" && !u.disabled) {
      activeAdmins[u.tenant_id] = (activeAdmins[u.tenant_id] || 0) + 1;
    }
  });
  const rows = _TEAM_USERS.filter((u) => {
    if (_TEAM_FILTER !== "all" && u.role !== _TEAM_FILTER) return false;
    if (q && !`${u.username} ${u.tenant_id} ${u.user_id}`.toLowerCase().includes(q)) return false;
    return true;
  });
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty">没有匹配的成员</td></tr>';
    return;
  }
  tbody.innerHTML = rows.map((u) => {
    const lastAdmin = u.role === "admin" && !u.disabled && (activeAdmins[u.tenant_id] || 0) <= 1;
    const init = (String(u.username || "U")[0] || "U").toUpperCase();
    return `<tr>
      <td style="text-align:left">
        <div class="user-cell">
          <span class="mini-av" style="background:${_avatarColor(u.username)}">${esc(init)}</span>
          <div><div class="u-nm">${esc(u.username)}</div><div class="u-sub mono">${esc(u.tenant_id)} · ${esc(String(u.user_id).slice(0, 8))}</div></div>
        </div>
      </td>
      <td>
        <select class="inline-sel" data-uid="${esc(u.user_id)}" data-cur="${esc(u.role)}" ${lastAdmin ? 'disabled title="最后一个活跃 Admin 禁止降级"' : ""}>
          <option value="user"${u.role === "user" ? " selected" : ""}>观察者 (user)</option>
          <option value="engineer"${u.role === "engineer" ? " selected" : ""}>工程师 (engineer)</option>
          <option value="admin"${u.role === "admin" ? " selected" : ""}>管理员 (admin)</option>
        </select>
      </td>
      <td>
        <span class="res ${u.disabled ? "bad" : (u.locked ? "warn" : "ok")}">${u.disabled ? "已停用" : (u.locked ? "已锁定" : "活跃")}</span>
        ${u.must_change ? '<span class="u-flag">待改密</span>' : ""}
      </td>
      <td class="mono" style="font-size:11px;color:var(--text-muted)">${u.created_at ? new Date(u.created_at * 1000).toISOString().slice(0, 10) : "—"}</td>
      <td style="text-align:right;white-space:nowrap">
        ${u.locked ? `<button type="button" class="ghost sm" data-act="unlock" data-uid="${esc(u.user_id)}" data-nm="${esc(u.username)}">解锁</button>` : ""}
        <button type="button" class="ghost sm" data-act="reset" data-uid="${esc(u.user_id)}" data-nm="${esc(u.username)}">重置口令</button>
        <button type="button" class="ghost sm" data-act="kick" data-uid="${esc(u.user_id)}" data-nm="${esc(u.username)}">踢下线</button>
        <button type="button" class="ghost sm ${u.disabled ? "" : "danger"}" data-act="toggle" data-uid="${esc(u.user_id)}" data-dis="${u.disabled ? "1" : "0"}" data-nm="${esc(u.username)}" ${lastAdmin ? 'disabled title="最后一个活跃 Admin 禁止停用"' : ""}>${u.disabled ? "启用" : "停用"}</button>
      </td>
    </tr>`;
  }).join("");

  tbody.querySelectorAll("select.inline-sel").forEach((sel) => {
    sel.onchange = async () => {
      const uid = sel.dataset.uid, cur = sel.dataset.cur, next = sel.value;
      if (next === cur) return;
      if (!window.confirm(`确认将该成员角色从 ${cur} 修改为 ${next}？修改将立即踢出其全部在线会话。`)) {
        sel.value = cur; return;
      }
      const r = await postJSON("/api/admin/users/role", {user_id: uid, role: next});
      if (r.error) { speak("修改角色失败：" + r.error, true); sel.value = cur; return; }
      speak("已更新成员角色");
      loadAdminUsers();
    };
  });
  tbody.querySelectorAll("button[data-act]").forEach((btn) => {
    btn.onclick = async () => {
      const act = btn.dataset.act, uid = btn.dataset.uid, nm = btn.dataset.nm;
      if (act === "unlock") {
        const r = await postJSON("/api/admin/users/unlock", {user_id: uid});
        if (r.error) { speak(typeof formatErrText === "function" ? formatErrText(r) : r.error, true); return; }
        speak(`已解锁账号「${nm}」`);
        loadAdminUsers();
      } else if (act === "kick") {
        if (!window.confirm(`确定立即踢出「${nm}」的全部在线会话？`)) return;
        const r = await postJSON("/api/admin/users/kick", {user_id: uid});
        if (r.error) { speak(r.error, true); return; }
        speak(`已吊销「${nm}」的 ${r.revoked_sessions || 0} 个会话`);
      } else if (act === "toggle") {
        const nextDis = btn.dataset.dis !== "1";
        if (!window.confirm(`确定${nextDis ? "停用" : "启用"}账号「${nm}」？`)) return;
        const r = await postJSON("/api/admin/users/status", {user_id: uid, disabled: nextDis});
        if (r.error) { speak(r.error, true); return; }
        speak(`已${nextDis ? "停用" : "启用"}「${nm}」`);
        loadAdminUsers();
      } else if (act === "reset") {
        const np = window.prompt(`为「${nm}」输入新口令（至少 8 位）：`, _genStrongPwd());
        if (!np) return;
        const r = await postJSON("/api/admin/users/reset_password", {user_id: uid, new_password: np});
        if (r.error) { speak(r.error, true); return; }
        speak(`已重置「${nm}」口令并清空其在线会话`);
      }
    };
  });
}

function openNewUserModal() {
  const m = $("newUserMask");
  if (!m) return;
  if ($("nuTenant")) $("nuTenant").value = (AUTH.ctx && AUTH.ctx.tenant_id) || "default";
  if ($("nuUser")) $("nuUser").value = "";
  if ($("nuPass")) $("nuPass").value = _genStrongPwd();
  if ($("nuStatus")) { $("nuStatus").textContent = ""; $("nuStatus").className = "frow-status"; }
  m.style.display = "";
}

async function submitNewUser() {
  const tenant = (($("nuTenant") && $("nuTenant").value) || "default").trim();
  const username = (($("nuUser") && $("nuUser").value) || "").trim();
  const password = ($("nuPass") && $("nuPass").value) || "";
  const checked = document.querySelector('input[name="nuRole"]:checked');
  const role = checked ? checked.value : "user";
  const st = $("nuStatus");
  busy($("nuSave"), true, "创建中…");
  try {
    const r = await postJSON("/api/admin/users/create", {tenant, username, password, role});
    if (r.error) { if (st) { st.textContent = r.error; st.className = "frow-status err"; } return; }
    $("newUserMask").style.display = "none";
    speak(`已创建成员 ${tenant} / ${username}（${role}）`);
    loadAdminUsers();
  } catch (e) {
    if (st) { st.textContent = e.message; st.className = "frow-status err"; }
  } finally {
    busy($("nuSave"), false);
  }
}

/* ---------- 2. 安全审批与 G2 Kill Switch 控制台 ---------- */
async function refreshSecurityBadge() {
  const pill = $("secStatusPill");
  const navBadge = $("nvSecPending");
  const killBanner = $("killBanner");
  let killActive = false;
  try {
    const ad = await getJSON("/api/embedded/adapters");
    killActive = !!ad.kill_switch_active;
  } catch (e) {}
  let pending = 0;
  if (isEngineer()) {
    try {
      const r = await getJSON("/api/flash/approvals");
      pending = (r.approvals || []).filter((x) => x.status === "pending").length;
    } catch (e) {}
  }
  if (killBanner) killBanner.style.display = killActive ? "flex" : "none";
  if (navBadge) {
    navBadge.textContent = pending > 0 ? String(pending) : "";
    navBadge.style.display = pending > 0 ? "" : "none";
  }
  if (pill) {
    if (killActive) {
      pill.className = "sec-pill danger";
      pill.innerHTML = '<span class="sdot"></span><span>急停已锁定（需重启）</span>';
    } else if (pending > 0) {
      pill.className = "sec-pill warn";
      pill.innerHTML = `<span class="sdot"></span><span>待审批 (${pending})</span>`;
    } else {
      pill.className = "sec-pill ok";
      pill.innerHTML = '<span class="sdot"></span><span>L0 只读就绪</span>';
    }
  }
}

async function loadOpsStatus() {
  const box = $("opsStatusBox");
  const grid = $("opsStatusGrid");
  if (!box || !grid) return;
  if (!isAdmin()) { box.style.display = "none"; return; }
  box.style.display = "";
  try {
    const r = await getJSON("/api/admin/ops/status");
    if (r.error) {
      if (typeof showErrorCard === "function") showErrorCard(grid, r, loadOpsStatus);
      else grid.textContent = r.error;
      return;
    }
    const bk = r.backup || {}, ar = r.audit_archive || {}, dk = r.disk || {}, al = r.alert || {};
    grid.innerHTML = `<div class="ops-stat"><span>备份状态</span><b>${bk.count || 0} 份 · ${bk.encrypted_enabled ? "已加密" : "未加密"}</b><small>${esc(bk.latest || "暂无备份")}${bk.key_error ? " · " + esc(bk.key_error) : ""}</small></div>
      <div class="ops-stat"><span>每日审计 CSV 归档</span><b>${ar.daily_count || 0} 天</b><small>${esc(ar.latest_file || "暂无往日归档")}</small></div>
      <div class="ops-stat"><span>磁盘剩余空间</span><b class="${dk.low_disk ? "warn-txt" : ""}">${dk.free_mb ?? "—"} MB</b><small>告警阈值 ${dk.min_free_mb ?? 200} MB</small></div>
      <div class="ops-stat"><span>Webhook 告警</span><b>${al.webhook_configured ? "已配置" : "未配置"}</b><small>冷却去重 ${al.repeat_min ?? 360} 分钟</small></div>`;
  } catch (e) {
    grid.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`;
  }
}

async function loadSecurityConsole() {
  await refreshSecurityBadge();
  loadOpsStatus();
  const ksBox = $("ksStateLabel");
  try {
    const ad = await getJSON("/api/embedded/adapters");
    if (ksBox) {
      ksBox.textContent = ad.kill_switch_active ? "已触发（全局 L2 冻结，须重启服务恢复）" : "未触发 · 真机审批受控就绪";
      ksBox.className = ad.kill_switch_active ? "ks-state active" : "ks-state ok";
    }
    if ($("btnOpenKillModal")) $("btnOpenKillModal").disabled = !!ad.kill_switch_active || !isAdmin();
  } catch (e) {}

  const list = $("secApprList");
  if (!list) return;
  if (!isEngineer()) {
    list.innerHTML = '<div class="empty">需要工程师或管理员权限查看审批队列</div>';
    return;
  }
  try {
    const r = await getJSON("/api/flash/approvals?all=1");
    _APPR_CACHE = r.approvals || [];
    if (!_APPR_CACHE.length) {
      list.innerHTML = '<div class="empty">暂无待处理或历史审批单</div>';
      return;
    }
    const admin = isAdmin();
    list.innerHTML = _APPR_CACHE.map((a) => {
      const sha = String(a.file_sha256 || "");
      const shaFmt = sha ? `${sha.slice(0, 12)}…${sha.slice(-8)}` : "—";
      const isPending = a.status === "pending";
      const remS = a.expires_at ? Math.max(0, Math.round(a.expires_at - Date.now() / 1000)) : null;
      return `<div class="appr-card ${esc(a.status)}">
        <div class="appr-hd">
          <b class="mono">${esc(a.action || "debug.flash")}</b>
          <span class="res ${a.status === "approved" ? "ok" : (a.status === "pending" ? "warn" : "bad")}">${esc(a.status)}</span>
          <span class="mono sub">#${esc(String(a.id || "").slice(0, 12))}</span>
          ${isPending && remS !== null ? `<span class="ttl-tag">剩余 ${remS}s</span>` : ""}
        </div>
        <div class="appr-meta">
          <span>目标/路径：<b class="mono">${esc(a.source_path || "—")}</b></span>
          <span>SHA-256：<b class="mono" title="${esc(sha)}">${esc(shaFmt)}</b></span>
          <span>探针：<b class="mono">${esc(a.probe_serial || "自动")}</b></span>
          <span>申请人：<b>${esc(a.requested_by || "—")}</b></span>
        </div>
        ${isPending && admin ? `<div class="appr-ft">
          <label class="safe-chk"><input type="checkbox" class="phys-chk" data-aid="${esc(a.id)}"> 已现场确认设备处于物理安全状态（急停/停机就绪）</label>
          <button type="button" class="primary sm" data-apact="approve" data-aid="${esc(a.id)}" data-sha="${esc(sha)}" data-vsha="${esc(a.view_sha256 || "")}">批准执行</button>
          <button type="button" class="ghost sm danger" data-apact="deny" data-aid="${esc(a.id)}">驳回</button>
        </div>` : (isPending ? '<div class="appr-ft sub">只读视图：仅管理员可批准或驳回</div>' : "")}
      </div>`;
    }).join("");

    list.querySelectorAll("button[data-apact]").forEach((btn) => {
      btn.onclick = async () => {
        const aid = btn.dataset.aid, act = btn.dataset.apact;
        if (act === "deny") {
          const r = await postJSON("/api/flash/deny", {id: aid});
          if (r.error) { speak("驳回失败：" + r.error, true); return; }
          speak("已驳回审批单");
          loadSecurityConsole();
          return;
        }
        const chk = list.querySelector(`.phys-chk[data-aid="${aid}"]`);
        if (!chk || !chk.checked) {
          speak("批准前请先勾选「已现场确认设备处于物理安全状态」", true);
          return;
        }
        const r = await postJSON("/api/flash/approve", {
          id: aid,
          expected_sha256: btn.dataset.sha || undefined,
          expected_view_sha256: btn.dataset.vsha || undefined,
          physical_safety_confirmed: true,
        });
        if (r.error) { speak("批准失败：" + r.error, true); return; }
        speak("已批准审批单（单次有效）");
        loadSecurityConsole();
      };
    });
  } catch (e) {
    list.innerHTML = `<div class="empty">加载审批单失败：${esc(e.message)}</div>`;
  }
}

async function submitKillSwitch() {
  const reason = (($("ksReason") && $("ksReason").value) || "").trim() || "admin_estop";
  busy($("ksConfirmGo"), true, "锁定中…");
  try {
    const r = await postJSON("/api/embedded/kill_switch", {reason});
    if (r.error) { speak("触发急停失败：" + r.error, true); return; }
    $("killConfirmMask").style.display = "none";
    speak(`已触发真机一键急停：跨租户作废 ${r.revoked_approvals || 0} 条审批单、终止 ${r.terminated_processes || 0} 个进程`);
    loadSecurityConsole();
  } catch (e) {
    speak("触发急停异常：" + e.message, true);
  } finally {
    busy($("ksConfirmGo"), false);
  }
}

/* ---------- 3. 嵌入式外部工具与插件（简洁单列清单：官方下载 → 自动挂载） ---------- */
const ADAPTER_META = {
  keil_mdk: {
    name: "Keil MDK5（UV4）",
    desc: "用于编译构建 STM32 / ARM 工程",
    download: "https://www.keil.com/download/product/",
    actionLabel: "去官方下载",
  },
  serial_monitor: {
    name: "串口监视器（pyserial）",
    desc: "用于采集和发送单片机 UART 串口日志",
    cmd: "pip install pyserial",
    download: "https://pypi.org/project/pyserial/",
    actionLabel: "安装说明",
  },
  sigrok_logic: {
    name: "sigrok-cli 逻辑分析仪",
    desc: "用于抓取并解析 SPI / I2C / UART 等数字波形",
    download: "https://sigrok.org/wiki/Downloads",
    actionLabel: "去官方下载",
  },
  openocd_cli: {
    name: "OpenOCD 调试烧录器",
    desc: "用于开源探针调试、读写寄存器与固件烧录",
    download: "https://openocd.org/pages/getting-openocd.html",
    actionLabel: "去官方下载",
  },
  stm32_cube_prog: {
    name: "STM32CubeProgrammer",
    desc: "ST 官方图形/命令行烧录工具（支持 ST-Link）",
    download: "https://www.st.com/en/development-tools/stm32cubeprog.html",
    actionLabel: "去官方下载",
  },
  kicad_cli: {
    name: "KiCad 8+ EDA",
    desc: "用于原理图/PCB 的 ERC/DRC 检查与 Gerber 导出",
    download: "https://www.kicad.org/download/",
    actionLabel: "去官方下载",
  },
  lceda_pro_bridge: {
    name: "嘉立创 EDA（专业版）",
    desc: "本地网表/BOM 核对，配合官方扩展插件连接",
    download: "https://lceda.cn/page/download",
    actionLabel: "去官方下载",
  },
  eplan_p8_29: {
    name: "EPLAN Electric P8 2.9",
    desc: "离线 AutomationML (.aml) PLC 数据交换与 W3u.exe 无头脚本互联",
    download: "https://www.eplan.com/solutions/eplan-platform/eplan-electric-p8/",
    actionLabel: "官方产品页",
  },
};

function _renderAdaptersList(list) {
  const box = $("adaptersGrid");
  if (!box) return;
  if (!list.length) {
    box.innerHTML = '<div class="empty">暂无工具清单</div>';
    return;
  }
  box.innerHTML = list.map((ad) => {
    const meta = ADAPTER_META[ad.adapter_id] || { name: ad.adapter_id, desc: "" };
    const h = ad.health || {};
    const ready = !!h.available;
    const cmdHtml = (!ready && meta.cmd) ? `<code class="ad-cmd">${esc(meta.cmd)}</code>` : "";
    const statusHtml = ready
      ? '<span class="ad-badge ok">● 已就绪</span>'
      : '<span class="ad-badge miss">○ 未安装</span>';
    const actionHtml = ready
      ? '<span class="ad-mounted">已自动挂载</span>'
      : (meta.download
        ? `<a class="ghost sm ad-dl" href="${esc(meta.download)}" target="_blank" rel="noopener noreferrer">${esc(meta.actionLabel || "下载")} ↗</a>`
        : "");
    return `<div class="ad-row">
      <div class="ad-row-main">
        <div class="ad-row-title">${esc(meta.name)}</div>
        <div class="ad-row-desc">${esc(meta.desc)}${cmdHtml}</div>
      </div>
      <div class="ad-row-right">
        ${statusHtml}
        ${actionHtml}
      </div>
    </div>`;
  }).join("");
}

async function loadAdaptersView(doRescan) {
  const box = $("adaptersGrid");
  if (!box) return;
  box.innerHTML = `<div class="empty">${doRescan ? "正在检测本机已安装工具并自动挂载…" : "加载中…"}</div>`;
  try {
    const r = doRescan
      ? await postJSON("/api/embedded/adapters/rescan", {})
      : await getJSON("/api/embedded/adapters");
    if (r.error) { box.innerHTML = `<div class="empty">${esc(r.error)}</div>`; return; }
    _renderAdaptersList(r.adapters || []);
    if (doRescan) {
      const cnt = (r.mounted || []).length;
      speak(cnt > 0 ? `检测完成，已自动挂载 ${cnt} 个就绪工具` : "未检测到新的已安装工具，请先点击下载安装后再试");
    }
  } catch (e) {
    box.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`;
  }
}

/* ---------- 4. EPLAN 2.9 AutomationML 导入/导出 ---------- */
async function importEplanAmlFile(file) {
  const out = $("eplanResult");
  if (!out || !file) return;
  out.textContent = `正在解析 ${file.name}…`;
  try {
    const text = await file.text();
    const r = await postJSON("/api/eplan/import_aml", { filename: file.name, content_text: text });
    if (!r.ok) { out.innerHTML = `<span style="color:var(--bad)">解析失败：${esc(r.error || "未知错误")}</span>`; return; }
    const st = r.stats || {};
    const rows = (r.tags || []).slice(0, 30).map((t) =>
      `<tr><td style="text-align:left" class="mono">${esc(t.name)}</td><td class="mono">${esc(t.address || "—")}</td><td>${esc(t.direction)}</td><td class="mono">${esc(t.data_type)}</td><td style="text-align:left;font-size:11px" class="mono">${esc((t.guid || "").slice(0, 12) || "—")}</td></tr>`
    ).join("");
    out.innerHTML = `<div style="margin-bottom:8px;font-size:12.5px"><b>解析成功</b>：${esc(r.filename)} · ${st.module_count || 0} 个模块 / <b>${st.tag_count || 0}</b> 个变量（${st.guid_bound_count || 0} 项含 GUID）</div>`
      + (rows ? `<table class="dt"><thead><tr><th style="text-align:left">符号名</th><th>地址</th><th>方向</th><th>类型</th><th style="text-align:left">GUID</th></tr></thead><tbody>${rows}</tbody></table>` : "");
    speak(`已解析 EPLAN AML：${st.tag_count || 0} 个变量`);
  } catch (e) {
    out.innerHTML = `<span style="color:var(--bad)">解析异常：${esc(e.message)}</span>`;
  }
}

async function exportEplanAmlFile() {
  const pid = (typeof S !== "undefined" && S.task) || "q1";
  try {
    const r = await getJSON("/api/eplan/export_aml?id=" + encodeURIComponent(pid));
    if (!r.ok || !r.aml_xml) { speak("导出 AML 失败：" + (r.error || "无数据"), true); return; }
    const blob = new Blob([r.aml_xml], { type: "application/xml;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = r.filename || `${pid}.eplan29.aml`;
    a.click();
    URL.revokeObjectURL(a.href);
    speak(`已导出 ${r.filename}（${r.point_count || 0} 个点位）`);
  } catch (e) {
    speak("导出 AML 异常：" + e.message, true);
  }
}

/* ---------- 5. 原创 ST 实训考核与自动评分 ---------- */
async function runTrainingGrade() {
  const pid = (typeof S !== "undefined" && S.task) || "q1";
  const btn = $("btnRunGrade");
  busy(btn, true, "评测中…");
  try {
    const r = await postJSON("/api/training/grade", { id: pid });
    if (!r.ok) { speak("评测失败：" + (r.error || "未知错误"), true); return; }
    if ($("gradeNum")) $("gradeNum").textContent = String(r.score ?? 0);
    const b = r.breakdown || {};
    const bar = (label, item) => {
      const pct = item.max ? Math.round(100 * item.score / item.max) : 0;
      return `<div class="gb-row"><span class="gb-lbl">${esc(label)}</span><div class="gb-track"><i style="width:${pct}%"></i></div><b class="mono">${item.score}/${item.max}</b></div>`;
    };
    if ($("gradeBars")) {
      $("gradeBars").innerHTML = bar("ST 语法编译", b.syntax || { score: 0, max: 25 })
        + bar("点表引用一致", b.consistency || { score: 0, max: 25 })
        + bar("联锁与用例", b.tests || { score: 0, max: 50 });
    }
    const cases = ((b.tests && b.tests.cases) || []);
    if ($("gradeCases")) {
      const missing = (b.consistency && b.consistency.missing) || [];
      const missHtml = missing.length
        ? `<div class="grade-miss">未引用的点位：${missing.map((m) => `<code class="ad-cmd">${esc(m)}</code>`).join(" ")}</div>`
        : "";
      const caseHtml = cases.length
        ? `<table class="dt"><thead><tr><th style="text-align:left">用例</th><th style="width:76px">结果</th><th style="text-align:left">说明</th></tr></thead><tbody>${cases.map((c) => `<tr><td style="text-align:left">${esc(c.name)}</td><td><span class="res ${c.ok ? "ok" : "bad"}">${c.ok ? "通过" : "未过"}</span></td><td style="text-align:left">${esc(c.detail || "—")}</td></tr>`).join("")}</tbody></table>`
        : "";
      $("gradeCases").innerHTML = missHtml + caseHtml;
    }
    speak(`实训评测完成：${r.score} / 100 分`);
  } catch (e) {
    speak("评测异常：" + e.message, true);
  } finally {
    busy(btn, false);
  }
}

/* ---------- 6. 标准器件与端子速查库 ---------- */
let _CAT_ITEMS = [];
let _CAT_FILTER = "all";

async function loadCatalogView() {
  const box = $("catalogGrid");
  if (!box) return;
  box.innerHTML = '<div class="empty">加载中…</div>';
  try {
    const r = await getJSON("/api/catalog");
    _CAT_ITEMS = r.items || [];
    renderCatalogItems();
  } catch (e) {
    box.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`;
  }
}

function renderCatalogItems() {
  const box = $("catalogGrid");
  if (!box) return;
  const q = (($("catSearch") && $("catSearch").value) || "").trim().toLowerCase();
  const rows = _CAT_ITEMS.filter((x) => {
    if (_CAT_FILTER !== "all" && x.category !== _CAT_FILTER) return false;
    if (q && !`${x.code} ${x.category} ${x.iec_ref} ${x.name} ${x.spec} ${x.terminals} ${x.check}`.toLowerCase().includes(q)) return false;
    return true;
  });
  if (!rows.length) {
    box.innerHTML = '<div class="empty">未找到匹配的器件规范</div>';
    return;
  }
  box.innerHTML = rows.map((x) => `<div class="cat-card">
    <div class="cat-hd"><span class="ad-slot">${esc(x.category)}</span><b class="mono" style="font-size:11.5px;color:var(--text-muted)">${esc(x.iec_ref)}</b><span class="mono" style="margin-left:auto;font-size:10.5px;color:var(--text-muted)">${esc(x.code)}</span></div>
    <div class="cat-name">${esc(x.name)}</div>
    <div class="cat-spec">${esc(x.spec)}</div>
    <div class="cat-term mono">${esc(x.terminals)}</div>
    <div class="cat-chk">${esc(x.check)}</div>
  </div>`).join("");
}

document.addEventListener("DOMContentLoaded", () => {
  if ($("teamSearch")) $("teamSearch").oninput = renderAdminUsers;
  document.querySelectorAll("#teamFilterSeg button[data-rf]").forEach((b) => {
    b.onclick = () => {
      _TEAM_FILTER = b.dataset.rf;
      document.querySelectorAll("#teamFilterSeg button").forEach((x) => x.classList.toggle("on", x === b));
      renderAdminUsers();
    };
  });
  if ($("btnNewUser")) $("btnNewUser").onclick = openNewUserModal;
  if ($("nuGenPwd")) $("nuGenPwd").onclick = () => { if ($("nuPass")) $("nuPass").value = _genStrongPwd(); };
  if ($("nuCopyPwd")) $("nuCopyPwd").onclick = () => {
    const v = ($("nuPass") && $("nuPass").value) || "";
    if (navigator.clipboard && v) navigator.clipboard.writeText(v).then(() => speak("已复制初始口令"));
  };
  if ($("nuSave")) $("nuSave").onclick = submitNewUser;
  if ($("btnOpenKillModal")) $("btnOpenKillModal").onclick = () => {
    if ($("ksReason")) $("ksReason").value = "";
    if ($("killConfirmMask")) $("killConfirmMask").style.display = "";
  };
  if ($("ksConfirmGo")) $("ksConfirmGo").onclick = submitKillSwitch;
  if ($("btnSecRefresh")) $("btnSecRefresh").onclick = loadSecurityConsole;
  if ($("btnOpsBackup")) $("btnOpsBackup").onclick = async () => {
    busy($("btnOpsBackup"), true, "备份中…");
    try {
      const r = await postJSON("/api/admin/ops/backup", {});
      if (r.error) { speak(typeof formatErrText === "function" ? formatErrText(r) : r.error, true); return; }
      speak(`备份成功：${r.filename}（${r.encrypted ? "已加密" : "明文"}）`);
      loadOpsStatus();
    } finally { busy($("btnOpsBackup"), false); }
  };
  if ($("btnOpsArchive")) $("btnOpsArchive").onclick = async () => {
    busy($("btnOpsArchive"), true, "归档中…");
    try {
      const r = await postJSON("/api/admin/ops/archive", {});
      if (r.error) { speak(typeof formatErrText === "function" ? formatErrText(r) : r.error, true); return; }
      const n = (r.written_files || []).length;
      speak(n > 0 ? `已归档 ${n} 个往日审计 CSV（${r.row_count || 0} 条）` : "没有新的往日审计记录需要归档");
      loadOpsStatus();
    } finally { busy($("btnOpsArchive"), false); }
  };
  if ($("btnAdRefresh")) $("btnAdRefresh").onclick = () => loadAdaptersView(true);
  if ($("btnEplanImport") && $("eplanFileIn")) {
    $("btnEplanImport").onclick = () => $("eplanFileIn").click();
    $("eplanFileIn").onchange = (e) => {
      const f = e.target.files && e.target.files[0];
      if (f) importEplanAmlFile(f);
      e.target.value = "";
    };
  }
  if ($("btnEplanExport")) $("btnEplanExport").onclick = exportEplanAmlFile;
  if ($("btnRunGrade")) $("btnRunGrade").onclick = runTrainingGrade;
  if ($("catSearch")) $("catSearch").oninput = renderCatalogItems;
  document.querySelectorAll("#catFilterSeg button[data-cat]").forEach((b) => {
    b.onclick = () => {
      _CAT_FILTER = b.dataset.cat;
      document.querySelectorAll("#catFilterSeg button").forEach((x) => x.classList.toggle("on", x === b));
      renderCatalogItems();
    };
  });
  if ($("secStatusPill")) $("secStatusPill").onclick = () => {
    if (isEngineer() && typeof showView === "function") {
      showView("security");
      loadSecurityConsole();
    }
  };
  if ($("btnSidebarCollapse")) $("btnSidebarCollapse").onclick = () => {
    const sh = document.querySelector(".shell");
    if (sh) sh.classList.toggle("rail-mini");
  };
  // Hook nav clicks for new views
  document.querySelectorAll(".navi[data-v]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const v = btn.dataset.v;
      if (v === "team") loadAdminUsers();
      else if (v === "security") loadSecurityConsole();
      else if (v === "adapters") loadAdaptersView();
      else if (v === "catalog") loadCatalogView();
    });
  });
  setTimeout(refreshSecurityBadge, 400);
});
