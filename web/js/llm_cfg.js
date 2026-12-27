/* ---------- 大模型接口设置（H2 模块化拆分）---------- */
let LLM = null;
function llmFill(cfg) {
  $("llmName").value = cfg.name || ""; $("llmUrl").value = cfg.base_url || ""; $("llmModel").value = cfg.model || "";
  $("llmTemp").value = cfg.temperature ?? 0; $("llmMax").value = cfg.max_tokens ?? 4096;
  $("llmKey").value = ""; $("llmKey").placeholder = cfg.has_key ? "已保存：" + cfg.api_key_masked + "（留空沿用）" : "填 API Key";
}
function syncTopModelSelect() {
  const ms = $("modelSel");
  if (!ms) return;
  const cur = (LLM && LLM.current) || {};
  const presets = (LLM && Array.isArray(LLM.presets)) ? LLM.presets : [];
  const curModel = cur.model || (S && S.dirCfg && (S.dirCfg.models || {}).default) || "未配置";
  const opts = [`<option value="__current__" selected>${esc(curModel)}（当前）</option>`]
    .concat(presets.map((p, i) => `<option value="preset:${i}">${esc(p.name)} · ${esc(p.model)}</option>`))
    .concat([`<option value="__manage__">⚙ 管理 / 填写 API Key…</option>`]);
  ms.innerHTML = opts.join("");
  ms.disabled = false;
  ms.title = "选择官方 API 预设并配置 Key（所有用户均可填写与测试）";
  ms.onchange = async () => {
    const val = ms.value;
    ms.value = "__current__";
    if (typeof syncEnhancedSelect === "function") syncEnhancedSelect(ms);
    if (val === "__current__") return;
    await llmOpen();
    if (val.startsWith("preset:")) {
      const idx = +val.slice("preset:".length);
      const p = (LLM && LLM.presets) ? LLM.presets[idx] : null;
      if (p) {
        $("llmPreset").value = String(idx);
        if (typeof syncEnhancedSelect === "function") syncEnhancedSelect($("llmPreset"));
        $("llmName").value = p.name;
        $("llmUrl").value = p.base_url;
        $("llmModel").value = p.model;
        $("llmKey").value = p.key || "";
        $("llmKey").placeholder = p.key ? "本地默认 Key" : `请输入 ${p.name} 的官方 API Key`;
        $("llmStatus").className = "frow";
        $("llmStatus").textContent = `已预填「${p.name}」，填入官方 API Key 后点击保存即可生效`;
        if (!p.key && $("llmKey")) setTimeout(() => $("llmKey").focus(), 40);
      }
    }
  };
  if (typeof syncEnhancedSelect === "function") syncEnhancedSelect(ms);
}

async function llmOpen() {
  const r = await getJSON("/api/llm/config"); LLM = r;
  $("llmPreset").innerHTML = '<option value="">— 选预设填入 —</option>' + r.presets.map((p, i) => `<option value="${i}">${esc(p.name)}</option>`).join("");
  if (typeof syncEnhancedSelect === "function") syncEnhancedSelect($("llmPreset"));
  llmFill(r.current);
  syncTopModelSelect();
  $("llmStatus").className = "frow"; $("llmStatus").textContent = (r.source === "llm.json" ? "当前：config/llm.json" : "当前：.env（DSH 代理 18080）") + " · " + (r.current.model || "未配置");
  $("llmMask").style.display = "flex";
}
$("btnLlm").onclick = llmOpen;
$("llmClose").onclick = () => { $("llmMask").style.display = "none"; };
$("llmPreset").onchange = (e) => {
  const p = LLM.presets[+e.target.value];
  if (!p) return;
  $("llmName").value = p.name;
  $("llmUrl").value = p.base_url;
  $("llmModel").value = p.model;
  $("llmKey").value = p.key || "";
  $("llmKey").placeholder = p.key ? "本地默认 Key" : `请输入 ${p.name} 的官方 API Key`;
};
$("llmSave").onclick = async () => {
  const btn = $("llmSave"); busy(btn, true, "保存中");
  try {
    const body = {name: $("llmName").value, base_url: $("llmUrl").value.trim(), model: $("llmModel").value.trim(), api_key: $("llmKey").value, temperature: parseFloat($("llmTemp").value || "0"), max_tokens: parseInt($("llmMax").value || "4096")};
    const r = await postJSON("/api/llm/config", body);
    if (r.error) { $("llmStatus").className = "frow bad"; $("llmStatus").textContent = "保存失败：" + r.error; return; }
    LLM = r; llmFill(r.current); syncTopModelSelect(); heroSync();
    AUTH.vendorLoaded = false; await loadAuthStatus(); await refreshMe();
    $("llmStatus").className = "frow ok"; $("llmStatus").textContent = "已保存";
  } finally { busy(btn, false); }
};
$("llmReset").onclick = async () => { const r = await postJSON("/api/llm/config/reset", {}); LLM = r; llmFill(r.current); syncTopModelSelect(); heroSync(); AUTH.vendorLoaded = false; await loadAuthStatus(); await refreshMe(); $("llmStatus").className = "frow"; $("llmStatus").textContent = "已删除 llm.json，回到 .env 配置"; };
$("llmTest").onclick = async () => {
  const btn = $("llmTest"); busy(btn, true, "测试中");
  $("llmStatus").className = "frow"; $("llmStatus").textContent = "正在测试已保存的配置…";
  try {
    const r = await postJSON("/api/llm/test", {});
    $("llmStatus").className = "frow " + (r.ok ? "ok" : "bad");
    $("llmStatus").textContent = r.ok ? `✔ 连通 · ${r.ms}ms · ${r.base_url} · ${r.model}\n回答：${r.reply}` : "✖ " + r.error;
  } finally { busy(btn, false); }
};
getJSON("/api/llm/config").then(r => { LLM = r; syncTopModelSelect(); heroSync(); }).catch(() => {});
