let csrf = "",
  statusData = null,
  aghEnabled = false,
  proxyData = null,
  connectionData = null,
  subscriptionToken = "",
  expandedGroups = new Set(
    JSON.parse(
      localStorage.getItem("expandedProxyGroups") || '["代理节点","自动选择"]',
    ),
  ),
  trafficDown = [],
  trafficUp = [],
  lastTraffic = null,
  proxyTimer = null;
const $ = (s) => document.querySelector(s),
  $$ = (s) => [...document.querySelectorAll(s)];
const titles = {
  overview: ["运行总览", "网络、DNS、代理与系统状态"],
  proxies: ["代理节点", "策略组、节点选择与延迟测试"],
  adguard: ["AdGuard Home", "查询、拦截、过滤器与原生管理"],
  dns: ["DNS 隐私", "严格加密路径与查询策略"],
  services: ["服务管理", "核心组件启停与重启"],
  tproxy: ["透明代理", "局域网接管与策略路由"],
  diagnostics: ["诊断中心", "端到端网络与服务检查"],
  audit: ["操作审计", "关键管理操作和结果"],
  settings: ["账户与安全", "登录、安全与会话管理"],
  logs: ["运行日志", "最近 30 分钟的服务事件"],
};
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
let toastTimer;
const toast = (message, error = false) => {
  const el = $("#toast");
  const bad = error || /失败|错误|异常|超时|error|failed|timeout|HTTP [45]/i.test(String(message));
  if (el.dataset.error === "true" && !bad && !el.classList.contains("hidden")) return;
  clearTimeout(toastTimer);
  el.dataset.error = String(bad);
  el.setAttribute("role", bad ? "alert" : "status");
  const text = document.createElement("span");
  text.textContent = message;
  const close = document.createElement("button");
  close.type = "button";
  close.className = "mini";
  close.textContent = "关闭";
  close.onclick = () => el.classList.add("hidden");
  el.replaceChildren(text, close);
  el.classList.remove("hidden");
  if (!bad) toastTimer = setTimeout(() => el.classList.add("hidden"), 4500);
};
async function api(u, o = {}) {
  const r = await fetch(u, o),
    ct = r.headers.get("content-type") || "",
    d = ct.includes("json") ? await r.json() : await r.text();
  if (r.status === 401 && u !== "/api/login") showLogin();
  if (!r.ok) throw new Error(d.error || d.message || d || `HTTP ${r.status}`);
  return d;
}
const post = (u, b = {}) =>
  api(u, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: JSON.stringify(b),
  });
const serviceState = (v) =>
  ({
    active: "运行中",
    inactive: "已停止",
    failed: "故障",
    activating: "启动中",
    deactivating: "停止中",
  })[v] || v;
const groupType = (t) =>
  ({
    Selector: "手动选择",
    URLTest: "自动测速",
    Fallback: "故障转移",
    Relay: "链式代理",
    LoadBalance: "负载均衡",
  })[t] || t;
const providerType = (t) =>
  ({ File: "本地文件", HTTP: "在线订阅", Compatible: "兼容节点源" })[t] || t;
const fmt = (n) => Number(n || 0).toLocaleString();
const uptime = (s) =>
  `${Math.floor(s / 86400)}天 ${Math.floor((s % 86400) / 3600)}时 ${Math.floor((s % 3600) / 60)}分`;
const menu = $("#menu");
function showMenu(open) {
  menu.setAttribute("aria-expanded", String(open));
  $("#navigation").classList.toggle("open", open);
}
menu.onclick = () => showMenu(menu.getAttribute("aria-expanded") !== "true");
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && $("#navigation").classList.contains("open")) {
    showMenu(false);
    menu.focus();
  }
});
function switchView(v) {
  showMenu(false);
  window.scrollTo({ top: 0, behavior: "instant" });
  $$(".view").forEach((x) => x.classList.toggle("active", x.id === v));
  $$(".nav button[data-view]").forEach((x) => {
    x.classList.toggle("active", x.dataset.view === v);
    if (x.dataset.view === v) x.setAttribute("aria-current", "page");
    else x.removeAttribute("aria-current");
  });
  $("#pageTitle").textContent = titles[v][0];
  $("#pageSub").textContent = titles[v][1];
  currentView = v;
  $("#updated").hidden = ![
    "overview",
    "services",
    "dns",
    "settings",
    "adguard",
    "tproxy",
    "watchdog",
  ].includes(v);
  document.title = titles[v][0] + " · 旁路由控制台";
  document.querySelector(".nav .active").closest("details").open = true;
  $$(".dock button").forEach((b) =>
    b.classList.toggle("active", b.dataset.go === v),
  );
  clearInterval(proxyTimer);
  if (["overview", "traffic", "connections"].includes(v))
    proxyTimer = setInterval(loadProxyLive, 2000);
  if (v === "logs")
    proxyTimer = setInterval(() => {
      if ($("#follow").checked && !document.hidden) loadLogs();
    }, 5000);
  refreshPage(false);
}
$("#waveLines").innerHTML = Array.from(
  { length: 34 },
  (_, i) =>
    `<path d="M-10 ${130 + i * 9} C340 ${-90 + i * 4} 420 ${650 - i * 8} 760 330 S1220 ${50 + i * 15} 1450 ${230 + i * 8}"/>`,
).join("");
$("#reveal").onclick = () => {
  const showing = $("#password").type === "password";
  $("#password").type = showing ? "text" : "password";
  $("#reveal").setAttribute("aria-pressed", String(showing));
  $("#reveal").setAttribute("aria-label", showing ? "隐藏密码" : "显示密码");
};
function showLogin() {
  csrf = "";
  $("#password").value = "";
  clearInterval(statusTimer);
  clearInterval(proxyTimer);
  $("#app").classList.add("hidden");
  $$("dialog[open]").forEach((d) => d.close());
  $("#login").classList.remove("hidden");
  $("#password").focus();
}
async function init() {
  const session = await api("/api/session");
  if (!session.authenticated) return showLogin();
  csrf = session.csrf;
  openApp();
}
$("#loginForm").onsubmit = async (event) => {
  event.preventDefault();
  const submit = $("#loginForm button[type=submit]");
  submit.disabled = true;
  $("#loginError").textContent = "";
  try {
    const result = await post("/api/login", { password: $("#password").value });
    csrf = result.csrf;
    $("#password").value = "";
    if ($("#password").type === "text") $("#reveal").click();
    openApp();
  } catch (error) {
    $("#loginError").textContent = error.message;
  } finally {
    submit.disabled = false;
  }
};
let statusTimer,
  refreshing = false,
  loadingLive = false;
async function openApp() {
  $("#login").classList.add("hidden");
  $("#app").classList.remove("hidden");
  clearInterval(statusTimer);
  statusTimer = setInterval(() => {
    if (document.hidden) return;
    if (currentView === "overview") loadNode();
    if (
      [
        "overview",
        "services",
        "dns",
        "settings",
        "adguard",
        "tproxy",
        "watchdog",
      ].includes(currentView)
    )
      refresh(false);
  }, 15000);
  route();
}
function render(d) {
  statusData = d;
  renderExtras(d);
  const serviceOK = Object.values(d.services).every((x) => x === "active"),
    ok =
      serviceOK &&
      d.google.healthy &&
      d.dns.privacy_healthy &&
      d.tproxy.healthy;
  $("#health").textContent = ok ? "运行正常" : "需要处理";
  $("#health").className = "v " + (ok ? "ok" : "bad");
  $("#google").textContent = d.google.healthy ? "可访问" : "故障";
  $("#google").className = "v " + (d.google.healthy ? "ok" : "bad");
  $("#privacy").textContent = d.dns.privacy_healthy ? "严格模式" : "不合规";
  $("#privacy").className = "v " + (d.dns.privacy_healthy ? "ok" : "bad");
  $("#tpstat").textContent = d.tproxy.healthy ? "已接管" : "异常";
  $("#tpstat").className = "v " + (d.tproxy.healthy ? "ok" : "bad");
  const states = Object.values(d.services);
  const checks = Object.values(d.dns.privacy);
  $("#serviceCount").textContent =
    states.filter((x) => x === "active").length +
    " / " +
    states.length +
    " 运行中";
  $("#privacyCount").textContent =
    checks.filter(Boolean).length + " / " + checks.length + " 通过";
  $("#serviceRows").innerHTML = Object.entries(d.services)
    .map(
      ([k, v]) =>
        `<div class="row"><span>${esc(k)}</span><span class="pill ${v === "active" ? "green" : ""}">${esc(serviceState(v))}</span></div>`,
    )
    .join("");
  const labs = {
    encrypted_upstreams: "公网解析全部使用加密 DoH/DoT",
    domestic_encrypted: "国内域名使用加密国内解析器定位就近 CDN",
    global_via_proxy: "全球解析经过代理",
    adguard_no_fallback: "没有明文备用解析",
    adguard_bootstrap_unused: "引导解析未进入有效路径",
  };
  $("#privacyChecks").innerHTML = Object.entries(d.dns.privacy)
    .map(
      ([k, v]) =>
        `<div class="check"><i class="${v ? "" : "off"}"></i>${esc(labs[k] || k)}</div>`,
    )
    .join("");
  if (!checks.length) {
    $("#privacyCount").textContent = "无法检查";
    $("#privacy").textContent = "未知";
    $("#privacyChecks").textContent = "无法读取 DNS 配置，请检查服务和配置文件";
  }
  $("#dnsPath").textContent = d.dns.path;
  let m = d.system.memory_used_percent,
    k = d.system.disk_used_percent;
  $("#memText").textContent = m + "%";
  $("#memBar").style.width = m + "%";
  $("#diskText").textContent = k + "%";
  $("#diskBar").style.width = k + "%";
  $("#uptime").textContent = uptime(d.system.uptime_seconds);
  const tcp = Number(d.tproxy.tcp_packets),
    udp = Number(d.tproxy.udp_packets);
  for (const [key, value] of Object.entries({
    tcpPackets: tcp,
    udpPackets: udp,
    detailTCP: tcp,
    detailUDP: udp,
  })) {
    $("#" + key).textContent = Number.isFinite(value) ? fmt(value) : "—";
  }
  $("#packetRing").style.background =
    tcp + udp > 0
      ? `conic-gradient(var(--teal) ${(100 * tcp) / (tcp + udp)}%, var(--blue) 0)`
      : "var(--hover)";
  $("#updated").textContent =
    "更新于 " +
    new Date(d.timestamp).toLocaleTimeString("zh-CN", { hour12: false });
  const safe = {
    mihomo: ["restart"],
    mosdns: ["restart"],
    adguardhome: ["restart"],
    "bypass-router-tproxy": ["start", "restart", "stop"],
  };
  $("#serviceTable").innerHTML = Object.entries(d.services)
    .map(
      ([n, v]) =>
        `<tr><td>${n}</td><td><span class="pill ${v === "active" ? "green" : ""}">${esc(serviceState(v))}</span></td><td><div class="actions-inline">${(safe[n] || []).map((x) => `<button class="mini" data-service="${n}" data-verb="${x}">${x === "start" ? "启动" : x === "stop" ? "停止" : "重启"}</button>`).join("") || '<span class="note">只读保护</span>'}</div></td></tr>`,
    )
    .join("");
  bindOps();
  $("#googleA").textContent =
    d.dns.google_a == null ? "查询失败" : d.dns.google_a.join(", ") || "无";
  $("#googleAAAA").textContent =
    d.dns.google_aaaa_empty == null
      ? "查询失败"
      : d.dns.google_aaaa_empty
        ? "无 AAAA 记录"
        : "存在";
  $("#domesticAAAA").textContent =
    d.dns.domestic_aaaa == null
      ? "查询失败"
      : d.dns.domestic_aaaa.join(", ") || "无";
  $("#tpHealthy").textContent = d.tproxy.healthy ? "完整" : "异常";
  $("#dnsDetails").innerHTML = Object.entries(labs)
    .map(
      ([k, v]) =>
        `<div class="row"><span>${v}</span><span class="pill ${d.dns.privacy[k] ? "green" : ""}">${d.dns.privacy[k] == null ? "未知" : d.dns.privacy[k] ? "通过" : "失败"}</span></div>`,
    )
    .join("");
  renderAdguard(d.adguard || {});
}
function renderAdguard(a) {
  for (const b of [$("#aghToggle"), $("#aghRefresh")]) {
    b.disabled =
      b.hasAttribute("aria-busy") || !a.available || a.running === false;
  }
  if (!a.available || a.running === false) {
    for (const id of ["aghQueries", "aghBlocked", "aghFilters", "aghLatency"])
      $("#" + id).textContent = "—";
    $("#aghState").textContent = a.available
      ? "服务已停止"
      : "AdGuard API 不可用";
    $("#aghToggle").textContent = "切换保护";
    return;
  }
  aghEnabled = !!a.protection_enabled;
  $("#aghQueries").textContent = fmt(a.num_dns_queries);
  $("#aghBlocked").textContent = fmt(a.num_blocked_filtering);
  $("#aghFilters").textContent = fmt(a.filters);
  $("#aghLatency").textContent =
    ((a.avg_processing_time || 0) * 1000).toFixed(2) + " ms";
  $("#aghState").textContent = a.available
    ? `服务运行 · 保护${aghEnabled ? "已开启" : "已关闭"} · DNS :${a.dns_port}`
    : "AdGuard API不可用";
  if (a.stats_available === false)
    for (const id of ["aghQueries", "aghBlocked", "aghLatency"])
      $("#" + id).textContent = "—";
  if (a.filters_available === false) $("#aghFilters").textContent = "—";
  $("#aghToggle").textContent = aghEnabled ? "关闭保护" : "开启保护";
}
function loadAdguardFrame(force = false) {
  const f = $("#adguardFrame"),
    state = $("#adguardFrameState");
  if (!f) return;
  if (force || !f.dataset.loaded) {
    state.textContent = "正在加载 AdGuard Home…";
    state.classList.remove("hidden");
    f.classList.add("hidden");
    f.onload = () => {
      state.classList.add("hidden");
      f.classList.remove("hidden");
    };
    f.src = "/adguard/?console_session=" + Date.now();
    f.dataset.loaded = "1";
  }
}
async function refresh(fresh = true) {
  if (refreshing || document.hidden) return;
  refreshing = true;

  try {
    render(await api(fresh ? "/api/status?fresh=1" : "/api/status"));
  } catch (e) {
    $("#health").textContent = "更新失败";
    $("#health").className = "v bad";
    toast("刷新失败：" + e.message);
  } finally {
    refreshing = false;
  }
}
async function loadProxyConsole() {
  try {
    const [d, p] = await Promise.all([
      api("/api/mihomo/groups"),
      api("/api/provider/status"),
    ]);
    proxyData = d;
    $("#providerMeta").textContent =
      `节点源 ${providerType(p.type) || "—"} · ${p.proxy_count || 0} 个节点 · ${p.timer_active ? "自动更新已启用" : "自动更新异常"} · ${p.updated_at ? new Date(p.updated_at).toLocaleString() : "未更新"}`;
    $("#providerCount").textContent = p.proxy_count || 0;
    renderProxies();
  } catch (e) {
    $("#proxyGroups").innerHTML =
      `<div class="loading bad">${esc(e.message)}</div>`;
  }
}
function renderProxies() {
  if (!proxyData) return;
  const terms = ($("#nodeSearch").value || "")
      .toLowerCase()
      .split(/\s+/)
      .filter(Boolean),
    sort = $("#nodeSort").value,
    region = $("#nodeRegion").value,
    rm = {
      jp: /(jp|日本)/i,
      hk: /(hk|香港)/i,
      sg: /(sg|新加坡)/i,
      us: /(us|usa|美国)/i,
      eu: /(eu|欧洲|荷兰|法国|德国)/i,
    };
  const groups = (proxyData.groups || []).filter((g) =>
    terms.every((t) =>
      (g.name + " " + g.now + " " + g.nodes.map((n) => n.name).join(" "))
        .toLowerCase()
        .includes(t),
    ),
  );
  $("#proxyGroups").innerHTML =
    groups
      .map((g) => {
        let nodes = [...g.nodes].filter((n) =>
          terms.every((t) =>
            (g.name + " " + n.name + " " + n.type).toLowerCase().includes(t),
          ),
        );
        if (region !== "all")
          nodes = nodes.filter((n) => rm[region].test(n.name));
        if (sort === "delay")
          nodes.sort((a, b) => (a.delay ?? 999999) - (b.delay ?? 999999));
        if (sort === "name") nodes.sort((a, b) => a.name.localeCompare(b.name));
        const open = expandedGroups.has(g.name) || terms.length > 0,
          dots = g.nodes
            .slice(0, 24)
            .map(
              (n) =>
                `<span class="health-dot ${n.alive === false ? "off" : ""}" title="${esc(n.name)} · ${n.delay == null ? "未检测" : n.delay + " ms"}"></span>`,
            )
            .join("");
        const hint = g.selectable
          ? g.type === "Selector"
            ? "点击下方节点卡片即可手动切换"
            : "支持手动指定；后续自动检测可能再次调整"
          : "该策略组不支持节点切换";
        return `<article class="strategy-card ${open ? "expanded" : ""}"><div class="strategy-head" role="button" aria-expanded="${open}" tabindex="0" data-toggle-group="${encodeURIComponent(g.name)}"><div><div><span class="strategy-title">${esc(g.name)}</span><span class="strategy-type">${groupType(g.type)} · ${g.available}/${g.total}</span><span class="chevron">${open ? "⌃" : "⌄"}</span></div><div class="strategy-current">当前：${esc(g.now || "—")} · ${g.udp ? "UDP可用" : "TCP"} · ${hint}</div></div><div class="strategy-metrics"><div class="strategy-delay">${g.current_delay == null ? "—" : g.current_delay + " ms"}</div><div class="note">${g.alive === false ? "异常" : g.selectable ? "可手动选择" : "只读"}</div></div></div><div class="health-dots">${dots}</div>${open ? `<div class="node-grid">${nodes.map((n) => `<button type="button" class="node-tile ${n.name === g.now ? "selected" : ""} ${n.alive === false ? "offline" : ""}" data-select-group="${encodeURIComponent(g.name)}" data-select-node="${encodeURIComponent(n.name)}" ${g.selectable ? "" : "disabled"} aria-label="在${esc(g.name)}中选择${esc(n.name)}" title="${g.selectable ? "点击切换到此节点" : "该策略组只读"}"><span class="n">${esc(n.name)}</span><span class="meta">${esc(String(n.type || "proxy").toLowerCase())} / ${n.xudp ? "xudp" : n.udp ? "udp" : "tcp"} · ${n.alive === false ? "离线" : n.name === g.now ? "当前使用" : "可选择"}</span><span class="lat">${n.delay == null ? "—" : n.delay + " ms"}</span></button>`).join("") || '<div class="loading">没有匹配节点</div>'}</div>` : ""}</article>`;
      })
      .join("") || '<div class="loading">没有匹配的策略组或节点</div>';
}
$("#proxyGroups").addEventListener("click", async (e) => {
  const tile = e.target.closest("[data-select-node]");
  if (tile) {
    e.preventDefault();
    e.stopPropagation();
    if (tile.disabled || tile.dataset.busy === "1") return;
    const group = decodeURIComponent(tile.dataset.selectGroup),
      node = decodeURIComponent(tile.dataset.selectNode);
    if (tile.classList.contains("selected")) {
      toast(`${node} 已是当前选择`);
      return;
    }
    if (
      !confirm(
        `在“${group}”中切换到“${node}”？\n切换后会验证Google，失败自动回滚。`,
      )
    )
      return;
    tile.dataset.busy = "1";
    tile.disabled = true;
    tile.classList.add("switching");
    const oldText = tile.querySelector(".meta").textContent;
    tile.querySelector(".meta").textContent = "正在切换并验证…";
    try {
      const d = await post("/api/mihomo/select", { group, node });
      toast(`切换成功：${d.old} → ${d.current} · Google HTTP ${d.google_http}`);
      await loadProxyConsole();
      refresh();
    } catch (err) {
      toast("切换失败：" + err.message);
      await loadProxyConsole();
    } finally {
      tile.dataset.busy = "0";
      tile.disabled = false;
      if (tile.isConnected) tile.querySelector(".meta").textContent = oldText;
    }
    return;
  }
  const head = e.target.closest("[data-toggle-group]");
  if (head) {
    const g = decodeURIComponent(head.dataset.toggleGroup);
    expandedGroups.has(g) ? expandedGroups.delete(g) : expandedGroups.add(g);
    localStorage.setItem(
      "expandedProxyGroups",
      JSON.stringify([...expandedGroups]),
    );
    renderProxies();
  }
});
$("#proxyGroups").addEventListener("keydown", (e) => {
  const head = e.target.closest("[data-toggle-group]");
  if (head && (e.key === "Enter" || e.key === " ")) {
    e.preventDefault();
    head.click();
  }
});
const bytes = (n) => {
  n = Number(n);
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) return Math.round(n) + " B";
  if (n < 1048576) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + " KB";
  if (n < 1073741824)
    return (n / 1048576).toFixed(n < 10485760 ? 1 : 0) + " MB";
  return (n / 1073741824).toFixed(2) + " GB";
};
const rate = (n) => bytes(n) + "/s";
function drawSpark(id, arr) {
  const peak = Math.max(1, ...trafficDown, ...trafficUp),
    scale = peak * 1.12,
    pts = arr
      .map(
        (v, i) =>
          `${arr.length === 1 ? 0 : (i * 240) / (arr.length - 1)},${Math.max(5, 91 - (Math.max(0, v) / scale) * 82).toFixed(1)}`,
      )
      .join(" ");
  $(id).setAttribute("points", pts || "0,91 240,91");
}
async function loadProxyLive() {
  if (loadingLive || document.hidden) return;
  loadingLive = true;
  try {
    const view = currentView;
    const c = await api(
        "/api/mihomo/connections" +
          (view === "connections" ? "" : "?summary=1"),
      ),
      now = Date.now();
    if (view !== currentView) return;
    if (lastTraffic) {
      const sec = (now - lastTraffic.t) / 1000,
        dd = c.download_total - lastTraffic.d,
        du = c.upload_total - lastTraffic.u;
      if (sec >= 0.5 && sec <= 10 && dd >= 0 && du >= 0) {
        trafficDown.push(dd / sec);
        trafficUp.push(du / sec);
        if (trafficDown.length > 30) trafficDown.shift();
        if (trafficUp.length > 30) trafficUp.shift();
      }
    }
    lastTraffic = { t: now, d: c.download_total, u: c.upload_total };
    if (view === "connections") connectionData = c;
    $("#liveDown").textContent = rate(trafficDown.at(-1) || 0);
    $("#liveUp").textContent = rate(trafficUp.at(-1) || 0);
    drawSpark("#downSpark", trafficDown);
    drawSpark("#upSpark", trafficUp);
    syncTraffic();
    if (currentView === "connections") renderConnections();
    else {
      $("#connCount").textContent = c.count ?? c.connections?.length ?? "—";
      $("#proxyDown").textContent = bytes(c.download_total);
      $("#proxyUp").textContent = bytes(c.upload_total);
    }
  } catch (e) {
    lastTraffic = null;
    $("#liveUp").textContent = $("#liveDown").textContent = "—";
    syncTraffic();
    if (currentView === "connections")
      $("#connectionTable").innerHTML =
        '<tr><td colspan="6">无法读取连接</td></tr>';
  } finally {
    loadingLive = false;
  }
}
let ruleData = null,
  editingRule = null;
const ruleTypeName = (t) =>
    ({
      DOMAIN: "完整域名",
      "DOMAIN-SUFFIX": "域名后缀",
      "DOMAIN-KEYWORD": "域名关键词",
      "IP-CIDR": "IPv4网段",
      "IP-CIDR6": "IPv6网段",
      "SRC-IP-CIDR": "来源IPv4",
      "DST-PORT": "目标端口",
      "SRC-PORT": "来源端口",
    })[t] || t,
  targetName = (t) => ({ DIRECT: "直接连接", REJECT: "拦截" })[t] || t;
async function loadRuleAnalysis() {
  try {
    const d = await api("/api/mihomo/rule-analysis"),
      order = [
        "Netflix",
        "国外媒体",
        "国内媒体",
        "微软服务",
        "Telegram",
        "Apple 服务",
        "代理节点",
        "自动选择",
        "故障转移",
        "DIRECT",
        "REJECT",
      ];
    $("#serviceRoutingStats").innerHTML = order
      .filter((n) => d.stats[n])
      .map((n) => {
        const x = d.stats[n];
        return `<tr><td>${targetName(n)}</td><td>${x.connections}</td><td>${bytes(x.download)}</td><td>${bytes(x.upload)}</td><td>${fmt(x.rule_hits)}</td><td>${x.last_hit ? new Date(x.last_hit).toLocaleString() : "暂无"}</td></tr>`;
      })
      .join("");
    const conflicts = [
      ...(d.exact_conflicts || []).map(
        (x) =>
          `完全重复：${x.payload} · ${targetName(x.first_target)} 覆盖 ${targetName(x.later_target)}`,
      ),
      ...(d.suffix_conflicts || []).map(
        (x) =>
          `后缀覆盖：${x.earlier_suffix} → ${targetName(x.earlier_target)}，影响 ${x.specific}`,
      ),
    ];
    $("#ruleConflictSummary").innerHTML = d.conflict_count
      ? `发现 <span class="bad">${d.conflict_count}</span> 个潜在覆盖或冲突；规则按序号优先匹配。`
      : `共 ${d.rule_count} 条规则，未发现跨策略的完全重复或后缀覆盖。`;
    $("#ruleConflictList").innerHTML =
      conflicts
        .slice(0, 12)
        .map(
          (x) => `<div class="row"><span class="note">${esc(x)}</span></div>`,
        )
        .join("") ||
      '<div class="row"><span class="ok">未发现明显冲突</span></div>';
  } catch (e) {
    $("#ruleConflictSummary").textContent = e.message;
  }
}
async function loadRules() {
  try {
    ruleData = await api("/api/mihomo/rules");
    renderRules();
  } catch (e) {
    $("#customRuleTable").innerHTML =
      `<tr><td colspan="6" class="bad">${esc(e.message)}</td></tr>`;
  }
}
function renderRules() {
  if (!ruleData) return;
  const q = ($("#ruleSearch").value || "").toLowerCase(),
    custom = (ruleData.rules || []).filter((x) =>
      JSON.stringify(x).toLowerCase().includes(q),
    ),
    live = (ruleData.live_rules || []).filter((x) =>
      JSON.stringify(x).toLowerCase().includes(q),
    );
  $("#customRuleTable").innerHTML =
    custom
      .map(
        (x, i) =>
          `<tr><td><input class="rule-enabled" data-id="${x.id}" type="checkbox" ${x.enabled ? "checked" : ""}></td><td>${ruleTypeName(x.type)}</td><td><code>${esc(x.payload)}</code></td><td>${targetName(x.target)}</td><td>—</td><td><div class="actions-inline"><button class="mini rule-up" data-id="${x.id}" ${i === 0 ? "disabled" : ""}>↑</button><button class="mini rule-down" data-id="${x.id}" ${i === custom.length - 1 ? "disabled" : ""}>↓</button><button class="mini rule-edit" data-id="${x.id}">编辑</button><button class="mini rule-delete" data-id="${x.id}">删除</button></div></td></tr>`,
      )
      .join("") ||
    '<tr><td colspan="6" class="loading">暂无自定义规则</td></tr>';
  $("#liveRuleTable").innerHTML =
    live
      .map(
        (x) =>
          `<tr><td>${Number(x.index) + 1}</td><td>${ruleTypeName(x.type)}</td><td><code>${esc(x.payload || "—")}</code></td><td>${targetName(x.proxy)}</td><td>${x.extra?.hitCount || 0}</td></tr>`,
      )
      .join("") || '<tr><td colspan="5" class="loading">没有匹配规则</td></tr>';
  bindRuleRows();
}
function openRuleEditor(x = null) {
  editingRule = x;
  $("#ruleEditor").classList.remove("hidden");
  $("#ruleType").value = x?.type || "DOMAIN-SUFFIX";
  $("#rulePayload").value = x?.payload || "";
  $("#ruleTarget").value = x?.target || "代理节点";
  $("#ruleError").textContent = "";
  $("#rulePayload").focus();
}
function bindRuleRows() {
  $$(".rule-enabled").forEach(
    (b) =>
      (b.onchange = async () => {
        try {
          await api("/api/mihomo/rules/" + b.dataset.id, {
            method: "PATCH",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": csrf,
            },
            body: JSON.stringify({ enabled: b.checked }),
          });
          toast("规则状态已应用");
          loadRules();
          loadProxyConsole();
        } catch (e) {
          toast(e.message);
          loadRules();
        }
      }),
  );
  $$(".rule-edit").forEach(
    (b) =>
      (b.onclick = () =>
        openRuleEditor(
          (ruleData.rules || []).find((x) => x.id === b.dataset.id),
        )),
  );
  $$(".rule-delete").forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm("删除此自定义分流规则？")) return;
        try {
          await api("/api/mihomo/rules/" + b.dataset.id, {
            method: "DELETE",
            headers: { "X-CSRF-Token": csrf },
          });
          toast("规则已删除并应用");
          loadRules();
        } catch (e) {
          toast(e.message);
        }
      }),
  );
  $$(".rule-up,.rule-down").forEach(
    (b) =>
      (b.onclick = async () => {
        try {
          await post("/api/mihomo/rules/" + b.dataset.id + "/move", {
            delta: b.classList.contains("rule-up") ? -1 : 1,
          });
          loadRules();
        } catch (e) {
          toast(e.message);
        }
      }),
  );
}
function renderConnections() {
  if (!connectionData) return;
  $("#connCount").textContent = connectionData.connections.length;
  $("#proxyDown").textContent = bytes(connectionData.download_total);
  $("#proxyUp").textContent = bytes(connectionData.upload_total);
  const q = ($("#connectionSearch").value || "").toLowerCase(),
    rows = connectionData.connections.filter((c) =>
      JSON.stringify(c).toLowerCase().includes(q),
    );
  $("#connectionTable").innerHTML =
    rows
      .map(
        (c) =>
          `<tr><td><b>${esc(c.host)}</b><div class="note">:${c.destination_port || "—"}</div></td><td>${esc(c.source || "—")} · ${esc(c.network || "—")}<div class="note">${esc(c.inbound || "")}</div></td><td>${esc((c.chains || []).join(" → ") || "DIRECT")}</td><td>↓ ${bytes(c.download)}<br>↑ ${bytes(c.upload)}</td><td>${esc(c.rule || "—")}<div class="note">${esc(c.rule_payload || "")}</div></td><td><button class="mini close-connection" data-id="${esc(c.id)}">关闭</button></td></tr>`,
      )
      .join("") || '<tr><td colspan="6" class="loading">没有匹配连接</td></tr>';
  $$(".close-connection").forEach(
    (b) =>
      (b.onclick = async () => {
        if (!confirm("关闭此连接？应用可能会立即重连。")) return;
        try {
          await api("/api/mihomo/connections/" + b.dataset.id, {
            method: "DELETE",
            headers: { "X-CSRF-Token": csrf },
          });
          toast("连接已关闭");
          loadProxyConsole();
        } catch (e) {
          toast(e.message);
        }
      }),
  );
}
function renderAudit(d) {
  $("#auditTable").innerHTML =
    (d.events || [])
      .map(
        (e) =>
          `<tr><td>${new Date(e.timestamp).toLocaleString()}</td><td>${esc(e.remote || "—")}</td><td>${esc(e.event)}</td><td><span class="pill ${e.ok ? "green" : ""}">${e.ok ? "成功" : "失败"}</span></td><td class="note">${Object.entries(
            e.details || {},
          )
            .map(([k, v]) => `${esc(k)}: ${esc(v)}`)
            .join(" · ")}</td></tr>`,
      )
      .join("") || '<tr><td colspan="5" class="loading">暂无操作记录</td></tr>';
}
function bindOps() {
  $$("[data-action],[data-service]").forEach(
    (b) => (b.onclick = () => runOperation(b)),
  );
}
bindOps();
$("#logoutBtn").onclick = async () => {
  await post("/api/logout");
  location.reload();
};
for (const id of ["aghToggle", "aghRefresh"]) {
  const button = $("#" + id);
  button.onclick = async () => {
    const toggle = id === "aghToggle";
    await busy(button, async () => {
      await post(
        toggle ? "/api/adguard/protection" : "/api/adguard/filters/refresh",
        toggle ? { enabled: !aghEnabled } : {},
      );
      toast(toggle ? "保护状态已更新" : "过滤器刷新完成");
      await refresh(true);
    });
    renderAdguard(statusData?.adguard || {});
  };
}
$("#nodeSearch").oninput = renderProxies;
$("#nodeRegion").onchange = renderProxies;
$("#nodeSort").onchange = renderProxies;
$("#connectionSearch").oninput = renderConnections;
async function loadSubscriptions() {
  try {
    const d = await api("/api/mihomo/subscriptions");
    $("#subscriptionTable").innerHTML =
      (d.subscriptions || [])
        .map(
          (x, i, a) =>
            `<tr><td><input type="checkbox" class="sub-enabled" data-id="${x.id}" ${x.enabled ? "checked" : ""}></td><td><b>${esc(x.name)}</b>${x.active ? '<div class="pill green" style="display:inline-block;margin-left:7px">当前</div>' : ""}</td><td>${esc(x.host || "—")}<div class="note">地址已隐藏</div></td><td>${x.proxy_count || 0}</td><td>${x.updated_at ? new Date(x.updated_at).toLocaleString() : "尚未更新"}</td><td>${x.last_error ? `<span class="bad">${esc(x.last_error)}</span>` : "正常"}</td><td><div class="actions-inline"><button class="mini sub-up" data-id="${x.id}" ${i === 0 ? "disabled" : ""}>↑</button><button class="mini sub-down" data-id="${x.id}" ${i === a.length - 1 ? "disabled" : ""}>↓</button><button class="mini sub-update" data-id="${x.id}">更新</button>${x.active ? "" : `<button class="mini sub-activate" data-id="${x.id}">切换</button>`}<button class="mini sub-edit" data-id="${x.id}" data-name="${encodeURIComponent(x.name)}">编辑</button>${x.active ? "" : `<button class="mini sub-delete" data-id="${x.id}">删除</button>`}</div></td></tr>`,
        )
        .join("") || '<tr><td colspan="7" class="loading">暂无订阅</td></tr>';
    bindSubscriptionRows();
  } catch (e) {
    $("#subscriptionError").textContent = e.message;
  }
}
function bindSubscriptionRows() {
  $$(".sub-enabled").forEach(
    (b) =>
      (b.onchange = () =>
        busy(b, async () => {
          try {
            await api("/api/mihomo/subscriptions/" + b.dataset.id, {
              method: "PATCH",
              headers: {
                "Content-Type": "application/json",
                "X-CSRF-Token": csrf,
              },
              body: JSON.stringify({ enabled: b.checked }),
            });
            await loadSubscriptions();
          } catch (e) {
            if (b.type === "checkbox") b.checked = !b.checked;
            toast(e.message);
          }
        })),
  );
  $$(".sub-update").forEach(
    (b) =>
      (b.onclick = () =>
        busy(b, async () => {
          try {
            const d = await post(
              "/api/mihomo/subscriptions/" + b.dataset.id + "/update",
            );
            toast(`更新成功：${d.proxy_count} 个节点`);
            await loadSubscriptions();
          } catch (e) {
            if (b.type === "checkbox") b.checked = !b.checked;
            toast(e.message);
          }
        })),
  );
  $$(".sub-activate").forEach(
    (b) =>
      (b.onclick = () =>
        busy(b, async () => {
          if (!confirm("切换到此订阅？系统会验证Google，失败自动回滚。"))
            return;
          try {
            const d = await post(
              "/api/mihomo/subscriptions/" + b.dataset.id + "/activate",
            );
            toast(`切换成功：${d.proxy_count} 个节点`);
            await loadSubscriptions();

            refresh();
          } catch (e) {
            if (b.type === "checkbox") b.checked = !b.checked;
            toast(e.message);
          }
        })),
  );
  $$(".sub-delete").forEach(
    (b) =>
      (b.onclick = () =>
        busy(b, async () => {
          if (!confirm("永久删除此订阅及其缓存？")) return;
          try {
            await api("/api/mihomo/subscriptions/" + b.dataset.id, {
              method: "DELETE",
              headers: { "X-CSRF-Token": csrf },
            });
            await loadSubscriptions();
          } catch (e) {
            if (b.type === "checkbox") b.checked = !b.checked;
            toast(e.message);
          }
        })),
  );
  $$(".sub-edit").forEach((b) => (b.onclick = () => editSubscription(b)));
  $$(".sub-up,.sub-down").forEach(
    (b) =>
      (b.onclick = () =>
        busy(b, async () => {
          try {
            await post("/api/mihomo/subscriptions/" + b.dataset.id + "/move", {
              delta: b.classList.contains("sub-up") ? -1 : 1,
            });
            await loadSubscriptions();
          } catch (e) {
            if (b.type === "checkbox") b.checked = !b.checked;
            toast(e.message);
          }
        })),
  );
}
$("#changeSubscription").onclick = () => navigate("subscriptions");
$("#subscriptionAdd").onclick = (e) =>
  busy(e.currentTarget, async () => {
    $("#subscriptionError").textContent = "";
    const name = $("#subscriptionName").value.trim(),
      url = $("#subscriptionUrl").value.trim();
    try {
      const d = await post("/api/mihomo/subscriptions", { name, url });
      toast(`已保存：${d.proxy_count} 个节点`);
      $("#subscriptionName").value = "";
      $("#subscriptionUrl").value = "";
      loadSubscriptions();
    } catch (e) {
      $("#subscriptionError").textContent = e.message;
    }
  });
$("#refreshRuleAnalysis").onclick = loadRuleAnalysis;
$("#addRule").onclick = () => openRuleEditor();
$("#cancelRule").onclick = () => {
  $("#ruleEditor").classList.add("hidden");
  editingRule = null;
};
$("#ruleSearch").oninput = renderRules;
$("#saveRule").onclick = async () => {
  const b = $("#saveRule"),
    body = {
      type: $("#ruleType").value,
      payload: $("#rulePayload").value.trim(),
      target: $("#ruleTarget").value,
    };
  b.disabled = true;
  b.textContent = "校验并应用中…";
  $("#ruleError").textContent = "";
  try {
    if (editingRule)
      await api("/api/mihomo/rules/" + editingRule.id, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(body),
      });
    else await post("/api/mihomo/rules", body);
    toast("分流规则已应用");
    $("#ruleEditor").classList.add("hidden");
    editingRule = null;
    loadRules();
    loadRuleAnalysis();
    loadProxyConsole();
    refresh();
  } catch (e) {
    $("#ruleError").textContent = e.message;
  } finally {
    b.disabled = false;
    b.textContent = "保存并应用";
  }
};
$("#passwordForm").onsubmit = async (e) => {
  e.preventDefault();
  const err = $("#passwordError");
  err.textContent = "";
  const current = $("#currentPassword").value,
    newPassword = $("#newPassword").value,
    confirmPassword = $("#confirmPassword").value;
  try {
    const d = await post("/api/settings/password", {
      current_password: current,
      new_password: newPassword,
      confirm_password: confirmPassword,
    });
    if (d.relogin) {
      alert("密码修改成功，所有会话已注销。请使用新密码重新登录。");
      location.reload();
    }
  } catch (x) {
    err.textContent = x.message;
  }
};
$("#setPreferredNode").onclick = async () => {
  try {
    const d = await api("/api/mihomo/groups"),
      g = (d.groups || []).find((x) => x.name === "代理节点"),
      providerNodes = (g?.nodes || []).filter((n) => n.provider === "main");
    if (!providerNodes.length) throw new Error("没有可用订阅节点");
    const current = providerNodes.some((n) => n.name === g.now)
      ? g.now
      : (await api("/api/mihomo/preferred")).preferred;
    const node = await pickNode(providerNodes, current);
    if (!node) return;
    if (
      !confirm(`将“${node}”设为常用节点？\n健康时始终保持，故障时才切换备用。`)
    )
      return;
    const r = await post("/api/mihomo/preferred", { node });
    toast(`常用节点已设置：${r.preferred} · ${r.fallbacks} 个备用节点`);
    await loadProxyConsole();
    refresh();
  } catch (e) {
    toast(e.message);
  }
};
$("#bestNode").onclick = async () => {
  if (!confirm("自动选择最低延迟节点，并验证Google；失败会回滚。继续？"))
    return;
  const b = $("#bestNode");
  b.disabled = true;
  try {
    const d = await post("/api/mihomo/best", { group: "代理节点" });
    toast(`已选择 ${d.node} · ${d.delay} ms · Google ${d.google_http}`);
    loadProxyConsole();
    refresh();
  } catch (e) {
    toast(e.message);
  } finally {
    b.disabled = false;
  }
};
$("#closeAllConnections").onclick = async () => {
  if (!confirm("确定关闭全部代理连接？现有应用连接会中断并可能自动重连。"))
    return;
  try {
    await api("/api/mihomo/connections", {
      method: "DELETE",
      headers: { "X-CSRF-Token": csrf },
    });
    toast("全部连接已关闭");
    loadProxyConsole();
  } catch (e) {
    toast(e.message);
  }
};
$("#delayAll").onclick = async () => {
  const b = $("#delayAll");
  b.disabled = true;
  b.textContent = "测速中…";
  try {
    const d = await post("/api/mihomo/delay-all");
    toast(
      `测速完成：${d.results.filter((x) => x.ok).length}/${d.results.length}`,
    );
    await loadProxyConsole();
  } catch (e) {
    toast(e.message);
  } finally {
    b.disabled = false;
    b.textContent = "批量测速";
  }
};
$("#runDiagnostics").onclick = async () => {
  const b = $("#runDiagnostics");
  b.disabled = true;
  b.textContent = "诊断中…";
  try {
    const d = await post("/api/diagnostics");
    $("#diagnosticResults").innerHTML = d.checks
      .map(
        (x) =>
          `<div class="row"><span><span class="${x.ok ? "ok" : "bad"}">${x.ok ? "●" : "●"}</span> ${esc(x.name)}</span><span class="note">${esc(x.detail)}</span></div>`,
      )
      .join("");
    toast(d.ok ? "全部检查通过" : "发现异常项");
  } catch (e) {
    toast(e.message);
  } finally {
    b.disabled = false;
    b.textContent = "运行诊断";
  }
};
