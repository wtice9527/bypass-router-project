// Navigation and page-specific refresh.
Object.assign(titles, {
  traffic: ["实时流量", "最近 60 秒 · 下载与上传共用刻度"],
  connections: ["活动连接", "查看目标、代理链和规则命中"],
  subscriptions: ["订阅管理", "验证、更新或切换节点来源"],
  rules: ["分流规则", "匹配顺序、冲突分析与流量统计"],
  network: ["网络配置", "当前部署与下次部署草稿"],
  watchdog: ["巡检设置", "故障记录与自动修复策略"],
  backups: ["备份与恢复", "网络草稿与巡检参数"],
});
let currentView = "overview";
function route() {
  if ($("#app").classList.contains("hidden")) return;
  const key = location.hash.slice(1);
  switchView(Object.hasOwn(titles, key) ? key : "overview");
}
function navigate(key) {
  if (location.hash === "#" + key) route();
  else location.hash = key;
}
window.addEventListener("hashchange", route);
$$("[data-view],[data-go]").forEach(
  (b) => (b.onclick = () => navigate(b.dataset.view || b.dataset.go)),
);
$("#more").onclick = () => {
  showMenu(true);
  $(".sidebar").scrollIntoView();
  menu.focus();
};
async function busy(button, fn) {
  if (button.disabled) return;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  try {
    return await fn();
  } catch (e) {
    toast(e.message);
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
  }
}
async function refreshPage(manual) {
  try {
    switch (currentView) {
      case "logs":
        return await loadLogs();
      case "audit":
        return await loadAudit();
      case "rules":
        return await Promise.all([loadRules(), loadRuleAnalysis()]);
      case "proxies":
        return await loadProxyConsole();
      case "subscriptions":
        return await loadSubscriptions();
      case "connections":
        return await loadProxyLive();
      case "traffic":
        return await Promise.all([
          loadProxyLive(),
          api("/api/provider/status").then(
            (p) => ($("#providerCount").textContent = p.proxy_count ?? "—"),
          ),
        ]);
      case "network":
      case "backups":
        return await loadSettings();
      case "watchdog":
        return await Promise.all([loadSettings(), refresh(manual)]);
      case "diagnostics":
        if (manual) $("#runDiagnostics").click();
        return;
      case "adguard":
        loadAdguardFrame(manual);
        break;
      case "overview":
        loadProxyLive();
        loadNode();
        break;
    }
    await refresh(manual);
  } catch (e) {
    toast(e.message);
  }
}
$("#refreshBtn").onclick = () =>
  busy($("#refreshBtn"), () => refreshPage(true));
document.addEventListener("visibilitychange", () => {
  if (
    !document.hidden &&
    ["traffic", "connections", "overview"].includes(currentView) &&
    !$("#app").classList.contains("hidden")
  )
    refreshPage(false);
});
let operating = false;
async function runOperation(b) {
  if (operating || !confirm("确定执行“" + b.textContent.trim() + "”？")) return;
  operating = true;
  await busy(b, async () => {
    const d = b.dataset;
    const result = await post(
      d.action
        ? "/api/action/" + d.action
        : "/api/service/" + d.service + "/" + d.verb,
    );
    toast(
      result.state ? "当前状态 · " + serviceState(result.state) : "操作完成",
    );
    await refresh();
  });
  operating = false;
}

// The overview uses the same sample buffer as the full traffic page.
function syncTraffic() {
  const mini = $("#miniTraffic");
  if (!mini.firstChild) {
    const card = $("#traffic .live-card").cloneNode(true);
    card.querySelector("h3").remove();
    card.querySelectorAll("[id]").forEach((el) => (el.id = "mini" + el.id));
    mini.append(...card.children);
  }
  for (const name of ["downSpark", "upSpark"])
    $("#mini" + name).setAttribute(
      "points",
      $("#" + name).getAttribute("points"),
    );
  for (const name of ["liveDown", "liveUp"])
    $("#mini" + name).textContent = $("#" + name).textContent;
}
syncTraffic();
$$("dialog").forEach((dialog) =>
  dialog.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      dialog.close("");
    }
  }),
);
async function loadNode() {
  try {
    const group = (await api("/api/mihomo/groups")).groups?.find(
      (g) => g.name === "代理节点",
    );
    const node = group?.nodes.find((n) => n.name === group.now);
    const region = [
      ["日本", /日本|🇯🇵|\bJP\b/i],
      ["香港", /香港|🇭🇰|\bHK\b/i],
      ["美国", /美国|🇺🇸|\bUS\b/i],
      ["新加坡", /新加坡|🇸🇬|\bSG\b/i],
      ["台湾", /台湾|🇹🇼|\bTW\b/i],
    ].find(([, re]) => re.test(group?.now || ""))?.[0];
    $("#nodeSummary").textContent = group?.now
      ? [
          group.now,
          region ? "名称标注 " + region : null,
          group.current_delay != null ? group.current_delay + " ms" : "未测速",
          node?.alive === false ? "离线" : null,
        ]
          .filter(Boolean)
          .join(" · ")
      : "未获取当前节点";
  } catch {
    $("#nodeSummary").textContent = "节点信息不可用";
  }
}
function renderExtras(d) {
  const cpu = d.system.cpu_percent;
  $("#cpuText").textContent = cpu == null ? "—" : cpu + "%";
  $("#cpuBar").style.width = (cpu || 0) + "%";
  $("#scope").textContent = d.tproxy.client || "接管范围未知";
  $("#allowedSources").textContent =
    d.allow_tailscale == null
      ? "未知"
      : "本机与家庭 LAN" + (d.allow_tailscale ? " + Tailscale" : "");
  const ag = d.adguard || {},
    online =
      ag.available && ag.running !== false && ag.stats_available !== false;
  $("#dnsSummary").textContent = online
    ? fmt(ag.num_dns_queries) + " / " + fmt(ag.num_blocked_filtering)
    : "不可用";
  $("#filterSummary").textContent = online
    ? (ag.num_dns_queries
        ? ((100 * ag.num_blocked_filtering) / ag.num_dns_queries).toFixed(1) +
          "%"
        : "—") +
      " / " +
      (ag.avg_processing_time * 1000).toFixed(1) +
      " ms"
    : "—";
  const w = d.watchdog || {};
  const summary = w.checked_at
    ? [
        w.healthy ? "正常" : "需处理",
        new Date(w.checked_at).toLocaleString(),
        "连续失败 " + w.consecutive_failures + " 次",
        ...(w.faults || []),
        ...(w.actions || []),
        w.last_repair_at
          ? "上次修复 " + new Date(w.last_repair_at).toLocaleString()
          : "暂无修复记录",
      ].join(" · ")
    : "暂无巡检记录";
  $("#watchSummary").textContent = $("#watchDetails").textContent = summary;
}

// Subscription actions and keyboard-accessible dialogs.
function pickNode(nodes, current) {
  const dialog = $("#picker"),
    input = $("#findNode");
  input.value = "";
  dialog.returnValue = "";
  function filter() {
    $("#choices").replaceChildren();
    for (const node of nodes.filter((n) =>
      n.name.toLowerCase().includes(input.value.toLowerCase()),
    )) {
      const button = document.createElement("button");
      button.className = "action-card";
      button.textContent =
        node.name +
        (node.name === current ? " · 当前" : "") +
        (node.delay != null ? " · " + node.delay + " ms" : "");
      button.onclick = () => dialog.close(node.name);
      $("#choices").append(button);
    }
    if (!$("#choices").childElementCount)
      $("#choices").textContent = "没有匹配节点";
  }
  input.oninput = filter;
  filter();
  return new Promise((resolve) => {
    dialog.onclose = () => resolve(dialog.returnValue);
    dialog.showModal();
  });
}
function editSubscription(b) {
  const dialog = $("#editSub");
  $("#editName").value = decodeURIComponent(b.dataset.name);
  $("#editUrl").value = "";
  $("#editSubForm").onsubmit = (e) => {
    e.preventDefault();
    busy(e.submitter, async () => {
      const values = { name: $("#editName").value.trim() };
      if ($("#editUrl").value) values.url = $("#editUrl").value;
      try {
        await api("/api/mihomo/subscriptions/" + b.dataset.id, {
          method: "PATCH",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify(values),
        });
        dialog.close();
        await loadSubscriptions();
      } catch (error) {
        $("#editUrl").setCustomValidity(error.message);
        $("#editUrl").reportValidity();
      }
    });
  };
  $("#editUrl").setCustomValidity("");
  $("#editSubForm").oninput = () => $("#editUrl").setCustomValidity("");
  dialog.showModal();
}
for (const b of [
  $("#subscriptionUpdateAll"),
  $("#providerRefresh"),
  $("#quickUpdate"),
])
  b.onclick = () =>
    busy(b, async () => {
      const { results } = await post("/api/mihomo/refresh");
      const summary = results.length
        ? "更新成功 " +
          results.filter((x) => x.ok).length +
          " / " +
          results.length
        : "没有启用的订阅";
      $("#updateReport").textContent = [
        summary,
        ...results.map(
          (r) => r.name + " · " + (r.ok ? r.proxy_count + " 个节点" : "失败"),
        ),
      ].join(" ｜ ");
      toast(summary);
      if (currentView === "subscriptions") await loadSubscriptions();
      if (currentView === "overview") await loadNode();
      if (currentView === "proxies") await loadProxyConsole();
    });

// Audit and logs.
let events = [],
  page = 0;
function filterEvents() {
  const filtered = events.filter(
    (e) =>
      (!$("#auditDate").value ||
        new Date(e.timestamp).toLocaleDateString("sv-SE") ===
          $("#auditDate").value) &&
      (!$("#auditType").value || e.event === $("#auditType").value) &&
      (!$("#auditResult").value || String(e.ok) === $("#auditResult").value) &&
      JSON.stringify(e)
        .toLowerCase()
        .includes($("#auditQuery").value.toLowerCase()),
  );
  const count = Math.max(1, Math.ceil(filtered.length / 15));
  page = Math.min(count - 1, Math.max(0, page));
  $("#prev").disabled = !page;
  $("#next").disabled = page + 1 >= count;
  $("#pages").textContent =
    page + 1 + " / " + count + " · " + filtered.length + " 条";
  renderAudit({ events: filtered.slice(page * 15, page * 15 + 15) });
}
async function loadAudit() {
  events = (await api("/api/audit")).events || [];
  const type = $("#auditType"),
    previous = type.value;
  type.replaceChildren(
    new Option("全部操作", ""),
    ...[...new Set(events.map((e) => e.event))].map(
      (name) => new Option(name, name),
    ),
  );
  type.value = previous;
  filterEvents();
}
for (const el of $$("#audit input,#audit select"))
  el.oninput = () => {
    page = 0;
    filterEvents();
  };
$("#prev").onclick = () => {
  page--;
  filterEvents();
};
$("#next").onclick = () => {
  page++;
  filterEvents();
};
let logVersion = 0;
async function loadLogs() {
  const version = ++logVersion;
  const params = new URLSearchParams({
    unit: $("#logUnit").value,
    level: $("#logLevel").value,
  });
  const el = $("#logText");
  try {
    const data = await api("/api/logs?" + params);
    if (version !== logVersion) return;
    el.textContent = data || "暂无匹配日志";
    if ($("#follow").checked) el.scrollTop = el.scrollHeight;
  } catch (e) {
    if (version === logVersion) el.textContent = e.message;
  }
}
for (const el of $$("#logs select,#follow")) el.onchange = loadLogs;

// Deployment drafts and watchdog configuration.
const networkKeys = {
  interface: "LAN 接口",
  lan_cidr: "局域网 CIDR",
  router_ipv4: "旁路由 IPv4",
  upstream_gateway: "上游网关",
  web_port: "控制台端口",
  ssh_port: "SSH 端口",
  enable_tailscale_access: "允许 Tailscale 管理",
};
const dirtyForms = new Set();
async function loadSettings() {
  const data = await api("/api/console");
  if (!dirtyForms.has("network")) {
    $("#networkFields").replaceChildren();
    $("#deployed").replaceChildren();
    for (const [name, label] of Object.entries(networkKeys)) {
      const value = data.network[name],
        active = data.active[name];
      const row = document.createElement("div");
      row.className = "row";
      row.textContent = label;
      const text = document.createElement("b");
      text.textContent =
        typeof active === "boolean" ? (active ? "允许" : "关闭") : active;
      row.append(text);
      $("#deployed").append(row);
      const field = document.createElement("label"),
        input = document.createElement("input");
      field.textContent = label;
      input.name = name;
      if (typeof value === "boolean") {
        input.type = "checkbox";
        input.checked = value;
      } else {
        input.required = true;
        input.value = value;
        if (typeof value === "number") {
          input.type = "number";
          input.min = 1;
          input.max = 65535;
        }
      }
      field.append(input);
      $("#networkFields").append(field);
    }
  }
  if (!dirtyForms.has("watchdog"))
    for (const [key, value] of Object.entries(data.watchdog))
      $("#watchdogForm").elements.namedItem(key).value = value;
  $("#snapshots").replaceChildren();
  for (const id of data.backups) {
    const row = document.createElement("div"),
      button = document.createElement("button");
    row.className = "row";
    row.textContent = id.replace("snapshot-", "");
    button.className = "mini";
    button.textContent = "恢复";
    button.onclick = () => {
      if (confirm("用此快照覆盖网络草稿和巡检设置？"))
        busy(button, async () => {
          await post("/api/console", { action: "restore", id });
          dirtyForms.clear();
          await loadSettings();
          toast("已恢复控制台配置");
        });
    };
    row.append(button);
    $("#snapshots").append(row);
  }
  if (!data.backups.length) $("#snapshots").textContent = "暂无快照";
}
for (const action of ["network", "watchdog"]) {
  const form = $("#" + action + "Form");
  form.oninput = () => dirtyForms.add(action);
  form.onsubmit = (e) => {
    e.preventDefault();
    busy(e.submitter, async () => {
      const values = {};
      for (const field of form.querySelectorAll("input"))
        values[field.name] =
          field.type === "checkbox"
            ? field.checked
            : field.type === "number"
              ? field.valueAsNumber
              : field.value.trim();
      await post("/api/console", { action, values });
      dirtyForms.delete(action);
      toast(
        action === "network"
          ? "草稿已保存，当前网络未改变"
          : "已保存，下次巡检生效",
      );
    });
  };
}
$("#backup").onclick = (e) =>
  busy(e.currentTarget, async () => {
    await post("/api/console", { action: "backup" });
    await loadSettings();
    toast("已创建快照");
  });
init().catch((e) => {
  showLogin();
  $("#loginError").textContent = e.message;
});
