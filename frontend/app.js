const API = "";  // same-origin; FastAPI serves both API and UI
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const NS_SVG = "http://www.w3.org/2000/svg";

// Map of topology node id -> { node, group, dot, summary } for live status updates.
const nodeEls = {};
// Latest /api/status keyed by service name, reused by both topology and lifecycle tab.
let serviceStatus = {};

const domainClass = (domain) => ({
  nrtric: "node-nrtric",
  core: "node-core",
  smo: "node-smo",
  ran: "node-ran",
  ue: "node-ue",
  cloud: "node-cloud",
}[domain] || "node-core");

// ---------- tab switching ----------
$$(".tab").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    const target = btn.dataset.tab;
    $$(".view").forEach((v) => v.classList.remove("active"));
    $(`#view-${target}`).classList.add("active");
    const main = document.querySelector("main");
    if (main) main.scrollTop = 0;
    window.scrollTo(0, 0);
    if (target === "lifecycle") refreshStatus();
    if (target === "mode") loadMode();
    if (target === "captures") refreshCaptures();
    if (target === "compliance") loadCompliance();
    if (target === "envdut") loadEnvDut();
    if (target === "topology") loadTopology();
  });
});

// ---------- topology ----------
let currentNode = null;
let currentService = null;

async function loadTopology() {
  // Get current env from state; default 5g
  let env = "5g";
  try {
    const s = await fetch(`${API}/api/environment`).then((r) => r.json());
    env = s.selected_env || "5g";
  } catch {}
  const label = $("#topo-env-label");
  if (label) label.textContent = `環境: ${env.toUpperCase()}`;
  const topo = await fetch(`${API}/api/topology?env=${env}`).then((r) => r.json());
  const svg = $("#topology");
  svg.innerHTML = "";
  const ns = "http://www.w3.org/2000/svg";

  const byId = Object.fromEntries(topo.nodes.map((n) => [n.id, n]));
  topo.edges.forEach((e) => {
    const a = byId[e.from];
    const b = byId[e.to];
    if (!a || !b) return;
    const ax = a.x + a.w / 2;
    const ay = a.y + a.h / 2;
    const bx = b.x + b.w / 2;
    const by = b.y + b.h / 2;
    const line = document.createElementNS(ns, "line");
    line.setAttribute("x1", ax);
    line.setAttribute("y1", ay);
    line.setAttribute("x2", bx);
    line.setAttribute("y2", by);
    line.setAttribute("class", "edge");
    svg.appendChild(line);
    const lbl = document.createElementNS(ns, "text");
    lbl.setAttribute("x", (ax + bx) / 2);
    lbl.setAttribute("y", (ay + by) / 2 - 4);
    lbl.setAttribute("text-anchor", "middle");
    lbl.setAttribute("class", "edge-label");
    lbl.textContent = e.label;
    svg.appendChild(lbl);
  });

  // reset tracked nodes on every (re)render
  for (const k of Object.keys(nodeEls)) delete nodeEls[k];

  topo.nodes.forEach((n) => {
    const g = document.createElementNS(ns, "g");
    g.setAttribute("class", `node ${domainClass(n.domain)}`);
    g.addEventListener("click", () => selectNode(n));
    const r = document.createElementNS(ns, "rect");
    r.setAttribute("x", n.x);
    r.setAttribute("y", n.y);
    r.setAttribute("width", n.w);
    r.setAttribute("height", n.h);
    g.appendChild(r);
    const t = document.createElementNS(ns, "text");
    t.setAttribute("x", n.x + n.w / 2);
    t.setAttribute("y", n.y + 22);
    t.setAttribute("text-anchor", "middle");
    t.textContent = n.label;
    g.appendChild(t);
    // status summary line (e.g. "3/5 up"); hidden by CSS when no services mapped
    const summary = document.createElementNS(ns, "text");
    summary.setAttribute("x", n.x + n.w / 2);
    summary.setAttribute("y", n.y + 40);
    summary.setAttribute("text-anchor", "middle");
    summary.setAttribute("font-size", "10");
    summary.setAttribute("fill", "#e2e8f0");
    summary.textContent = (n.services && n.services.length) ? `${n.services.length} services` : "";
    g.appendChild(summary);
    // status indicator dot at top-right of each node (top-left collides with label)
    const dot = document.createElementNS(ns, "circle");
    dot.setAttribute("cx", n.x + n.w - 12);
    dot.setAttribute("cy", n.y + 12);
    dot.setAttribute("r", 7);
    dot.setAttribute("class", (n.services && n.services.length) ? "status-dot unknown" : "status-dot na");
    const tip = document.createElementNS(ns, "title");
    tip.textContent = (n.services && n.services.length)
      ? `${n.label}: (status pending)`
      : `${n.label}: 架構示意，無容器`;
    dot.appendChild(tip);
    g.appendChild(dot);
    svg.appendChild(g);
    nodeEls[n.id] = { node: n, group: g, dot, summary, tip };
  });
  applyStatusToTopology();
}

function selectNode(node) {
  currentNode = node;
  currentService = null;
  const side = $("#side-panel");
  side.innerHTML = "";
  const h = document.createElement("h2");
  h.textContent = node.label;
  side.appendChild(h);
  const meta = document.createElement("div");
  meta.className = "meta";
  meta.textContent = `domain: ${node.domain}  |  id: ${node.id}`;
  side.appendChild(meta);
  if (!node.services || !node.services.length) {
    const e = document.createElement("div");
    e.className = "empty";
    e.textContent = "此節點為架構示意，沒有對應的可設定容器。";
    side.appendChild(e);
    return;
  }
  const h3 = document.createElement("h3");
  h3.textContent = "服務（點選載入設定）";
  side.appendChild(h3);
  const list = document.createElement("div");
  list.className = "service-list";
  node.services.forEach((svc) => {
    const row = document.createElement("span");
    row.className = "service-row";
    const b = document.createElement("button");
    b.textContent = svc;
    b.addEventListener("click", () => {
      $$(".service-list .service-row button", side).forEach((x) => x.classList.remove("selected"));
      b.classList.add("selected");
      loadConfig(svc, side);
    });
    const cap = document.createElement("button");
    cap.className = "cap";
    cap.title = `於 ${svc} 啟動封包擷取`;
    cap.textContent = "📡";
    cap.addEventListener("click", (ev) => {
      ev.stopPropagation();
      openCaptureDialog(svc);
    });
    const log = document.createElement("button");
    log.className = "cap";
    log.title = `檢視 ${svc} 容器 log`;
    log.textContent = "📄";
    log.addEventListener("click", (ev) => {
      ev.stopPropagation();
      openLogDialog(svc);
    });
    const sh = document.createElement("button");
    sh.className = "cap";
    sh.title = `進入 ${svc} 容器 shell`;
    sh.textContent = "🖥️";
    sh.addEventListener("click", (ev) => {
      ev.stopPropagation();
      openShellDialog(svc);
    });
    row.appendChild(b);
    row.appendChild(cap);
    row.appendChild(log);
    row.appendChild(sh);
    list.appendChild(row);
  });
  side.appendChild(list);
  const area = document.createElement("div");
  area.id = "config-area";
  side.appendChild(area);
}

async function loadConfig(name, side) {
  currentService = name;
  const area = $("#config-area", side);
  area.innerHTML = "<div class='meta'>載入中...</div>";
  try {
    const cfg = await fetch(`${API}/api/components/${name}/config`).then((r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.json();
    });
    area.innerHTML = "";
    const meta = document.createElement("div");
    meta.className = "meta";
    meta.textContent = `${cfg.path} [${cfg.format}]`;
    area.appendChild(meta);
    const ta = document.createElement("textarea");
    ta.value = cfg.content;
    ta.spellcheck = false;
    area.appendChild(ta);
    const row = document.createElement("div");
    row.className = "row";
    const save = document.createElement("button");
    save.className = "primary";
    save.textContent = "儲存";
    save.addEventListener("click", async () => {
      const res = await fetch(`${API}/api/components/${name}/config`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: ta.value, format: cfg.format }),
      });
      save.textContent = res.ok ? "已儲存 ✓" : "失敗";
      setTimeout(() => (save.textContent = "儲存"), 1500);
    });
    const restart = document.createElement("button");
    restart.className = "secondary";
    restart.textContent = "重啟此服務";
    restart.addEventListener("click", async () => {
      restart.textContent = "重啟中...";
      await fetch(`${API}/api/lifecycle/restart`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ services: [name] }),
      });
      restart.textContent = "已送出";
      setTimeout(() => (restart.textContent = "重啟此服務"), 1500);
    });
    row.appendChild(save);
    row.appendChild(restart);
    area.appendChild(row);
  } catch (err) {
    area.innerHTML = `<div class='meta'>讀取失敗：${err.message}</div>`;
  }
}

// ---------- mode (physical gNB replacement) ----------
async function loadMode() {
  const m = await fetch(`${API}/api/mode`).then((r) => r.json());
  const form = $("#mode-form");
  form.gnb_mode.value = m.gnb_mode || "simulated";
  const p = m.physical_gnb || {};
  form.n2_ip.value = p.n2_ip || "";
  form.n2_port.value = p.n2_port || 38412;
  form.n3_ip.value = p.n3_ip || "";
  form.tac.value = p.tac || 1;
  form.mcc.value = (p.plmn && p.plmn.mcc) || "001";
  form.mnc.value = (p.plmn && p.plmn.mnc) || "01";
}

$("#mode-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.target;
  const body = {
    gnb_mode: form.gnb_mode.value,
    physical_gnb: {
      n2_ip: form.n2_ip.value,
      n2_port: Number(form.n2_port.value),
      n3_ip: form.n3_ip.value,
      tac: Number(form.tac.value),
      plmn: { mcc: form.mcc.value, mnc: form.mnc.value },
    },
  };
  const res = await fetch(`${API}/api/mode`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  $("#mode-output").textContent = JSON.stringify(await res.json(), null, 2);
});

// ---------- lifecycle ----------
$$(".btns button").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const domain = btn.parentElement.dataset.domain;
    const action = btn.dataset.action;
    btn.disabled = true;
    const prev = btn.textContent;
    btn.textContent = `${action}...`;
    try {
      const res = await fetch(`${API}/api/lifecycle/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain }),
      });
      const j = await res.json();
      $("#status-output").textContent = (j.stdout || "") + "\n" + (j.stderr || "");
    } finally {
      btn.disabled = false;
      btn.textContent = prev;
      refreshStatus();
    }
  });
});

$("#refresh-status").addEventListener("click", refreshStatus);

function isUp(svc) {
  if (!svc) return false;
  if (svc.State === "running") return true;
  if (typeof svc.Status === "string" && /^Up /.test(svc.Status)) return true;
  return false;
}

function applyStatusToTopology() {
  Object.values(nodeEls).forEach(({ node, dot, summary, tip }) => {
    const svcs = node.services || [];
    if (!svcs.length) {
      dot.setAttribute("class", "status-dot na");
      return;
    }
    let up = 0;
    const parts = [];
    svcs.forEach((svc) => {
      const st = serviceStatus[svc];
      const running = isUp(st);
      if (running) up += 1;
      parts.push(`${running ? "●" : "○"} ${svc}`);
    });
    const total = svcs.length;
    let klass = "status-dot down";
    if (up === total) klass = "status-dot up";
    else if (up > 0) klass = "status-dot partial";
    dot.setAttribute("class", klass);
    summary.textContent = `${up}/${total} up`;
    summary.setAttribute("fill", up === total ? "#86efac" : up > 0 ? "#fcd34d" : "#fca5a5");
    tip.textContent = `${node.label}\n${parts.join("\n")}`;
  });
}

function renderStatusTable() {
  const out = $("#status-output");
  const entries = Object.values(serviceStatus);
  if (!entries.length) {
    out.innerHTML = "<div class='meta'>(沒有容器資料)</div>";
    return;
  }
  entries.sort((a, b) => (a.Service || "").localeCompare(b.Service || ""));
  const rows = entries.map((svc) => {
    const up = isUp(svc);
    const cls = up ? "up" : "down";
    const name = svc.Name || svc.Service || "";
    return `<tr>
      <td><span class="light ${cls}" title="${up ? "running" : "stopped"}"></span></td>
      <td><code>${svc.Service || ""}</code></td>
      <td><code>${name}</code></td>
      <td class="uptime">${(svc.Status || "").replace(/</g, "&lt;")}</td>
      <td>
        <button class="cap" data-act="log"   data-name="${name}" title="log">📄</button>
        <button class="cap" data-act="shell" data-name="${name}" title="shell">🖥️</button>
      </td>
    </tr>`;
  }).join("");
  out.innerHTML = `<table class="status-tbl">
    <thead><tr><th></th><th>Service</th><th>Container</th><th>Status</th><th></th></tr></thead>
    <tbody>${rows}</tbody></table>`;
  out.querySelectorAll("button[data-act]").forEach((b) => {
    b.addEventListener("click", () => {
      const name = b.dataset.name;
      if (b.dataset.act === "log") openLogDialog(name);
      else openShellDialog(name);
    });
  });
}

async function refreshStatus() {
  try {
    const s = await fetch(`${API}/api/status`).then((r) => r.json());
    serviceStatus = {};
    (s.services || []).forEach((svc) => {
      if (svc && svc.Service) serviceStatus[svc.Service] = svc;
    });
    applyStatusToTopology();
    renderStatusTable();
  } catch (err) {
    $("#status-output").textContent = "狀態查詢失敗: " + err.message;
  }
}

async function pingApi() {
  try {
    const r = await fetch(`${API}/`);
    $("#api-status").textContent = r.ok ? "API: OK" : `API: ${r.status}`;
  } catch {
    $("#api-status").textContent = "API: unreachable";
  }
}

// ---------- packet capture ----------
let capPresets = {};
let capServiceInfo = {};   // service -> {protocols, note}

async function loadCaptureTargets() {
  const t = await fetch(`${API}/api/capture/targets`).then((r) => r.json());
  capPresets = t.bpf_presets || {};
  capServiceInfo = {};
  (t.services || []).forEach((s) => {
    capServiceInfo[s.service] = { protocols: s.protocols || [], note: s.note || "" };
  });
}

function buildPresetOptions(service) {
  const sel = $("#cap-dialog select[name=preset]");
  sel.innerHTML = "";
  const info = capServiceInfo[service] || {};
  const preferred = info.protocols || [];
  const order = [...preferred, ...Object.keys(capPresets).filter((k) => !preferred.includes(k))];
  order.forEach((label) => {
    if (!(label in capPresets)) return;
    const bpf = capPresets[label];
    const o = document.createElement("option");
    o.value = bpf;
    const mark = preferred.includes(label) ? "★ " : "   ";
    o.textContent = `${mark}${label}${bpf ? "  (" + bpf + ")" : ""}`;
    sel.appendChild(o);
  });
}

function openCaptureDialog(service) {
  $("#cap-target").textContent = service;
  const dlg = $("#cap-dialog");
  dlg.dataset.service = service;
  buildPresetOptions(service);
  $("#cap-hint").textContent = (capServiceInfo[service] && capServiceInfo[service].note) || "";
  $("#cap-form").custom.value = "";
  dlg.showModal();
}

$("#cap-cancel").addEventListener("click", () => $("#cap-dialog").close());

$("#cap-form").addEventListener("submit", async (e) => {
  const dlg = $("#cap-dialog");
  const service = dlg.dataset.service;
  const form = e.target;
  const bpf = form.custom.value.trim() || form.preset.value;
  try {
    const r = await fetch(`${API}/api/capture/start`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ service, bpf_filter: bpf }),
    });
    const j = await r.json();
    if (!r.ok) alert(j.detail || JSON.stringify(j));
  } catch (err) {
    alert(err.message);
  }
  refreshCaptures();
});

async function refreshCaptures() {
  try {
    const j = await fetch(`${API}/api/capture/list`).then((r) => r.json());
    const active = $("#cap-active");
    active.innerHTML = "<h3>進行中</h3>";
    if (!j.active.length) {
      active.innerHTML += "<div class='meta'>沒有執行中的擷取</div>";
    }
    j.active.forEach((c) => {
      const d = document.createElement("div");
      d.className = "running";
      d.innerHTML = `<span><b>${c.service}</b> (${c.container_attached}) · bpf: <code>${c.bpf || "*"}</code> · started ${new Date(c.started * 1000).toLocaleTimeString()}</span>`;
      const stop = document.createElement("button");
      stop.className = "primary";
      stop.textContent = "停止並取得 pcap";
      stop.addEventListener("click", async () => {
        stop.disabled = true;
        stop.textContent = "停止中...";
        await fetch(`${API}/api/capture/stop/${c.id}`, { method: "POST" });
        refreshCaptures();
      });
      d.appendChild(stop);
      active.appendChild(d);
    });

    const files = $("#cap-files");
    if (!j.files.length) {
      files.innerHTML = "<div class='meta'>還沒有任何 pcap 檔。</div>";
      return;
    }
    const fmtSize = (n) => n < 1024 ? `${n} B` + (n <= 32 ? " ⚠️ 空 pcap" : "")
                          : n < 1024*1024 ? `${(n/1024).toFixed(1)} KB`
                          : `${(n/1024/1024).toFixed(1)} MB`;
    const rows = j.files.map((f) => `
      <tr>
        <td><code>${f.name}</code></td>
        <td>${fmtSize(f.size)}</td>
        <td>${new Date(f.mtime * 1000).toLocaleString()}</td>
        <td>
          <button data-act="decode" data-id="${f.id}">tshark 解碼</button>
          <button data-act="open" data-id="${f.id}">在 Wireshark 打開</button>
          <button data-act="dl" data-id="${f.id}">下載</button>
          <button data-act="rm" data-id="${f.id}">刪除</button>
        </td>
      </tr>`).join("");
    files.innerHTML = `<table><thead><tr><th>檔名</th><th>大小</th><th>時間</th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
    $$("#cap-files button").forEach((b) => {
      b.addEventListener("click", async () => {
        const id = b.dataset.id;
        if (b.dataset.act === "open") {
          const r = await fetch(`${API}/api/capture/${id}/open`, { method: "POST" });
          const jr = await r.json();
          if (jr.status !== "launched") alert(`Wireshark 未啟動：${jr.status}\n${jr.hint || ""}\npcap: ${jr.path_on_host || ""}`);
        } else if (b.dataset.act === "decode") {
          openDecodeDialog(id);
        } else if (b.dataset.act === "dl") {
          window.location = `${API}/api/capture/${id}/download`;
        } else if (b.dataset.act === "rm") {
          await fetch(`${API}/api/capture/${id}`, { method: "DELETE" });
          refreshCaptures();
        }
      });
    });
  } catch (err) {
    $("#cap-files").textContent = err.message;
  }
}

$("#cap-refresh").addEventListener("click", refreshCaptures);

async function openDecodeDialog(id) {
  $("#decode-title").textContent = id;
  $("#decode-output").textContent = "";
  $("#decode-dialog").showModal();
  decodePcap(id, "summary");
}

async function decodePcap(id, detail) {
  const out = $("#decode-output");
  out.textContent = "解碼中 (tshark)...";
  try {
    const r = await fetch(`${API}/api/capture/${id}/decode?detail=${detail}`);
    const j = await r.json();
    if (!r.ok) {
      out.textContent = `Error: ${j.detail || JSON.stringify(j)}`;
      return;
    }
    out.textContent = j.stdout || "(空)";
  } catch (err) {
    out.textContent = err.message;
  }
}

$$("#decode-dialog button[data-detail]").forEach((b) => {
  b.addEventListener("click", () => {
    const dlg = $("#decode-dialog");
    const id = $("#decode-title").textContent;
    decodePcap(id, b.dataset.detail);
  });
});
$("#decode-close").addEventListener("click", () => $("#decode-dialog").close());
// clicking on the dialog backdrop also closes it
$("#decode-dialog").addEventListener("click", (e) => {
  if (e.target === $("#decode-dialog")) $("#decode-dialog").close();
});
// Esc already closes <dialog> opened via showModal, but be explicit
$("#decode-dialog").addEventListener("cancel", () => $("#decode-dialog").close());

// ---------- environment / DUT selection ----------
let envState = null;

async function loadEnvDut() {
  envState = await fetch(`${API}/api/environment`).then((r) => r.json());
  const env = envState.selected_env || "5g";
  const dut = envState.selected_dut || "smallcell";
  $$("input[name=env]").forEach((r) => (r.checked = r.value === env));
  $$("input[name=dut]").forEach((r) => (r.checked = r.value === dut));
  renderDeviceCards();
}

function renderDeviceCards() {
  const env = $$("input[name=env]:checked")[0]?.value || "5g";
  const dut = $$("input[name=dut]:checked")[0]?.value || "smallcell";
  const wrap = $("#device-cards");
  const devs = (envState && envState[env]) || {};
  const filtered = Object.entries(devs).filter(([_, d]) => d.kind === dut);
  if (!filtered.length) {
    wrap.innerHTML = `<div class="meta">環境 ${env.toUpperCase()} 的 ${dut} 類別沒有裝置。</div>`;
    return;
  }
  wrap.innerHTML = filtered.map(([devId, d]) => renderDeviceCard(env, devId, d)).join("");
  $$("#device-cards .dev-card [data-mode-btn]").forEach((b) => {
    b.addEventListener("click", () => updateDevice(b.dataset.env, b.dataset.dev, { mode: b.dataset.mode }));
  });
  $$("#device-cards form.phys-form").forEach((f) => {
    f.addEventListener("submit", async (e) => {
      e.preventDefault();
      const env2 = f.dataset.env, dev2 = f.dataset.dev;
      const fd = new FormData(f);
      const physical = {};
      for (const [k, v] of fd.entries()) {
        if (k === "plmn_mcc") {
          physical.plmn = physical.plmn || {};
          physical.plmn.mcc = v;
        } else if (k === "plmn_mnc") {
          physical.plmn = physical.plmn || {};
          physical.plmn.mnc = v;
        } else if (k.endsWith("_port") || k === "tac") {
          physical[k] = Number(v);
        } else {
          physical[k] = v;
        }
      }
      await updateDevice(env2, dev2, { physical });
    });
  });
}

function renderDeviceCard(env, devId, d) {
  const running = d._container_running;
  const light = STATUS_LIGHT(running ? "pass" : "down");
  const isSim = d.mode === "simulated";
  const isPhys = d.mode === "physical";
  const p = d.physical || {};
  let physFields = "";
  if (d.kind === "smallcell" && env === "5g") {
    physFields = `
      <label>N2 IP <input name="n2_ip" value="${p.n2_ip || ""}" placeholder="e.g. 192.168.10.20"></label>
      <label>N2 Port <input name="n2_port" type="number" value="${p.n2_port || 38412}"></label>
      <label>N3 IP <input name="n3_ip" value="${p.n3_ip || ""}"></label>
      <label>TAC <input name="tac" type="number" value="${p.tac || 1}"></label>
      <label>PLMN MCC <input name="plmn_mcc" value="${(p.plmn && p.plmn.mcc) || "001"}"></label>
      <label>PLMN MNC <input name="plmn_mnc" value="${(p.plmn && p.plmn.mnc) || "01"}"></label>`;
  } else if (d.kind === "smallcell" && env === "4g") {
    physFields = `
      <label>S1-C IP <input name="s1c_ip" value="${p.s1c_ip || ""}"></label>
      <label>S1-C Port <input name="s1c_port" type="number" value="${p.s1c_port || 36412}"></label>
      <label>S1-U IP <input name="s1u_ip" value="${p.s1u_ip || ""}"></label>
      <label>TAC <input name="tac" type="number" value="${p.tac || 1}"></label>
      <label>PLMN MCC <input name="plmn_mcc" value="${(p.plmn && p.plmn.mcc) || "001"}"></label>
      <label>PLMN MNC <input name="plmn_mnc" value="${(p.plmn && p.plmn.mnc) || "01"}"></label>`;
  } else if (d.kind === "ue") {
    physFields = `
      <label>IMSI <input name="imsi" value="${p.imsi || ""}" placeholder="15 digits"></label>
      <label>K  <input name="k" value="${p.k || ""}" placeholder="32 hex chars"></label>
      <label>OPc <input name="opc" value="${p.opc || ""}" placeholder="32 hex chars"></label>
      <label>APN <input name="apn" value="${p.apn || "internet"}"></label>`;
  }
  return `<div class="dev-card">
    <div class="dev-head">
      ${light}
      <b>${d.label}</b> <code>${devId}</code>
      <span class="meta">container: <code>${d.container || "-"}</code>${running ? " · running" : " · stopped"}</span>
    </div>
    <div class="row">
      <button class="${isSim ? "primary" : "secondary"}" data-mode-btn data-env="${env}" data-dev="${devId}" data-mode="simulated">模擬 (sim)</button>
      <button class="${isPhys ? "primary" : "secondary"}" data-mode-btn data-env="${env}" data-dev="${devId}" data-mode="physical">實體 (phys)</button>
    </div>
    <form class="phys-form" data-env="${env}" data-dev="${devId}">
      <fieldset ${isPhys ? "" : "disabled"}>
        <legend>實體設備參數 ${isPhys ? "" : "(切到 physical 才可編輯)"}</legend>
        ${physFields}
        <button type="submit" class="primary">儲存參數</button>
      </fieldset>
    </form>
  </div>`;
}

async function updateDevice(env, devId, body) {
  const r = await fetch(`${API}/api/environment/${env}/device/${devId}`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const j = await r.json();
  await loadEnvDut();
  return j;
}

$$("input[name=env]").forEach((r) => {
  r.addEventListener("change", async () => {
    await fetch(`${API}/api/environment/select`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ selected_env: r.value }),
    });
    loadEnvDut();
    loadTopology();         // topology redraws for new env
    if (complianceCache.length) loadCompliance();  // compliance table refilters
  });
});
$$("input[name=dut]").forEach((r) => {
  r.addEventListener("change", async () => {
    await fetch(`${API}/api/environment/select`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ selected_dut: r.value }),
    });
    renderDeviceCards();
    if (complianceCache.length) loadCompliance();
  });
});
$("#env-up").addEventListener("click", async () => {
  const env = $$("input[name=env]:checked")[0]?.value || "5g";
  $("#env-out").textContent = `啟動 ${env.toUpperCase()}...`;
  const r = await fetch(`${API}/api/environment/${env}/up`, { method: "POST" });
  const j = await r.json();
  $("#env-out").textContent = (j.stdout || "") + "\n" + (j.stderr || "");
  loadEnvDut();
});
$("#env-down").addEventListener("click", async () => {
  const env = $$("input[name=env]:checked")[0]?.value || "5g";
  $("#env-out").textContent = `停止 ${env.toUpperCase()}...`;
  const r = await fetch(`${API}/api/environment/${env}/down`, { method: "POST" });
  const j = await r.json();
  $("#env-out").textContent = (j.stdout || "") + "\n" + (j.stderr || "");
  loadEnvDut();
});

// ---------- compliance tests ----------
let complianceCache = [];

const STATUS_LIGHT = (status) => {
  if (status === "pass") return '<span class="light up" title="pass"></span>';
  if (status === "fail") return '<span class="light down" title="fail"></span>';
  if (status === "inconclusive") return '<span class="light partial" title="inconclusive"></span>';
  return '<span class="light unknown" title="(未執行)"></span>';
};

async function loadCompliance() {
  const wrap = $("#comp-table-wrap");
  wrap.innerHTML = "<div class='meta'>載入中...</div>";
  try {
    // Refresh env/dut selection for filtering
    try {
      envState = await fetch(`${API}/api/environment`).then((r) => r.json());
    } catch {}
    const j = await fetch(`${API}/api/tests`).then((r) => r.json());
    complianceCache = j.tests || [];
    await Promise.all(complianceCache.map(async (t) => {
      if (!t.implemented) return;
      try {
        const h = await fetch(`${API}/api/tests/${encodeURIComponent(t.id)}/history`).then((r) => r.json());
        t.last = (h.runs || [])[0] || null;
      } catch {}
    }));
    renderComplianceTable();
  } catch (err) {
    wrap.textContent = "載入失敗: " + err.message;
  }
}

function renderComplianceTable() {
  const phase = $("#comp-phase").value;
  const env = (envState && envState.selected_env) || "5g";
  const dut = (envState && envState.selected_dut) || "smallcell";
  const envBadge = $("#comp-filter-badge");
  if (envBadge) envBadge.textContent = `env=${env.toUpperCase()} · DUT=${dut}`;
  const rows = complianceCache
    .filter((t) => t.env === env)
    .filter((t) => {
      const applicable = t.applicable_dut || [];
      return applicable.length === 0 || applicable.includes(dut) || applicable.includes("both");
    })
    .filter((t) => phase === "all" || t.phase === phase)
    .map((t) => {
      const last = t.last;
      const light = STATUS_LIGHT(last && last.status);
      const when = last ? last.timestamp : "—";
      const summary = last ? (last.summary || "").replace(/</g, "&lt;") : "";
      const actions = t.implemented
        ? `<button class="primary" data-run="${t.id}">執行</button>
           ${last ? `<button data-ev="${t.id}" data-ts="${last.timestamp}">evidence</button>` : ""}`
        : (t.note ? `<span class="meta">${t.note}</span>`
                  : `<span class="meta">未實作 (${t.phase})</span>`);
      return `<tr>
        <td>${light}</td>
        <td><code>${t.id}</code></td>
        <td>${t.title}</td>
        <td class="meta">${t.phase}</td>
        <td class="meta">${t.threat}</td>
        <td class="meta">${when}</td>
        <td>${summary}</td>
        <td>${actions}</td>
      </tr>`;
    }).join("");
  $("#comp-table-wrap").innerHTML = `<table class="status-tbl compliance-tbl">
    <thead><tr>
      <th></th><th>ID</th><th>Title</th><th>Phase</th><th>Threat</th><th>Last run</th><th>Summary</th><th></th>
    </tr></thead><tbody>${rows || "<tr><td colspan='8' class='meta'>無符合條件的測試</td></tr>"}</tbody>
  </table>`;
  $$("#comp-table-wrap button[data-run]").forEach((b) => {
    b.addEventListener("click", () => runComplianceTest(b.dataset.run));
  });
  $$("#comp-table-wrap button[data-ev]").forEach((b) => {
    b.addEventListener("click", () => showEvidence(b.dataset.ev, b.dataset.ts));
  });
}

$("#comp-refresh").addEventListener("click", loadCompliance);
$("#comp-phase").addEventListener("change", renderComplianceTable);

async function runComplianceTest(id) {
  const dlg = $("#comp-dialog");
  $("#comp-dlg-title").textContent = id;
  $("#comp-dlg-status").textContent = "執行中...(可能需要 30-60 秒,含抓包+解碼)";
  $("#comp-dlg-out").textContent = "";
  $("#comp-dlg-evidence").dataset.testId = id;
  $("#comp-dlg-evidence").dataset.timestamp = "";
  dlg.showModal();
  try {
    const r = await fetch(`${API}/api/tests/${id}/run`, { method: "POST" });
    const j = await r.json();
    if (!r.ok) {
      $("#comp-dlg-status").textContent = "錯誤: " + (j.detail || JSON.stringify(j));
      return;
    }
    $("#comp-dlg-status").innerHTML =
      `${STATUS_LIGHT(j.status)} <b>${j.status}</b> — ${j.summary || ""}  (evidence: <code>${j.evidence_dir}</code>)`;
    $("#comp-dlg-out").textContent = (j.findings || []).join("\n");
    $("#comp-dlg-evidence").dataset.timestamp = j.timestamp;
    loadCompliance();
  } catch (err) {
    $("#comp-dlg-status").textContent = "執行失敗: " + err.message;
  }
}

async function showEvidence(testId, timestamp) {
  const dlg = $("#comp-dialog");
  $("#comp-dlg-title").textContent = `${testId} @ ${timestamp}`;
  $("#comp-dlg-status").textContent = "載入中...";
  $("#comp-dlg-out").textContent = "";
  dlg.showModal();
  try {
    const j = await fetch(`${API}/api/tests/${testId}/evidence/${timestamp}`).then((r) => r.json());
    const v = j.verdict || {};
    $("#comp-dlg-status").innerHTML =
      `${STATUS_LIGHT(v.status)} <b>${v.status || "?"}</b> — ${v.summary || ""}`;
    const files = (j.files || []).map((f) =>
      `<a href="${f.url}" target="_blank">${f.name}</a> <span class="meta">(${(f.size/1024).toFixed(1)} KB)</span>`
    ).join("\n");
    const findings = (v.findings || []).join("\n");
    $("#comp-dlg-out").innerHTML =
      `<b>Findings</b>\n${findings || "(無)"}\n\n<b>Files</b>\n${files || "(無)"}`;
    $("#comp-dlg-evidence").dataset.testId = testId;
    $("#comp-dlg-evidence").dataset.timestamp = timestamp;
  } catch (err) {
    $("#comp-dlg-status").textContent = "載入失敗: " + err.message;
  }
}

$("#comp-dlg-close").addEventListener("click", () => $("#comp-dialog").close());
$("#comp-dlg-evidence").addEventListener("click", () => {
  const t = $("#comp-dlg-evidence").dataset.testId;
  const ts = $("#comp-dlg-evidence").dataset.timestamp;
  if (t && ts) showEvidence(t, ts);
});

// ---------- container log / shell dialogs ----------
let currentLogTarget = null;
let currentShellTarget = null;

async function fetchContainerLog(name, tail, since) {
  const qs = new URLSearchParams({ tail: String(tail), since });
  const r = await fetch(`${API}/api/container/${encodeURIComponent(name)}/logs?${qs}`);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.detail || `HTTP ${r.status}`);
  return body.logs || "";
}

function stripAnsi(s) {
  return s.replace(/\x1b\[[0-9;]*[a-zA-Z]/g, "");
}

async function openLogDialog(name) {
  currentLogTarget = name;
  $("#log-dlg-title").textContent = name;
  $("#log-dlg-out").textContent = "載入中...";
  $("#log-dialog").showModal();
  await refreshLogDialog();
}

async function refreshLogDialog() {
  if (!currentLogTarget) return;
  const tail = parseInt($("#log-tail").value, 10) || 500;
  const since = $("#log-since").value || "10m";
  const out = $("#log-dlg-out");
  out.textContent = "載入中...";
  try {
    const logs = await fetchContainerLog(currentLogTarget, tail, since);
    out.textContent = stripAnsi(logs) || "(無輸出)";
    out.scrollTop = out.scrollHeight;
  } catch (err) {
    out.textContent = "讀取失敗: " + err.message;
  }
}

$("#log-refresh").addEventListener("click", refreshLogDialog);
$("#log-close").addEventListener("click", () => $("#log-dialog").close());

let term = null;
let termFit = null;
let shellWs = null;

function setShellStatus(text, color) {
  const el = $("#shell-status");
  el.textContent = text;
  el.style.color = color || "";
}

function ensureTerminal() {
  if (term) return;
  term = new Terminal({
    cursorBlink: true,
    fontFamily: "Menlo, Consolas, 'DejaVu Sans Mono', monospace",
    fontSize: 13,
    theme: { background: "#000000" },
    convertEol: false,
    scrollback: 5000,
  });
  termFit = new FitAddon.FitAddon();
  term.loadAddon(termFit);
  term.open($("#shell-terminal"));
  termFit.fit();
  window.addEventListener("resize", () => { try { termFit.fit(); } catch (_) {} });
  term.onData((data) => {
    if (shellWs && shellWs.readyState === WebSocket.OPEN) {
      shellWs.send(JSON.stringify({ type: "input", data }));
    }
  });
  term.onResize(({ cols, rows }) => {
    if (shellWs && shellWs.readyState === WebSocket.OPEN) {
      shellWs.send(JSON.stringify({ type: "resize", cols, rows }));
    }
  });
}

function connectShellWs(name) {
  if (shellWs) { try { shellWs.close(); } catch (_) {} shellWs = null; }
  const shell = $("#shell-kind").value;
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const url = `${proto}//${location.host}/api/container/${encodeURIComponent(name)}/shell?shell=${shell}`;
  setShellStatus("connecting…", "#fbbf24");
  shellWs = new WebSocket(url);
  shellWs.onopen = () => {
    setShellStatus(`● connected to ${name} (${shell})`, "#86efac");
    try { termFit.fit(); } catch (_) {}
    shellWs.send(JSON.stringify({ type: "resize", cols: term.cols, rows: term.rows }));
    term.focus();
  };
  shellWs.onmessage = (ev) => {
    if (typeof ev.data === "string") term.write(ev.data);
  };
  shellWs.onclose = () => {
    setShellStatus("disconnected", "#fca5a5");
    term.write("\r\n\x1b[90m[session closed]\x1b[0m\r\n");
  };
  shellWs.onerror = () => {
    setShellStatus("error", "#fca5a5");
  };
}

async function openShellDialog(name) {
  currentShellTarget = name;
  $("#shell-dlg-title").textContent = name;
  $("#shell-dialog").showModal();
  ensureTerminal();
  term.clear();
  connectShellWs(name);
}

$("#shell-reconnect").addEventListener("click", () => {
  if (currentShellTarget) connectShellWs(currentShellTarget);
});
$("#shell-close").addEventListener("click", () => {
  if (shellWs) { try { shellWs.close(); } catch (_) {} shellWs = null; }
  $("#shell-dialog").close();
});
$("#shell-dialog").addEventListener("close", () => {
  if (shellWs) { try { shellWs.close(); } catch (_) {} shellWs = null; }
});

pingApi();
loadTopology();
loadCaptureTargets();
refreshStatus();
setInterval(refreshStatus, 5000);
