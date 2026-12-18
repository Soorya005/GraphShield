// GraphShield v5 Threat Analyst Workbench — Live FastAPI Client

const QUICK_SAMPLE_IDS = ["fareit", "runas_x64", "tcpview", "upx_packed_demo"];

let currentScan = null;
let currentTarget = null;
let viewMode = "hotspots"; // "hotspots" | "full"
let searchQuery = "";
let selectedNodeId = null;
let hoveredNodeId = null;
let stageTimers = [];

let activeNodes = [];
let activeEdges = [];
let nodeById = new Map();

const camera = {
  x: 0,
  y: 0,
  zoom: 1.05,
  targetX: 0,
  targetY: 0,
  targetZoom: 1.05,
};
let isDragging = false;
let dragStart = { x: 0, y: 0 };
let dragMoved = false;

const canvas = document.getElementById("cfg-canvas");
const ctx = canvas.getContext("2d");
const canvasContainer = document.getElementById("canvas-container");

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function formatBytes(bytes) {
  if (!bytes) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
}

// =========================================================================
// 1. CANVAS RENDERER (Pan, Wheel Zoom, Hotspot Halo, Search & Click)
// =========================================================================
function resizeCanvas() {
  const rect = canvasContainer.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.max(1, Math.floor(rect.width * dpr));
  canvas.height = Math.max(1, Math.floor(rect.height * dpr));
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
}

function worldToScreen(wx, wy) {
  const rect = canvasContainer.getBoundingClientRect();
  return {
    x: rect.width / 2 + (wx - camera.x) * camera.zoom,
    y: rect.height / 2 + (wy - camera.y) * camera.zoom,
  };
}

function drawGrid(w, h) {
  const step = 36 * camera.zoom;
  if (step < 14) return;
  const offsetX = ((w / 2 - camera.x * camera.zoom) % step + step) % step;
  const offsetY = ((h / 2 - camera.y * camera.zoom) % step + step) % step;
  ctx.fillStyle = "rgba(30, 41, 59, 0.55)";
  for (let x = offsetX; x < w; x += step) {
    for (let y = offsetY; y < h; y += step) {
      ctx.fillRect(x, y, 1.2, 1.2);
    }
  }
}

function matchesSearch(n) {
  if (!searchQuery) return false;
  const q = searchQuery.toLowerCase();
  return n.addr.toLowerCase().includes(q) || (n.api && n.api.toLowerCase().includes(q));
}

function renderLoop() {
  camera.x += (camera.targetX - camera.x) * 0.18;
  camera.y += (camera.targetY - camera.y) * 0.18;
  camera.zoom += (camera.targetZoom - camera.zoom) * 0.18;

  const rect = canvasContainer.getBoundingClientRect();
  const w = rect.width;
  const h = rect.height;

  ctx.fillStyle = "#070a10";
  ctx.fillRect(0, 0, w, h);
  drawGrid(w, h);

  if (currentScan && !currentScan.is_abstention && activeNodes.length > 0) {
    const isFullLarge = viewMode === "full" && activeNodes.length > 1500;
    const verdict = currentScan.verdict || "REVIEW";

    // Baseline edges
    ctx.lineWidth = isFullLarge ? 0.65 : Math.max(0.7, 0.9 * Math.min(camera.zoom, 1.4));
    ctx.strokeStyle = viewMode === "hotspots" ? "rgba(71, 85, 105, 0.38)" : "rgba(51, 65, 85, 0.18)";
    ctx.beginPath();
    for (let i = 0; i < activeEdges.length; i++) {
      const e = activeEdges[i];
      const s = nodeById.get(e[0]);
      const t = nodeById.get(e[1]);
      if (!s || !t) continue;
      const ps = worldToScreen(s.x, s.y);
      const pt = worldToScreen(t.x, t.y);
      if ((ps.x < -50 && pt.x < -50) || (ps.x > w + 50 && pt.x > w + 50)) continue;
      ctx.moveTo(ps.x, ps.y);
      ctx.lineTo(pt.x, pt.y);
    }
    ctx.stroke();

    // Highlight incident edges of selectedNodeId
    if (selectedNodeId !== null && nodeById.has(selectedNodeId)) {
      ctx.lineWidth = 1.8;
      ctx.strokeStyle = "rgba(56, 189, 248, 0.85)";
      ctx.beginPath();
      for (let i = 0; i < activeEdges.length; i++) {
        const e = activeEdges[i];
        if (e[0] !== selectedNodeId && e[1] !== selectedNodeId) continue;
        const s = nodeById.get(e[0]);
        const t = nodeById.get(e[1]);
        if (!s || !t) continue;
        const ps = worldToScreen(s.x, s.y);
        const pt = worldToScreen(t.x, t.y);
        ctx.moveTo(ps.x, ps.y);
        ctx.lineTo(pt.x, pt.y);
      }
      ctx.stroke();
    }

    // Nodes
    const hasSearch = searchQuery.length > 0;
    for (let i = 0; i < activeNodes.length; i++) {
      const n = activeNodes[i];
      const p = worldToScreen(n.x, n.y);
      if (p.x < -30 || p.x > w + 30 || p.y < -30 || p.y > h + 30) continue;

      const isSelected = n.id === selectedNodeId;
      const isHovered = n.id === hoveredNodeId;
      const isMatch = hasSearch && matchesSearch(n);
      const isHighAtt = n.att >= 0.70;
      const isMedAtt = n.att >= 0.35 && n.att < 0.70;

      let radius = (isFullLarge ? 2.1 : 3.2) + n.att * (isFullLarge ? 3.8 : 5.2);
      radius *= Math.min(1.45, Math.max(0.75, Math.sqrt(camera.zoom)));
      if (viewMode === "hotspots") radius *= 1.25;
      if (isSelected || isHovered) radius += 2.4;

      if (isHighAtt || isMatch || isSelected) {
        ctx.beginPath();
        ctx.arc(p.x, p.y, radius * 2.1, 0, Math.PI * 2);
        if (isMatch) ctx.fillStyle = "rgba(34, 211, 238, 0.24)";
        else if (verdict === "BENIGN") ctx.fillStyle = "rgba(52, 211, 153, 0.22)";
        else if (verdict === "REVIEW") ctx.fillStyle = "rgba(251, 191, 36, 0.22)";
        else ctx.fillStyle = "rgba(244, 63, 94, 0.24)";
        ctx.fill();
      }

      ctx.beginPath();
      ctx.arc(p.x, p.y, radius, 0, Math.PI * 2);
      if (isHighAtt) {
        ctx.fillStyle = verdict === "BENIGN" ? "#34d399" : verdict === "REVIEW" ? "#fbbf24" : "#f43f5e";
      } else if (isMedAtt) {
        ctx.fillStyle = "#f59e0b";
      } else if (n.api) {
        ctx.fillStyle = "#22d3ee";
      } else {
        ctx.fillStyle = hasSearch && !isMatch ? "rgba(71, 85, 105, 0.32)" : "#475569";
      }
      ctx.fill();

      if (n.hooked || n.api) {
        ctx.lineWidth = 1.4;
        ctx.strokeStyle = "#67e8f9";
        ctx.stroke();
      }
      if (isSelected || isHovered || isMatch) {
        ctx.lineWidth = 2;
        ctx.strokeStyle = isMatch && !isSelected ? "#22d3ee" : "#ffffff";
        ctx.stroke();
      }
      if ((viewMode === "hotspots" || camera.zoom > 1.8) && (n.att >= 0.65 || isSelected || isHovered || isMatch)) {
        const label = n.api ? `${n.api} (${n.addr})` : n.addr;
        ctx.font = '500 10px "JetBrains Mono", monospace';
        ctx.fillStyle = isSelected ? "#ffffff" : "#cbd5e1";
        ctx.fillText(label, p.x + radius + 5, p.y + 3);
      }
    }
  }

  requestAnimationFrame(renderLoop);
}

// =========================================================================
// 2. DATA LOADING & LIVE /api/analyze + /api/block
// =========================================================================
function buildSliceNodes(slice) {
  const g = (currentScan && currentScan.cfg_graph) || {};
  const addrs = g.addrs || {};
  const apis = g.api_names || {};
  const rect = canvasContainer.getBoundingClientRect();
  const worldW = Math.max(540, rect.width * 0.86);
  const worldH = Math.max(400, rect.height * 0.84);

  const rawNodes = (slice && slice.nodes) || [];
  activeNodes = rawNodes.map(row => ({
    id: row[0],
    x: (row[1] - 0.5) * worldW,
    y: (row[2] - 0.5) * worldH,
    att: row[3],
    hooked: Boolean(row[4]),
    addr: addrs[String(row[0])] || `0x${row[0].toString(16)}`,
    api: apis[String(row[0])] || null,
  }));
  activeEdges = (slice && slice.edges) || [];
  nodeById = new Map();
  activeNodes.forEach(n => nodeById.set(n.id, n));
}

function setViewMode(mode) {
  viewMode = mode;
  const fullBtn = document.getElementById("btn-view-full");
  const hotBtn = document.getElementById("btn-view-hotspots");
  const activeCls = "px-3 py-1.5 rounded-lg text-xs font-medium transition-all bg-cyan-500/20 text-cyan-300 border border-cyan-500/40";
  const idleCls = "px-3 py-1.5 rounded-lg text-xs font-medium transition-all text-slate-400 hover:text-slate-200 border border-transparent";
  fullBtn.className = mode === "full" ? activeCls : idleCls;
  hotBtn.className = mode === "hotspots" ? activeCls : idleCls;

  const g = (currentScan && currentScan.cfg_graph) || {};
  buildSliceNodes(mode === "full" ? g.full : g.hotspot);
  resetCamera();
}

function resetCamera() {
  camera.targetX = 0;
  camera.targetY = 0;
  camera.targetZoom = viewMode === "hotspots" ? 1.08 : 0.96;
}

function updateThresholdGauge(data) {
  const thr = data.thresholds || {};
  const minZ = -6.0;
  const maxZ = 6.0;
  const span = maxZ - minZ;
  const pct = v => Math.max(0, Math.min(100, ((v - minZ) / span) * 100));

  const low = thr.low !== undefined ? Number(thr.low) : -3.0552;
  const high = thr.high !== undefined ? Number(thr.high) : 2.9423;
  const pLow = pct(low);
  const pHigh = pct(high);

  document.getElementById("label-zone-benign").textContent = `Benign < ${low.toFixed(2)}`;
  document.getElementById("label-zone-review").textContent = low === high
    ? `Direct (\u0394z = ${low.toFixed(2)})`
    : `Review [${low.toFixed(2)}, +${high.toFixed(2)})`;
  document.getElementById("label-zone-malware").textContent = `Malware \u2265 +${high.toFixed(2)}`;
  document.getElementById("tick-low").textContent = low === high ? "direct" : `low: ${low.toFixed(3)}`;
  document.getElementById("tick-high").textContent = low === high ? `cutoff: ${high.toFixed(3)}` : `high: +${high.toFixed(3)}`;

  document.getElementById("bar-zone-benign").style.width = `${pLow}%`;
  document.getElementById("bar-zone-review").style.width = `${Math.max(0, pHigh - pLow)}%`;
  document.getElementById("bar-zone-malware").style.width = `${Math.max(0, 100 - pHigh)}%`;

  const marker = document.getElementById("logit-marker");
  const markerDot = document.getElementById("logit-marker-dot");
  const logitVal = document.getElementById("logit-value");
  const logitProb = document.getElementById("logit-prob");
  const seedsLine = document.getElementById("seed-logits-line");

  if (data.is_abstention || data.delta_z === null || data.delta_z === undefined) {
    logitVal.textContent = "N/A";
    logitVal.className = "font-mono text-lg font-bold text-slate-400";
    logitProb.textContent = "(Abstained)";
    seedsLine.textContent = "";
    marker.style.left = "50%";
    markerDot.className = "w-4 h-4 rounded-full bg-slate-400 border-2 border-white";
    return;
  }

  const dz = Number(data.delta_z);
  const pMal = Number(data.probability_malware);
  logitVal.textContent = `${dz >= 0 ? "+" : ""}${dz.toFixed(2)}`;
  logitProb.textContent = `(p = ${pMal.toFixed(3)})`;
  seedsLine.textContent = Array.isArray(data.seed_delta_zs) && data.seed_delta_zs.length
    ? `Seeds 43/44/45: [${data.seed_delta_zs.map(v => Number(v).toFixed(2)).join(", ")}]`
    : "";
  marker.style.left = `${pct(dz).toFixed(1)}%`;

  if (data.verdict === "MALWARE") {
    logitVal.className = "font-mono text-lg font-bold text-rose-400";
    markerDot.className = "w-4 h-4 rounded-full bg-rose-500 border-2 border-white shadow-[0_0_12px_rgba(244,63,94,0.95)]";
  } else if (data.verdict === "BENIGN") {
    logitVal.className = "font-mono text-lg font-bold text-emerald-400";
    markerDot.className = "w-4 h-4 rounded-full bg-emerald-400 border-2 border-white shadow-[0_0_12px_rgba(52,211,153,0.95)]";
  } else {
    logitVal.className = "font-mono text-lg font-bold text-amber-400";
    markerDot.className = "w-4 h-4 rounded-full bg-amber-400 border-2 border-white shadow-[0_0_12px_rgba(251,191,36,0.95)]";
  }
}

function renderAnalysisResult(data, activeSampleId = null) {
  currentScan = data;
  selectedNodeId = null;
  hoveredNodeId = null;

  document.querySelectorAll(".preset-btn").forEach(btn => {
    const active = activeSampleId && btn.dataset.sampleId === activeSampleId;
    btn.className = active
      ? "preset-btn px-2.5 py-1.5 rounded-xl text-xs font-mono border bg-obsidian-800 border-cyan-400/60 text-white shadow-sm flex items-center gap-1.5"
      : "preset-btn px-2.5 py-1.5 rounded-xl text-xs font-mono border bg-obsidian-950 border-obsidian-700 text-slate-400 hover:text-slate-200 transition-all flex items-center gap-1.5";
  });

  const pe = data.pe_info || {};
  const tc = data.toolchain_info || pe.toolchain || {};
  const gm = data.graph_metrics || {};

  document.getElementById("active-filename").textContent = data.filename || "sample.exe";
  document.getElementById("active-arch-pill").textContent = pe.architecture || pe.arch_key || "Unknown PE";
  const latPill = document.getElementById("active-latency-pill");
  latPill.textContent = `${data.elapsed_time_s}s · GNN ${Number(data.model_time_ms || 0).toFixed(1)}ms${data.cache_hit ? " · cached" : ""}`;
  latPill.classList.remove("hidden");

  const badge = document.getElementById("verdict-badge");
  const dot = document.getElementById("verdict-dot");
  const vText = document.getElementById("verdict-text");
  const sub = document.getElementById("verdict-subtitle");

  if (data.is_abstention) {
    vText.textContent = `ABSTAINED (${data.abstention_code || "GATE"})`;
    badge.className = "px-3.5 py-2 rounded-xl border border-slate-500/50 bg-slate-500/15 text-slate-200 font-bold text-xs tracking-wider uppercase flex items-center gap-2";
    dot.className = "w-2.5 h-2.5 rounded-full bg-slate-400";
    sub.textContent = data.why_no_verdict || data.abstention_reason || "Abstained at static pre-screen.";
  } else if (data.verdict === "MALWARE") {
    vText.textContent = "MALWARE";
    badge.className = "px-3.5 py-2 rounded-xl border border-rose-500/50 bg-rose-500/15 text-rose-300 font-bold text-xs tracking-wider uppercase flex items-center gap-2";
    dot.className = "w-2.5 h-2.5 rounded-full bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.9)]";
    sub.textContent = `Ensemble raw logit diff exceeded ${pe.arch_key || ""} malware cutoff (+${Number(data.thresholds?.high || 0).toFixed(2)}).`;
  } else if (data.verdict === "BENIGN") {
    vText.textContent = "BENIGN";
    badge.className = "px-3.5 py-2 rounded-xl border border-emerald-500/50 bg-emerald-500/15 text-emerald-300 font-bold text-xs tracking-wider uppercase flex items-center gap-2";
    dot.className = "w-2.5 h-2.5 rounded-full bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.9)]";
    sub.textContent = `Clean native control-flow profile below ${pe.arch_key || ""} low boundary (${Number(data.thresholds?.low || 0).toFixed(2)}).`;
  } else {
    vText.textContent = "NEEDS REVIEW";
    badge.className = "px-3.5 py-2 rounded-xl border border-amber-500/50 bg-amber-500/15 text-amber-300 font-bold text-xs tracking-wider uppercase flex items-center gap-2";
    dot.className = "w-2.5 h-2.5 rounded-full bg-amber-400 shadow-[0_0_8px_rgba(251,191,36,0.9)]";
    sub.textContent = (data.review_reasons && data.review_reasons[0]) || "Inside calibrated uncertainty / toolchain review zone.";
  }

  updateThresholdGauge(data);

  // Warnings box (always surface x64 lower-confidence note in UI)
  const warnBox = document.getElementById("warnings-box");
  const allWarnings = [...(data.warnings || [])];
  if (!data.is_abstention && pe.arch_key === "x64" && !allWarnings.some(w => w.includes("lower-confidence"))) {
    allWarnings.push("x64 verdicts are lower-confidence (OOF AUC 0.893 vs 0.971 for x86; requires cross-seed spread < 2.5).");
  }
  if (allWarnings.length > 0) {
    warnBox.innerHTML = allWarnings.map(w => `<div>&bull; ${escapeHtml(w)}</div>`).join("");
    warnBox.classList.remove("hidden");
  } else {
    warnBox.classList.add("hidden");
  }

  // Static PE Signals Grid
  const signals = [
    { label: "Architecture", value: pe.architecture || "N/A", accent: "text-cyan-300" },
    { label: "Total Basic Blocks", value: (gm.num_nodes || 0).toLocaleString(), accent: "text-white" },
    { label: "Total CFG Edges", value: (gm.num_edges || 0).toLocaleString(), accent: "text-white" },
    { label: "Max Section Entropy", value: pe.max_section_entropy !== undefined ? String(pe.max_section_entropy) : "N/A", accent: (pe.max_section_entropy || 0) > 7.2 ? "text-rose-400" : "text-slate-200" },
    { label: "Packer / CLR Gate", value: data.is_abstention ? `Blocked (${data.abstention_code})` : "Passed", accent: data.is_abstention ? "text-amber-400" : "text-emerald-400" },
    { label: "Toolchain / Size", value: `${tc.toolchain_tag || "N/A"} · ${formatBytes(pe.file_size || 0)}`, accent: "text-slate-300" },
  ];
  document.getElementById("pe-signals-grid").innerHTML = signals.map(sig => `
    <div class="p-2.5 rounded-xl bg-obsidian-850 border border-obsidian-700/80">
      <div class="text-[10px] text-slate-400">${escapeHtml(sig.label)}</div>
      <div class="font-mono text-xs font-semibold ${sig.accent} mt-0.5 truncate">${escapeHtml(sig.value)}</div>
    </div>
  `).join("");

  const g = data.cfg_graph || {};
  const overlay = document.getElementById("abstained-overlay");
  const gnnBox = document.getElementById("gnn-explainer-box");
  document.getElementById("gnn-explainer-out").classList.add("hidden");

  if (data.is_abstention || !g.hotspot) {
    overlay.classList.remove("hidden");
    document.getElementById("abstained-code-badge").textContent = `StaticPEInspector: ${data.abstention_code || "ABSTAINED"}`;
    document.getElementById("abstained-reason").textContent = data.why_no_verdict || data.abstention_reason || "";
    document.getElementById("full-count-badge").textContent = "(0)";
    document.getElementById("hotspot-count-badge").textContent = "(0)";
    document.getElementById("top-blocks-list").innerHTML = `
      <div class="p-4 rounded-xl bg-obsidian-850 border border-obsidian-700 text-xs text-slate-400 text-center">
        No CFG attention weights computed because static pre-screening abstained before disassembly.
      </div>`;
    gnnBox.classList.add("hidden");
    activeNodes = [];
    activeEdges = [];
    nodeById = new Map();
    renderEmptyDisasm();
    return;
  }

  overlay.classList.add("hidden");
  gnnBox.classList.remove("hidden");
  document.getElementById("full-count-badge").textContent = g.truncated
    ? `(${g.full.nodes.length.toLocaleString()}/${g.total_nodes.toLocaleString()})`
    : `(${g.full.nodes.length.toLocaleString()})`;
  document.getElementById("hotspot-count-badge").textContent = `(${g.hotspot.nodes.length})`;

  renderTopBlocksList(data.top_attended_blocks || [], data.verdict);
  setViewMode("hotspots");
  activateRightTab("explain");

  if (data.top_attended_blocks && data.top_attended_blocks.length > 0) {
    inspectNode(data.top_attended_blocks[0].node_id, false, false);
  } else {
    renderEmptyDisasm();
  }
}

function renderTopBlocksList(blocks, verdict) {
  const listEl = document.getElementById("top-blocks-list");
  if (!blocks.length) {
    listEl.innerHTML = `<div class="p-3 text-xs text-slate-400">No blocks available.</div>`;
    return;
  }
  const barColor = verdict === "BENIGN" ? "bg-emerald-400" : verdict === "REVIEW" ? "bg-amber-400" : "bg-rose-500";
  listEl.innerHTML = blocks.slice(0, 12).map((b, idx) => {
    const isSel = selectedNodeId === b.node_id;
    return `
      <button data-node-id="${b.node_id}" class="hotspot-row w-full text-left p-3 rounded-xl border transition-all ${
        isSel ? "bg-obsidian-800 border-cyan-400/70 shadow-md" : "bg-obsidian-850/90 border-obsidian-700/80 hover:border-obsidian-600 hover:bg-obsidian-800/70"
      }">
        <div class="flex items-center justify-between gap-2">
          <div class="flex items-center gap-2">
            <span class="font-mono text-[10px] px-1.5 py-0.5 rounded bg-obsidian-950 text-slate-400 border border-obsidian-700">#${idx + 1}</span>
            <span class="font-mono text-xs font-semibold text-cyan-300">${escapeHtml(b.address)}</span>
          </div>
          <span class="font-mono text-xs font-bold text-white">${(b.attention * 100).toFixed(2)}%</span>
        </div>
        <div class="w-full h-1.5 bg-obsidian-950 rounded-full overflow-hidden my-2">
          <div class="h-full ${barColor} rounded-full" style="width: ${Math.max(4, Math.round(b.norm_attention * 100))}%"></div>
        </div>
        <div class="flex items-center justify-between gap-2 flex-wrap">
          <span class="text-[11px] text-slate-400">in=${b.in_degree} out=${b.out_degree} &middot; ${b.instruction_count} insns</span>
          ${b.function_name
            ? `<span class="font-mono text-[10px] px-2 py-0.5 rounded-md bg-cyan-500/15 border border-cyan-500/30 text-cyan-300">${escapeHtml(b.function_name)}</span>`
            : `<span class="font-mono text-[10px] px-2 py-0.5 rounded-md bg-obsidian-900 text-slate-400">Internal Block</span>`}
        </div>
      </button>`;
  }).join("");

  listEl.querySelectorAll(".hotspot-row").forEach(btn => {
    btn.addEventListener("click", () => {
      const nid = parseInt(btn.dataset.nodeId, 10);
      inspectNode(nid, true, false);
    });
  });
}

async function inspectNode(nodeId, centerCamera = true, switchTab = true) {
  selectedNodeId = nodeId;
  if (currentScan && currentScan.top_attended_blocks) {
    renderTopBlocksList(currentScan.top_attended_blocks, currentScan.verdict);
  }
  if (centerCamera) {
    if (!nodeById.has(nodeId)) setViewMode("full");
    const n = nodeById.get(nodeId);
    if (n) {
      camera.targetX = n.x;
      camera.targetY = n.y;
      camera.targetZoom = Math.max(camera.targetZoom, viewMode === "full" ? 3.2 : 1.7);
    }
  }
  if (switchTab) activateRightTab("disasm");

  if (!currentScan || !currentScan.scan_id) return;
  try {
    const resp = await fetch(`/api/block/${encodeURIComponent(currentScan.scan_id)}/${nodeId}`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const d = await resp.json();

    document.getElementById("disasm-addr-badge").textContent = d.address;
    document.getElementById("insp-addr").textContent = d.address;
    document.getElementById("insp-type").textContent = d.is_hooked ? "Hooked External API" : "Code Basic Block";
    document.getElementById("insp-att").textContent = `${(d.attention * 100).toFixed(3)}%`;
    document.getElementById("insp-deg").textContent = `${d.in_degree} / ${d.out_degree}`;
    document.getElementById("insp-role").textContent = d.function_name || "Internal Block";

    const sf = d.structural_features || {};
    const flagTags = Object.entries(sf)
      .filter(([, v]) => v)
      .map(([k]) => k.replace(/^is_|^has_/, ""));
    document.getElementById("insp-tags").innerHTML = [
      `Instructions: ${d.instruction_count}`,
      `Size: ${d.size_bytes} B`,
      ...(flagTags.length ? flagTags.map(t => `Flag: ${t}`) : ["Sequential Block"]),
    ].map(t => `<span class="text-[10px] font-mono px-2 py-1 rounded-md bg-obsidian-850 border border-obsidian-700 text-slate-300">${escapeHtml(t)}</span>`).join("");

    const mnems = d.mnemonics || [];
    if (mnems.length > 0) {
      document.getElementById("insp-asm").innerHTML = mnems.map((m, idx) =>
        `<div><span class="text-slate-500 select-none">${String(idx).padStart(3, "0")}  </span><span class="asm-mnemonic">${escapeHtml(m)}</span></div>`
      ).join("");
    } else {
      document.getElementById("insp-asm").innerHTML = `<span class="asm-comment">; No capstone mnemonics recorded (${escapeHtml(d.function_name || "API import stub")})</span>`;
    }
  } catch (err) {
    document.getElementById("insp-asm").textContent = `; Error loading block #${nodeId}: ${err.message}`;
  }
}

function renderEmptyDisasm() {
  document.getElementById("disasm-addr-badge").textContent = "N/A";
  document.getElementById("insp-addr").textContent = "No CFG Extracted";
  document.getElementById("insp-type").textContent = "Abstained";
  document.getElementById("insp-att").textContent = "0.000";
  document.getElementById("insp-deg").textContent = "0 / 0";
  document.getElementById("insp-role").textContent = "Static Gate";
  document.getElementById("insp-tags").innerHTML = "";
  document.getElementById("insp-asm").textContent = "; Disassembly skipped — binary abstained at StaticPEInspector pre-screen.";
}

// =========================================================================
// 3. 3-STAGE SCAN MODAL & LIVE /api/analyze CALLER
// =========================================================================
function startScanModal(label) {
  stageTimers.forEach(t => clearTimeout(t));
  stageTimers = [];
  const modal = document.getElementById("scan-modal");
  const bar = document.getElementById("scan-progress-bar");
  document.getElementById("scan-filename").textContent = label;

  [1, 2, 3].forEach(idx => {
    document.getElementById(`stage-${idx}`).className = "p-3.5 rounded-xl bg-obsidian-850 border border-obsidian-700 flex items-center justify-between transition-all";
    document.getElementById(`stage-${idx}-icon`).className = "w-6 h-6 rounded-full bg-obsidian-700 text-slate-400 text-xs font-mono flex items-center justify-center";
    document.getElementById(`stage-${idx}-status`).textContent = "Queued";
    document.getElementById(`stage-${idx}-status`).className = "font-mono text-[11px] text-slate-500";
  });
  bar.style.width = "10%";
  modal.classList.remove("hidden");
  modal.classList.add("flex");

  const activate = (idx, txt) => {
    document.getElementById(`stage-${idx}`).className = "p-3.5 rounded-xl bg-obsidian-800 border border-cyan-500/50 flex items-center justify-between transition-all";
    document.getElementById(`stage-${idx}-icon`).className = "w-6 h-6 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-400 text-xs font-mono flex items-center justify-center";
    document.getElementById(`stage-${idx}-status`).textContent = txt;
    document.getElementById(`stage-${idx}-status`).className = "font-mono text-[11px] text-cyan-300";
  };
  const complete = (idx) => {
    document.getElementById(`stage-${idx}`).className = "p-3.5 rounded-xl bg-obsidian-850 border border-emerald-500/30 flex items-center justify-between transition-all";
    document.getElementById(`stage-${idx}-icon`).className = "w-6 h-6 rounded-full bg-emerald-500/20 text-emerald-400 text-xs font-mono flex items-center justify-center";
    document.getElementById(`stage-${idx}-status`).textContent = "Done";
    document.getElementById(`stage-${idx}-status`).className = "font-mono text-[11px] text-emerald-400";
  };

  activate(1, "Inspecting...");
  stageTimers.push(setTimeout(() => { complete(1); activate(2, "Extracting CFG..."); bar.style.width = "48%"; }, 350));
  stageTimers.push(setTimeout(() => { complete(2); activate(3, "Scoring v5..."); bar.style.width = "82%"; }, 1500));
}

function finishScanModal() {
  stageTimers.forEach(t => clearTimeout(t));
  stageTimers = [];
  document.getElementById("scan-progress-bar").style.width = "100%";
  const modal = document.getElementById("scan-modal");
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

function renderAnalysisError(label, message) {
  currentScan = null;
  selectedNodeId = null;
  hoveredNodeId = null;
  activeNodes = [];
  activeEdges = [];
  nodeById = new Map();

  document.getElementById("active-filename").textContent = label || "Upload failed";
  document.getElementById("active-arch-pill").textContent = "Error";
  document.getElementById("active-latency-pill").classList.add("hidden");
  document.getElementById("verdict-text").textContent = "ERROR";
  document.getElementById("verdict-badge").className = "px-3.5 py-2 rounded-xl border border-rose-500/50 bg-rose-500/15 text-rose-300 font-bold text-xs tracking-wider uppercase flex items-center gap-2";
  document.getElementById("verdict-dot").className = "w-2.5 h-2.5 rounded-full bg-rose-500";
  document.getElementById("verdict-subtitle").textContent = message;

  updateThresholdGauge({ is_abstention: true });
  document.getElementById("warnings-box").classList.add("hidden");
  document.getElementById("pe-signals-grid").innerHTML = "";
  document.getElementById("abstained-overlay").classList.remove("hidden");
  document.getElementById("abstained-code-badge").textContent = "Upload / Request Error";
  document.getElementById("abstained-reason").textContent = message;
  document.getElementById("full-count-badge").textContent = "(0)";
  document.getElementById("hotspot-count-badge").textContent = "(0)";
  document.getElementById("top-blocks-list").innerHTML = `
    <div class="p-4 rounded-xl bg-obsidian-850 border border-rose-500/30 text-xs text-rose-300 text-center">
      ${escapeHtml(message)}
    </div>`;
  document.getElementById("gnn-explainer-box").classList.add("hidden");
  renderEmptyDisasm();
}

async function analyzeTarget({ sampleId = null, file = null }) {
  const arm = document.getElementById("arm-select").value || "reduced";
  const mode = (document.getElementById("triage-mode-select")?.value) || "direct";
  const label = file ? file.name : sampleId;
  currentTarget = { sampleId, file, arm };
  startScanModal(label);

  const formData = new FormData();
  formData.append("arm", arm);
  formData.append("mode", mode);
  if (file) formData.append("file", file);
  else formData.append("sample_id", sampleId);

  try {
    const resp = await fetch("/api/analyze", { method: "POST", body: formData });
    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.detail || `HTTP ${resp.status}`);
    }
    const data = await resp.json();
    renderAnalysisResult(data, sampleId);
  } catch (err) {
    renderAnalysisError(label, err.message);
  } finally {
    finishScanModal();
  }
}

async function initSamples() {
  try {
    const resp = await fetch("/api/samples");
    const samples = await resp.json();
    const byId = new Map(samples.map(s => [s.id, s]));

    const presetsEl = document.getElementById("preset-buttons");
    const dotColors = {
      fareit: "bg-rose-500",
      runas_x64: "bg-emerald-400",
      tcpview: "bg-amber-400",
      upx_packed_demo: "bg-slate-400",
    };
    const shortLabels = {
      fareit: "Win32.Fareit",
      runas_x64: "runas.exe (x64)",
      tcpview: "tcpview.exe",
      upx_packed_demo: "upx_packed.exe",
    };
    presetsEl.innerHTML = "";
    QUICK_SAMPLE_IDS.forEach(id => {
      if (!byId.has(id)) return;
      const btn = document.createElement("button");
      btn.dataset.sampleId = id;
      btn.className = "preset-btn px-2.5 py-1.5 rounded-xl text-xs font-mono border bg-obsidian-950 border-obsidian-700 text-slate-400 hover:text-slate-200 transition-all flex items-center gap-1.5";
      btn.innerHTML = `<span class="w-2 h-2 rounded-full ${dotColors[id] || "bg-cyan-400"}"></span>${escapeHtml(shortLabels[id] || id)}`;
      btn.addEventListener("click", () => {
        document.getElementById("sample-select").value = id;
        analyzeTarget({ sampleId: id });
      });
      presetsEl.appendChild(btn);
    });

    const sel = document.getElementById("sample-select");
    samples.forEach(s => {
      const opt = document.createElement("option");
      opt.value = s.id;
      opt.textContent = `${s.name}`;
      sel.appendChild(opt);
    });
    sel.addEventListener("change", () => {
      if (sel.value) analyzeTarget({ sampleId: sel.value });
    });

    const defaultId = byId.has("fareit") ? "fareit" : (samples[0] && samples[0].id);
    if (defaultId) {
      sel.value = defaultId;
      analyzeTarget({ sampleId: defaultId });
    }
  } catch (err) {
    console.error("Failed to initialize samples:", err);
  }
}

// =========================================================================
// 4. INTERACTIVITY: CANVAS HIT-TEST, TABS, SEARCH, GNNEXPLAINER, UPLOAD
// =========================================================================
function findNodeAtScreen(sx, sy) {
  if (!currentScan || currentScan.is_abstention) return null;
  let best = null;
  let bestDist = 14;
  for (let i = activeNodes.length - 1; i >= 0; i--) {
    const n = activeNodes[i];
    const p = worldToScreen(n.x, n.y);
    const d = Math.hypot(p.x - sx, p.y - sy);
    if (d < bestDist) {
      bestDist = d;
      best = n;
    }
  }
  return best;
}

canvas.addEventListener("mousedown", e => {
  isDragging = true;
  dragMoved = false;
  dragStart = { x: e.clientX, y: e.clientY };
});

window.addEventListener("mousemove", e => {
  const rect = canvas.getBoundingClientRect();
  const sx = e.clientX - rect.left;
  const sy = e.clientY - rect.top;

  if (isDragging) {
    const dx = e.clientX - dragStart.x;
    const dy = e.clientY - dragStart.y;
    if (Math.hypot(dx, dy) > 3) dragMoved = true;
    dragStart = { x: e.clientX, y: e.clientY };
    camera.x -= dx / camera.zoom;
    camera.y -= dy / camera.zoom;
    camera.targetX = camera.x;
    camera.targetY = camera.y;
    return;
  }

  const tooltip = document.getElementById("node-tooltip");
  if (sx >= 0 && sy >= 0 && sx <= rect.width && sy <= rect.height) {
    const hit = findNodeAtScreen(sx, sy);
    if (hit) {
      hoveredNodeId = hit.id;
      canvas.style.cursor = "pointer";
      document.getElementById("tt-addr").textContent = hit.addr;
      document.getElementById("tt-att").textContent = `RelAtt: ${hit.att.toFixed(2)}`;
      document.getElementById("tt-api").textContent = hit.api ? `API: ${hit.api}` : "Internal Block";
      tooltip.style.left = `${Math.min(rect.width - 190, sx + 14)}px`;
      tooltip.style.top = `${Math.max(10, sy - 14)}px`;
      tooltip.classList.remove("hidden");
    } else {
      hoveredNodeId = null;
      canvas.style.cursor = "grab";
      tooltip.classList.add("hidden");
    }
  }
});

window.addEventListener("mouseup", e => {
  if (isDragging && !dragMoved) {
    const rect = canvas.getBoundingClientRect();
    const hit = findNodeAtScreen(e.clientX - rect.left, e.clientY - rect.top);
    if (hit) inspectNode(hit.id, false, true);
  }
  isDragging = false;
});

canvas.addEventListener("wheel", e => {
  e.preventDefault();
  const factor = e.deltaY < 0 ? 1.18 : 0.85;
  camera.targetZoom = Math.min(18.0, Math.max(0.45, camera.targetZoom * factor));
}, { passive: false });

function activateRightTab(tab) {
  const expBtn = document.getElementById("tab-explain");
  const disBtn = document.getElementById("tab-disasm");
  const expPanel = document.getElementById("panel-explain");
  const disPanel = document.getElementById("panel-disasm");

  if (tab === "explain") {
    expBtn.className = "py-2 px-3 rounded-xl text-xs font-semibold transition-all bg-obsidian-800 text-white border border-obsidian-700 shadow-sm";
    disBtn.className = "py-2 px-3 rounded-xl text-xs font-semibold transition-all text-slate-400 hover:text-slate-200 border border-transparent flex items-center justify-center gap-1.5";
    expPanel.classList.remove("hidden");
    disPanel.classList.add("hidden");
    disPanel.classList.remove("flex");
  } else {
    disBtn.className = "py-2 px-3 rounded-xl text-xs font-semibold transition-all bg-obsidian-800 text-white border border-obsidian-700 shadow-sm flex items-center justify-center gap-1.5";
    expBtn.className = "py-2 px-3 rounded-xl text-xs font-semibold transition-all text-slate-400 hover:text-slate-200 border border-transparent";
    disPanel.classList.remove("hidden");
    disPanel.classList.add("flex");
    expPanel.classList.add("hidden");
  }
}

document.getElementById("tab-explain").addEventListener("click", () => activateRightTab("explain"));
document.getElementById("tab-disasm").addEventListener("click", () => activateRightTab("disasm"));
document.getElementById("btn-view-full").addEventListener("click", () => setViewMode("full"));
document.getElementById("btn-view-hotspots").addEventListener("click", () => setViewMode("hotspots"));
document.getElementById("zoom-in").addEventListener("click", () => { camera.targetZoom = Math.min(18.0, camera.targetZoom * 1.3); });
document.getElementById("zoom-out").addEventListener("click", () => { camera.targetZoom = Math.max(0.45, camera.targetZoom * 0.75); });
document.getElementById("zoom-reset").addEventListener("click", resetCamera);

const searchInput = document.getElementById("graph-search");
const clearSearchBtn = document.getElementById("clear-search");
searchInput.addEventListener("input", e => {
  searchQuery = e.target.value.trim();
  clearSearchBtn.classList.toggle("hidden", searchQuery.length === 0);
  if (searchQuery.length >= 2) {
    let match = activeNodes.find(n => matchesSearch(n));
    if (!match && currentScan && currentScan.cfg_graph && viewMode !== "full") {
      const g = currentScan.cfg_graph;
      const hitKey = Object.keys(g.addrs || {}).find(k =>
        String(g.addrs[k] || "").toLowerCase().includes(searchQuery.toLowerCase()) ||
        String((g.api_names || {})[k] || "").toLowerCase().includes(searchQuery.toLowerCase())
      );
      if (hitKey !== undefined) {
        setViewMode("full");
        match = nodeById.get(Number(hitKey));
      }
    }
    if (match) {
      camera.targetX = match.x;
      camera.targetY = match.y;
      camera.targetZoom = Math.max(camera.targetZoom, 2.2);
    }
  }
});
clearSearchBtn.addEventListener("click", () => {
  searchQuery = "";
  searchInput.value = "";
  clearSearchBtn.classList.add("hidden");
});

document.getElementById("btn-run-gnn-explainer").addEventListener("click", async () => {
  if (!currentTarget) return;
  const btn = document.getElementById("btn-run-gnn-explainer");
  const out = document.getElementById("gnn-explainer-out");
  btn.disabled = true;
  btn.textContent = "Computing...";
  const fd = new FormData();
  fd.append("arm", currentTarget.arm);
  if (currentTarget.file) fd.append("file", currentTarget.file);
  else fd.append("sample_id", currentTarget.sampleId);
  try {
    const resp = await fetch("/api/explain", { method: "POST", body: fd });
    const data = await resp.json();
    const fb = data.feature_breakdown || {};
    out.innerHTML = `
      <div><strong>Structural:</strong> ${fb.structural_pct}% | <strong>Tokens:</strong> ${fb.token_pct}% | <strong>Fidelity+:</strong> ${((data.fidelity_score || 0) * 100).toFixed(1)}%</div>
      <div class="text-slate-400">${escapeHtml(data.explanation_summary || "")}</div>`;
    out.classList.remove("hidden");
  } catch (err) {
    out.textContent = `GNNExplainer error: ${err.message}`;
    out.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = "Run GNNExplainer";
  }
});

document.getElementById("file-input").addEventListener("change", e => {
  if (e.target.files && e.target.files[0]) {
    analyzeTarget({ file: e.target.files[0] });
    e.target.value = "";
  }
});

let dragCounter = 0;
const dropOverlay = document.getElementById("drop-overlay");
window.addEventListener("dragenter", e => {
  e.preventDefault();
  dragCounter++;
  dropOverlay.classList.remove("hidden");
  dropOverlay.classList.add("flex");
});
window.addEventListener("dragleave", e => {
  e.preventDefault();
  dragCounter--;
  if (dragCounter <= 0) {
    dragCounter = 0;
    dropOverlay.classList.add("hidden");
    dropOverlay.classList.remove("flex");
  }
});
window.addEventListener("dragover", e => e.preventDefault());
window.addEventListener("drop", e => {
  e.preventDefault();
  dragCounter = 0;
  dropOverlay.classList.add("hidden");
  dropOverlay.classList.remove("flex");
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
    analyzeTarget({ file: e.dataTransfer.files[0] });
  }
});

window.addEventListener("resize", resizeCanvas);
window.addEventListener("DOMContentLoaded", () => {
  const modeSel = document.getElementById("triage-mode-select");
  if (modeSel) {
    modeSel.addEventListener("change", () => {
      if (currentTarget) analyzeTarget(currentTarget);
    });
  }
  resizeCanvas();
  initSamples();
  requestAnimationFrame(renderLoop);
});
