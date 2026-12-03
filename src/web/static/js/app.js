// GraphShield Client Dashboard Logic

let selectedFile = null;
let currentAnalysisTarget = null;
let currentExplanationData = null;

document.addEventListener("DOMContentLoaded", () => {
    initDemoSamples();
    initUploadDropzone();
    initAnalyzeBtn();
    initExplainBtn();
});

async function initDemoSamples() {
    try {
        const resp = await fetch("/api/samples");
        const samples = await resp.json();
        const sel = document.getElementById("sampleSelect");
        samples.forEach(s => {
            const opt = document.createElement("option");
            opt.value = s.id;
            opt.textContent = `${s.name} (${s.category})`;
            sel.appendChild(opt);
        });

        sel.addEventListener("change", () => {
            if (sel.value) {
                clearSelectedFile();
            }
        });
    } catch (err) {
        console.error("Failed to load demo samples", err);
    }
}

function initUploadDropzone() {
    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("fileInput");
    const browseBtn = document.getElementById("browseBtn");
    const clearBtn = document.getElementById("clearFileBtn");

    browseBtn.addEventListener("click", () => fileInput.click());

    fileInput.addEventListener("change", (e) => {
        if (e.target.files.length > 0) {
            handleFileSelection(e.target.files[0]);
        }
    });

    dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
    });

    dropzone.addEventListener("dragleave", () => {
        dropzone.classList.remove("dragover");
    });

    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        if (e.dataTransfer.files.length > 0) {
            handleFileSelection(e.dataTransfer.files[0]);
        }
    });

    clearBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        clearSelectedFile();
    });
}

function handleFileSelection(file) {
    selectedFile = file;
    document.getElementById("selectedFileName").textContent = file.name;
    document.getElementById("fileSelectedBanner").style.display = "flex";
    document.querySelector(".dropzone-content").style.display = "none";
    document.getElementById("sampleSelect").value = "";
}

function clearSelectedFile() {
    selectedFile = null;
    document.getElementById("fileInput").value = "";
    document.getElementById("fileSelectedBanner").style.display = "none";
    document.querySelector(".dropzone-content").style.display = "block";
}

function initAnalyzeBtn() {
    const analyzeBtn = document.getElementById("analyzeBtn");
    analyzeBtn.addEventListener("click", runAnalysis);
}

function initExplainBtn() {
    const explainBtn = document.getElementById("explainBtn");
    if (explainBtn) {
        explainBtn.addEventListener("click", runExplanation);
    }
}

async function runAnalysis() {
    const sampleId = document.getElementById("sampleSelect").value;
    const arm = document.querySelector('input[name="arm"]:checked').value;

    if (!selectedFile && !sampleId) {
        alert("Please select a demo binary or upload an executable file.");
        return;
    }

    const emptyState = document.getElementById("emptyState");
    const loadingState = document.getElementById("loadingState");
    const resultContent = document.getElementById("resultContent");

    emptyState.style.display = "none";
    resultContent.style.display = "none";
    loadingState.style.display = "flex";

    // Reset explanation workbench
    const explainPanel = document.getElementById("explainPanel");
    const explainContainer = document.getElementById("explainContainer");
    if (explainPanel) explainPanel.style.display = "none";
    if (explainContainer) explainContainer.style.display = "none";

    const formData = new FormData();
    formData.append("arm", arm);
    if (selectedFile) {
        formData.append("file", selectedFile);
    } else {
        formData.append("sample_id", sampleId);
    }

    // Save target for GNNExplainer
    currentAnalysisTarget = {
        arm: arm,
        sampleId: sampleId,
        file: selectedFile,
    };

    try {
        const resp = await fetch("/api/analyze", {
            method: "POST",
            body: formData,
        });

        if (!resp.ok) {
            const err = await resp.json();
            throw new Error(err.detail || "Analysis request failed.");
        }

        const data = await resp.json();
        renderResults(data);
    } catch (err) {
        alert("Error during analysis: " + err.message);
        emptyState.style.display = "flex";
    } finally {
        loadingState.style.display = "none";
    }
}

function renderResults(data) {
    const resultContent = document.getElementById("resultContent");
    const verdictTag = document.getElementById("verdictTag");
    const decisionStatus = document.getElementById("decisionStatus");
    const probMalware = document.getElementById("probMalware");
    const rawLogit = document.getElementById("rawLogit");
    const confidenceVal = document.getElementById("confidenceVal");

    const abstentionBanner = document.getElementById("abstentionBanner");
    const abstentionTitle = document.getElementById("abstentionTitle");
    const abstentionReason = document.getElementById("abstentionReason");

    const warningBanner = document.getElementById("warningBanner");
    const warningList = document.getElementById("warningList");

    const explainPanel = document.getElementById("explainPanel");

    verdictTag.className = "verdict-tag";

    const infoChips = document.getElementById("infoChips");
    if (infoChips) {
        const pe = data.pe_info || {};
        const tc = data.toolchain_info || pe.toolchain || {};
        const chips = [
            `Arch: ${pe.arch_key || pe.architecture || "?"}`,
            `Size: ${formatBytes(pe.file_size || 0)}`,
            `Toolchain: ${tc.toolchain_tag || "N/A"}`,
            `Packed: ${pe.is_packed ? "Yes" : "No"}`,
        ];
        if (data.cache_hit) chips.push("SHA-256 Cache Hit");
        infoChips.innerHTML = chips.map(c => `<span class="badge">${c}</span>`).join("");
    }
    const scopeEl = document.getElementById("scopeNote");
    if (scopeEl && data.scope_note) scopeEl.textContent = data.scope_note;

    if (data.is_abstention) {
        verdictTag.textContent = "ABSTAINED";
        verdictTag.classList.add("verdict-abstained");
        decisionStatus.textContent = "ABSTAIN";
        probMalware.textContent = "N/A";
        rawLogit.textContent = "N/A";
        confidenceVal.textContent = "N/A";

        abstentionBanner.style.display = "block";
        abstentionTitle.textContent = `[ABSTAINED: ${data.abstention_code}]`;
        abstentionReason.textContent = data.why_no_verdict || data.abstention_reason || "Target binary unsupported by GraphShield representation.";
        
        if (explainPanel) explainPanel.style.display = "none";
    } else {
        abstentionBanner.style.display = "none";
        decisionStatus.textContent = "PREDICTED";
        probMalware.textContent = (data.probability_malware * 100).toFixed(2) + "%";
        rawLogit.textContent = data.delta_z.toFixed(2);
        confidenceVal.textContent = (data.confidence * 100).toFixed(2) + "%";

        if (data.verdict === "MALWARE") {
            verdictTag.textContent = "MALWARE DETECTED";
            verdictTag.classList.add("verdict-malware");
        } else if (data.verdict === "REVIEW") {
            verdictTag.textContent = "REVIEW REQUIRED";
            verdictTag.classList.add("verdict-review");
        } else {
            verdictTag.textContent = "BENIGN SOFTWARE";
            verdictTag.classList.add("verdict-benign");
        }

        // Enable GNNExplainer panel for predicted graphs
        if (explainPanel) {
            explainPanel.style.display = "flex";
            const explainBtn = document.getElementById("explainBtn");
            if (explainBtn) explainBtn.disabled = false;
        }
    }

    // Warnings
    if (data.warnings && data.warnings.length > 0) {
        warningBanner.style.display = "block";
        warningList.innerHTML = "";
        data.warnings.forEach(w => {
            const li = document.createElement("li");
            li.textContent = w;
            warningList.appendChild(li);
        });
    } else {
        warningBanner.style.display = "none";
    }

    // PE info & Toolchain INFO (routing only)
    document.getElementById("peArch").textContent = data.pe_info.architecture || "Unknown";
    document.getElementById("peSize").textContent = formatBytes(data.pe_info.file_size || 0);
    document.getElementById("peClr").textContent = data.pe_info.is_dotnet ? "Yes (Managed)" : "No (Native)";
    document.getElementById("peMixed").textContent = data.pe_info.is_mixed_mode ? "Yes (C++/CLI)" : "No";
    const tcEl = document.getElementById("peToolchain");
    if (tcEl) {
        const tc = data.toolchain_info || data.pe_info.toolchain || {};
        tcEl.textContent = tc.toolchain_tag
            ? `${tc.toolchain_tag} (Rich=${tc.has_rich_header ? "Yes" : "No"}, link=${tc.linker_ver || "?"})`
            : "N/A";
    }

    // Graph metrics
    document.getElementById("cfgNodes").textContent = (data.graph_metrics.num_nodes || 0).toLocaleString();
    document.getElementById("cfgEdges").textContent = (data.graph_metrics.num_edges || 0).toLocaleString();
    document.getElementById("cfgRatio").textContent = data.graph_metrics.edge_node_ratio || "N/A";
    const angrT = (data.angr_time_s || 0).toFixed(2);
    const modMs = (data.model_time_ms || 0).toFixed(1);
    document.getElementById("latencyVal").textContent = `${data.elapsed_time_s}s (angr ${angrT}s / GNN ${modMs}ms)`;

    resultContent.style.display = "block";
}

// ===========================================================================
// GNNExplainer Execution & Interactive Subgraph Rendering
// ===========================================================================

async function runExplanation() {
    if (!currentAnalysisTarget) {
        alert("Please run an analysis on a binary before generating an explanation.");
        return;
    }

    const explainBtn = document.getElementById("explainBtn");
    const explainLoading = document.getElementById("explainLoading");
    const explainContainer = document.getElementById("explainContainer");

    explainBtn.disabled = true;
    explainLoading.style.display = "flex";

    const formData = new FormData();
    formData.append("arm", currentAnalysisTarget.arm);
    if (currentAnalysisTarget.file) {
        formData.append("file", currentAnalysisTarget.file);
    } else {
        formData.append("sample_id", currentAnalysisTarget.sampleId);
    }

    try {
        const resp = await fetch("/api/explain", {
            method: "POST",
            body: formData,
        });

        if (!resp.ok) {
            const err = await resp.json();
            throw new Error(err.detail || "Explanation computation failed.");
        }

        const data = await resp.json();
        currentExplanationData = data;
        renderExplanation(data);
        explainContainer.style.display = "flex";
    } catch (err) {
        alert("Failed to compute GNN explanation: " + err.message);
    } finally {
        explainLoading.style.display = "none";
        explainBtn.disabled = false;
    }
}

function renderExplanation(data) {
    // 1. Feature Importance Breakdown (Requirement B)
    const structPct = data.feature_breakdown.structural_pct || 0;
    const tokenPct = data.feature_breakdown.token_pct || 0;

    const structuralSplit = document.getElementById("structuralSplit");
    const tokenSplit = document.getElementById("tokenSplit");
    const structuralPctLabel = document.getElementById("structuralPct");
    const tokenPctLabel = document.getElementById("tokenPct");

    // Summary and Fidelity
    const explainSummary = document.getElementById("explainSummary");
    if (explainSummary && data.explanation_summary) {
        explainSummary.textContent = data.explanation_summary;
    }

    const fidelityBadge = document.getElementById("fidelityBadge");
    if (fidelityBadge && data.fidelity_score !== undefined) {
        fidelityBadge.textContent = `Fidelity+: ${(data.fidelity_score * 100).toFixed(1)}% Drop (highlights influential blocks; not proof of malicious behavior)`;
    }

    if (structuralSplit) structuralSplit.style.width = `${structPct}%`;
    if (tokenSplit) tokenSplit.style.width = `${tokenPct}%`;
    if (structuralPctLabel) structuralPctLabel.textContent = `${structPct.toFixed(1)}%`;
    if (tokenPctLabel) tokenPctLabel.textContent = `${tokenPct.toFixed(1)}%`;

    // Render top feature cards
    const featuresGrid = document.getElementById("featuresGrid");
    if (featuresGrid) {
        featuresGrid.innerHTML = "";
        const topFeatures = data.feature_breakdown.top_features || [];
        topFeatures.slice(0, 6).forEach(f => {
            const item = document.createElement("div");
            item.className = "feature-item";

            const isStruct = f.category === "Structural";
            const fillClass = isStruct ? "feat-fill-structural" : "feat-fill-token";
            const maxFill = Math.min(100, Math.max(10, f.importance_pct * 3.5));

            item.innerHTML = `
                <div class="feat-header">
                    <span class="feat-name">${escapeHtml(f.feature_name)}</span>
                    <span class="feat-pct">${f.importance_pct.toFixed(1)}%</span>
                </div>
                <div class="feat-bar">
                    <div class="feat-fill ${fillClass}" style="width: ${maxFill}%;"></div>
                </div>
                <div class="feat-desc">${escapeHtml(f.description)}</div>
            `;
            featuresGrid.appendChild(item);
        });
    }

    // 2. Interactive CFG Subgraph Visualization (Requirement A & C)
    renderSubgraph(data.subgraph_nodes || [], data.subgraph_edges || []);
}

function renderSubgraph(nodes, edges) {
    const svg = document.getElementById("cfgSvg");
    if (!svg) return;

    svg.innerHTML = "";

    // Build node fast-lookup map
    const nodeMap = {};
    nodes.forEach(n => {
        nodeMap[n.node_id] = n;
    });

    // SVG Marker Definitions for Directed Graph Arrows
    const defs = document.createElementNS("http://www.w3.org/2000/svg", "defs");
    defs.innerHTML = `
        <marker id="cfg-arrow" viewBox="0 0 10 10" refX="24" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#64748b" />
        </marker>
        <marker id="cfg-arrow-crit" viewBox="0 0 10 10" refX="24" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#f43f5e" />
        </marker>
        <marker id="cfg-arrow-active" viewBox="0 0 10 10" refX="24" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
            <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#38bdf8" />
        </marker>
    `;
    svg.appendChild(defs);

    // Draw Directed Edges
    const edgesGroup = document.createElementNS("http://www.w3.org/2000/svg", "g");
    edgesGroup.setAttribute("class", "edges-layer");

    edges.forEach(e => {
        const src = nodeMap[e.source_id];
        const tgt = nodeMap[e.target_id];
        if (!src || !tgt) return;

        const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
        line.setAttribute("x1", src.pos_x);
        line.setAttribute("y1", src.pos_y);
        line.setAttribute("x2", tgt.pos_x);
        line.setAttribute("y2", tgt.pos_y);

        let edgeClass = "cfg-edge";
        let marker = "url(#cfg-arrow)";

        if (e.importance_weight > 0.5) {
            edgeClass += " edge-critical";
            marker = "url(#cfg-arrow-crit)";
        }
        if (e.is_compressed) {
            edgeClass += " edge-compressed";
        }

        line.setAttribute("class", edgeClass);
        line.setAttribute("marker-end", marker);
        line.setAttribute("data-source", e.source_id);
        line.setAttribute("data-target", e.target_id);

        edgesGroup.appendChild(line);
    });
    svg.appendChild(edgesGroup);

    // Draw Nodes
    const nodesGroup = document.createElementNS("http://www.w3.org/2000/svg", "g");
    nodesGroup.setAttribute("class", "nodes-layer");

    nodes.forEach(n => {
        const g = document.createElementNS("http://www.w3.org/2000/svg", "g");
        g.setAttribute("class", "cfg-node-group");
        g.setAttribute("data-node-id", n.node_id);

        // Node radius & color scaled by importance
        let r = 11;
        let fill = "#64748b";

        if (n.is_critical) {
            r = 16;
            fill = "#f43f5e";
        } else if (n.importance_score >= 0.4) {
            r = 14;
            fill = "#ec4899";
        } else if (n.importance_score >= 0.15) {
            r = 12;
            fill = "#38bdf8";
        }

        const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        circle.setAttribute("cx", n.pos_x);
        circle.setAttribute("cy", n.pos_y);
        circle.setAttribute("r", r);
        circle.setAttribute("fill", fill);
        circle.setAttribute("class", "cfg-node-circle");
        circle.setAttribute("stroke", "rgba(255, 255, 255, 0.25)");
        circle.setAttribute("stroke-width", "1.5");

        // Hex address label
        const text = document.createElementNS("http://www.w3.org/2000/svg", "text");
        text.setAttribute("x", n.pos_x);
        text.setAttribute("y", n.pos_y + 3.5);
        text.setAttribute("class", "cfg-node-label");
        
        let label = n.address_hex || "0x00";
        if (label.length > 6) {
            label = ".." + label.slice(-4);
        }
        text.textContent = label;

        // Tooltip
        const title = document.createElementNS("http://www.w3.org/2000/svg", "title");
        title.textContent = `Node ${n.address_hex} | Importance: ${(n.importance_score * 100).toFixed(1)}% | PCC: ${n.pcc_status}`;

        g.appendChild(circle);
        g.appendChild(text);
        g.appendChild(title);

        // Hover effect to highlight connected edges
        g.addEventListener("mouseenter", () => {
            highlightNodeConnections(n.node_id, true);
        });

        g.addEventListener("mouseleave", () => {
            highlightNodeConnections(n.node_id, false);
        });

        // Click handler to inspect node (Requirement C)
        g.addEventListener("click", () => {
            selectNode(n);
        });

        nodesGroup.appendChild(g);
    });
    svg.appendChild(nodesGroup);

    // Auto-select the most critical node to showcase inspector immediately
    const criticalNode = nodes.reduce((prev, curr) => (curr.importance_score > (prev ? prev.importance_score : -1) ? curr : prev), nodes[0]);
    if (criticalNode) {
        selectNode(criticalNode);
    }
}

function highlightNodeConnections(nodeId, active) {
    const edges = document.querySelectorAll(`.cfg-edge[data-source="${nodeId}"], .cfg-edge[data-target="${nodeId}"]`);
    edges.forEach(e => {
        if (active) {
            e.classList.add("edge-active");
            e.setAttribute("marker-end", "url(#cfg-arrow-active)");
        } else {
            e.classList.remove("edge-active");
            const isCrit = e.classList.contains("edge-critical");
            e.setAttribute("marker-end", isCrit ? "url(#cfg-arrow-crit)" : "url(#cfg-arrow)");
        }
    });
}

// Requirement C: Node Inspection Detail Display
function selectNode(n) {
    // Highlight active node in SVG
    document.querySelectorAll(".cfg-node-group").forEach(el => el.classList.remove("node-selected"));
    const activeEl = document.querySelector(`.cfg-node-group[data-node-id="${n.node_id}"]`);
    if (activeEl) {
        activeEl.classList.add("node-selected");
    }

    const emptyPanel = document.getElementById("inspectorEmpty");
    const detailsPanel = document.getElementById("inspectorDetails");

    if (emptyPanel) emptyPanel.style.display = "none";
    if (detailsPanel) detailsPanel.style.display = "flex";

    // Update Node details
    document.getElementById("inspNodeAddr").textContent = n.address_hex || "0x00000000";
    
    const importanceBadge = document.getElementById("inspImportance");
    if (importanceBadge) {
        if (n.is_critical) {
            importanceBadge.textContent = `★ Critical Path (${(n.importance_score * 100).toFixed(1)}%)`;
        } else {
            importanceBadge.textContent = `Score: ${(n.importance_score * 100).toFixed(1)}%`;
        }
    }

    document.getElementById("inspFunction").textContent = n.function_name ? `${n.function_name}()` : `sub_${(n.address_hex || "00").slice(2)}()`;

    // PCC Reduction Provenance
    const pccBadge = document.getElementById("inspPccBadge");
    if (pccBadge) {
        pccBadge.textContent = n.pcc_status || "Preserved";
        if (n.pcc_status === "Preserved") {
            pccBadge.className = "badge insp-badge-preserved";
        } else {
            pccBadge.className = "badge insp-badge-compressed";
        }
    }

    document.getElementById("inspPccRule").textContent = n.pcc_protection_rule || "Preserved by structural topology rule";
    document.getElementById("inspDegree").textContent = `In: ${n.in_degree || 0} | Out: ${n.out_degree || 0} (Instructions: ${n.instruction_count || 1})`;

    // Disassembled instructions & API tokens
    const mnemonicsEl = document.getElementById("inspMnemonics");
    if (mnemonicsEl) {
        if (n.mnemonics && n.mnemonics.length > 0) {
            mnemonicsEl.textContent = n.mnemonics.join("\n");
        } else {
            mnemonicsEl.textContent = `; Basic Block at ${n.address_hex}\n; Size: ${n.size_bytes || 16} bytes\n; Preserved CFG Execution Primitive`;
        }
    }
}

function escapeHtml(str) {
    if (!str) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

function formatBytes(bytes) {
    if (bytes === 0) return "0 Bytes";
    const k = 1024;
    const sizes = ["Bytes", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}

