// GraphShield Client Dashboard Logic

let selectedFile = null;

document.addEventListener("DOMContentLoaded", () => {
    initDemoSamples();
    initUploadDropzone();
    initAnalyzeBtn();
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

    const formData = new FormData();
    formData.append("arm", arm);
    if (selectedFile) {
        formData.append("file", selectedFile);
    } else {
        formData.append("sample_id", sampleId);
    }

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

    verdictTag.className = "verdict-tag";

    if (data.is_abstention) {
        verdictTag.textContent = "ABSTAINED";
        verdictTag.classList.add("verdict-abstained");
        decisionStatus.textContent = "ABSTAIN";
        probMalware.textContent = "N/A";
        rawLogit.textContent = "N/A";
        confidenceVal.textContent = "N/A";

        abstentionBanner.style.display = "block";
        abstentionTitle.textContent = `[ABSTAINED: ${data.abstention_code}]`;
        abstentionReason.textContent = data.abstention_reason || "Target binary unsupported by GraphShield representation.";
    } else {
        abstentionBanner.style.display = "none";
        decisionStatus.textContent = "PREDICTED";
        probMalware.textContent = (data.probability_malware * 100).toFixed(2) + "%";
        rawLogit.textContent = data.delta_z.toFixed(2);
        confidenceVal.textContent = (data.confidence * 100).toFixed(2) + "%";

        if (data.verdict === "MALWARE") {
            verdictTag.textContent = "MALWARE DETECTED";
            verdictTag.classList.add("verdict-malware");
        } else {
            verdictTag.textContent = "BENIGN SOFTWARE";
            verdictTag.classList.add("verdict-benign");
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

    // PE info
    document.getElementById("peArch").textContent = data.pe_info.architecture || "Unknown";
    document.getElementById("peSize").textContent = formatBytes(data.pe_info.file_size || 0);
    document.getElementById("peClr").textContent = data.pe_info.is_dotnet ? "Yes (Managed)" : "No (Native)";
    document.getElementById("peMixed").textContent = data.pe_info.is_mixed_mode ? "Yes (C++/CLI)" : "No";

    // Graph metrics
    document.getElementById("cfgNodes").textContent = (data.graph_metrics.num_nodes || 0).toLocaleString();
    document.getElementById("cfgEdges").textContent = (data.graph_metrics.num_edges || 0).toLocaleString();
    document.getElementById("cfgRatio").textContent = data.graph_metrics.edge_node_ratio || "N/A";
    document.getElementById("latencyVal").textContent = data.elapsed_time_s + "s";

    resultContent.style.display = "block";
}

function formatBytes(bytes) {
    if (bytes === 0) return "0 Bytes";
    const k = 1024;
    const sizes = ["Bytes", "KB", "MB", "GB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
}
