const API = `${window.location.origin}/api/v1`;

const state = {
    events: [],
    sources: [],
    map: null,
    markers: [],
    graph: null,
};

const commands = [
    ["Search entity", "dashboard"],
    ["New investigation", "investigate"],
    ["Search domain", "investigate"],
    ["Search IP", "investigate"],
    ["Search username", "investigate"],
    ["Search email", "investigate"],
    ["Open graph", "graph"],
    ["Open map", "dashboard"],
    ["Generate report", "reports"],
    ["Source manager", "sources"],
    ["Settings", "sources"],
];

function $(selector) {
    return document.querySelector(selector);
}

function $all(selector) {
    return Array.from(document.querySelectorAll(selector));
}

async function api(path, options = {}) {
    const response = await fetch(`${API}${path}`, {
        headers: { "Content-Type": "application/json", ...(options.headers || {}) },
        ...options,
    });
    const data = await response.json();
    if (!response.ok) {
        throw new Error(data.detail || "Request failed");
    }
    return data;
}

function showToast(message) {
    const toast = $("#toast");
    toast.textContent = message;
    toast.classList.add("active");
    window.setTimeout(() => toast.classList.remove("active"), 2600);
}

function showView(name) {
    $all(".view").forEach((view) => view.classList.remove("active"));
    $all(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
    $(`#view-${name}`).classList.add("active");
    if (name === "graph") loadGraph();
    if (name === "entities") loadEntities();
    if (name === "events") loadEvents();
    if (name === "sources") renderSources();
    if (name === "reports") loadCases();
}

function classify(value) {
    const query = value.trim();
    if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(query)) return "email";
    if (/^https?:\/\//i.test(query)) return "domain";
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(query) || /^[a-f0-9:]+:[a-f0-9:]+/i.test(query)) return "ip";
    if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(query)) return "threat";
    if (/^\+?[0-9][0-9\s().-]{6,}$/.test(query)) return "phone";
    if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(query)) return "domain";
    return "username";
}

function pretty(data) {
    return JSON.stringify(data, null, 2);
}

async function runScan(type, value, active = false) {
    const payloads = {
        email: { email: value },
        domain: { domain: value, active },
        ip: { ip: value, skip_portscan: !active },
        username: { username: value },
        social: { username: value },
        phone: { username: value },
        threat: { value },
    };
    const result = await api(`/${type}`, {
        method: "POST",
        body: JSON.stringify(payloads[type]),
    });
    $("#results-output").textContent = pretty(result);
    showView("investigate");
    await refreshMetrics();
    return result;
}

function initNavigation() {
    $all(".nav-item").forEach((item) => {
        item.addEventListener("click", () => showView(item.dataset.view));
    });
    $("#sidebar-toggle").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
    $("#clear-results").addEventListener("click", () => {
        $("#results-output").textContent = "No investigation results yet.";
    });
}

function initForms() {
    $all("[data-scan]").forEach((form) => {
        form.addEventListener("submit", async (event) => {
            event.preventDefault();
            const data = new FormData(form);
            const type = form.dataset.scan;
            try {
                $("#results-output").textContent = "Running...";
                await runScan(type, data.get("value"), data.get("active") === "on");
                showToast(`${type} scan completed`);
            } catch (error) {
                $("#results-output").textContent = error.message;
                showToast(error.message);
            }
        });
    });

    $("#global-search").addEventListener("submit", async (event) => {
        event.preventDefault();
        const query = $("#search-input").value.trim();
        if (!query) return;
        try {
            await runScan(classify(query), query, false);
        } catch (error) {
            showToast(error.message);
        }
    });

    $("#case-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        try {
            const result = await api("/investigations", {
                method: "POST",
                body: JSON.stringify({ title: data.get("title"), target: data.get("target") || null }),
            });
            $("#results-output").textContent = pretty(result);
            await loadCases();
            showToast("Case created");
        } catch (error) {
            showToast(error.message);
        }
    });

    $("#report-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        const data = new FormData(event.currentTarget);
        try {
            const result = await api("/reports", {
                method: "POST",
                body: JSON.stringify({ format: data.get("format") }),
            });
            $("#report-output").textContent = result.data.content;
            showToast("Brief generated");
        } catch (error) {
            showToast(error.message);
        }
    });
}

function initPalette() {
    const dialog = $("#command-palette");
    const input = $("#palette-input");
    const list = $("#palette-list");

    function render(filter = "") {
        list.replaceChildren();
        commands
            .filter(([label]) => label.toLowerCase().includes(filter.toLowerCase()))
            .forEach(([label, view]) => {
                const button = document.createElement("button");
                button.type = "button";
                button.className = "palette-command";
                button.textContent = label;
                button.addEventListener("click", () => {
                    dialog.close();
                    showView(view);
                    if (label.startsWith("Search")) $("#search-input").focus();
                });
                list.appendChild(button);
            });
    }

    $("#palette-open").addEventListener("click", () => {
        render();
        dialog.showModal();
        input.focus();
    });
    document.addEventListener("keydown", (event) => {
        if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
            event.preventDefault();
            render();
            dialog.showModal();
            input.focus();
        }
    });
    input.addEventListener("input", () => render(input.value));
    render();
}

function initMap() {
    if (!window.L) {
        $("#map").textContent = "Map library unavailable.";
        return;
    }
    state.map = L.map("map", { zoomControl: true }).setView([20, 0], 2);
    L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        maxZoom: 8,
        attribution: "OpenStreetMap",
    }).addTo(state.map);
}

function renderEvents(events = state.events) {
    const feed = $("#event-feed");
    const table = $("#events-table");
    feed.replaceChildren();
    table.replaceChildren();

    events.forEach((event) => {
        const card = document.createElement("article");
        card.className = "event-card";
        const title = document.createElement("strong");
        title.textContent = event.title;
        const meta = document.createElement("small");
        meta.textContent = `${event.category} | ${event.source} | ${event.confidence}`;
        card.append(title, meta);
        feed.appendChild(card);

        const row = document.createElement("tr");
        [event.title, event.category, event.source, event.confidence, event.status].forEach((value) => {
            const cell = document.createElement("td");
            cell.textContent = value || "";
            row.appendChild(cell);
        });
        table.appendChild(row);
    });

    $("#metric-events").textContent = events.length;
    $("#map-status").textContent = `${events.length} mapped records`;
    renderMarkers(events);
}

function renderMarkers(events) {
    if (!state.map) return;
    state.markers.forEach((marker) => marker.remove());
    state.markers = [];
    events.forEach((event) => {
        if (event.latitude === null || event.longitude === null || event.latitude === undefined) return;
        const marker = L.circleMarker([event.latitude, event.longitude], {
            radius: 8,
            color: "#55d98b",
            fillColor: "#55d98b",
            fillOpacity: 0.7,
        }).addTo(state.map);
        marker.bindPopup(`<strong>${escapeHtml(event.title)}</strong><br>${escapeHtml(event.source)}<br>${escapeHtml(event.confidence)}`);
        state.markers.push(marker);
    });
}

async function loadEvents() {
    const result = await api("/events");
    state.events = result.data;
    renderEvents();
}

function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, (char) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
    })[char]);
}

async function loadSources() {
    const result = await api("/sources");
    state.sources = result.data;
    $("#metric-sources").textContent = state.sources.length;
    renderSources();
}

function renderSources() {
    const filter = $("#source-filter").value;
    const table = $("#sources-table");
    table.replaceChildren();
    state.sources
        .filter((source) => filter === "all" || source.status === filter)
        .forEach((source) => {
            const row = document.createElement("tr");
            const values = [
                source.name,
                source.type,
                source.requires_api_key ? "Yes" : "No",
                source.requires_payment ? "Yes" : "No",
                source.status,
            ];
            values.forEach((value, index) => {
                const cell = document.createElement("td");
                if (index === 4) {
                    const badge = document.createElement("span");
                    badge.className = `status ${source.status}`;
                    badge.textContent = value;
                    cell.appendChild(badge);
                } else {
                    cell.textContent = value;
                }
                row.appendChild(cell);
            });
            const enabled = document.createElement("td");
            const toggle = document.createElement("input");
            toggle.type = "checkbox";
            toggle.checked = source.enabled;
            toggle.addEventListener("change", async () => {
                await api(`/sources/${encodeURIComponent(source.name)}`, {
                    method: "PATCH",
                    body: JSON.stringify({ enabled: toggle.checked }),
                });
                await loadSources();
            });
            enabled.appendChild(toggle);
            row.appendChild(enabled);
            table.appendChild(row);
        });
}

async function loadEntities() {
    const result = await api("/entities");
    const entities = result.data;
    $("#metric-entities").textContent = entities.length;
    const table = $("#entities-table");
    table.replaceChildren();
    entities.forEach((entity) => {
        const row = document.createElement("tr");
        [entity.type, entity.value, entity.confidence, entity.sources.join(", ")].forEach((value) => {
            const cell = document.createElement("td");
            cell.textContent = value;
            row.appendChild(cell);
        });
        table.appendChild(row);
    });
}

async function loadEvidenceCount() {
    const result = await api("/evidence");
    $("#metric-evidence").textContent = result.data.length;
}

async function loadGraph() {
    const result = await api("/graph");
    if (!window.cytoscape) {
        $("#graph-canvas").textContent = pretty(result.data);
        return;
    }
    const nodes = result.data.nodes.map((node) => ({
        data: { id: node.id, label: `${node.type}: ${node.value}` },
    }));
    const edges = result.data.edges.map((edge) => ({
        data: { id: edge.id, source: edge.source, target: edge.target, label: edge.relationship },
    }));
    state.graph = cytoscape({
        container: $("#graph-canvas"),
        elements: [...nodes, ...edges],
        style: [
            { selector: "node", style: { label: "data(label)", "background-color": "#55d98b", color: "#f2f0e8", "font-size": 10 } },
            { selector: "edge", style: { label: "data(label)", width: 3, "line-color": "#67d5d8", "target-arrow-color": "#67d5d8", "target-arrow-shape": "triangle", color: "#a6a394", "font-size": 9, "curve-style": "bezier" } },
            { selector: "edge:selected", style: { width: 5, "line-color": "#f6c23e", "target-arrow-color": "#f6c23e" } },
        ],
        layout: { name: "cose", animate: false },
    });

    state.graph.on("tap", "edge", async (evt) => {
        const edge = evt.target;
        const relId = edge.id();
        await showRelationshipExplain(relId);
    });

    const closeBtn = $("#close-explain");
    if (closeBtn) {
        closeBtn.onclick = () => {
            const drawer = $("#explain-drawer");
            const wrapper = $("#graph-wrapper");
            if (drawer) drawer.style.display = "none";
            if (wrapper) wrapper.classList.add("single-pane");
        };
    }
}

async function showRelationshipExplain(relId) {
    try {
        const res = await api(`/relationships/${encodeURIComponent(relId)}/explain`);
        const data = res.data;
        const drawer = $("#explain-drawer");
        const wrapper = $("#graph-wrapper");
        const content = $("#explain-content");

        if (!drawer || !content) return;

        wrapper.classList.remove("single-pane");
        drawer.style.display = "flex";
        content.replaceChildren();

        // Title and relation
        const header = document.createElement("div");
        header.innerHTML = `<strong>${data.relationship}</strong><br><small style="color:var(--muted)">${data.source_entity} → ${data.target_entity}</small>`;
        content.appendChild(header);

        // One-line human-readable reason
        const reasonBox = document.createElement("div");
        const confClass = (data.computed_confidence || "low").toLowerCase();
        reasonBox.className = `explain-reason reason-${confClass.includes("high") ? "high" : confClass.includes("medium") ? "medium" : confClass.includes("conflict") ? "conflict" : "low"}`;
        reasonBox.textContent = data.reason;
        content.appendChild(reasonBox);

        // Contradictions alert
        if (data.contradictions && data.contradictions.length > 0) {
            const conflictAlert = document.createElement("div");
            conflictAlert.className = "explain-reason reason-conflict";
            conflictAlert.innerHTML = `<strong>⚠️ ${data.contradictions.length} Contradiction(s) Detected</strong>`;
            data.contradictions.forEach((c) => {
                const item = document.createElement("div");
                item.style.marginTop = "6px";
                item.innerHTML = `<small><b>${c.attribute}</b>: "${c.claim_a.value}" (${c.claim_a.source}) vs "${c.claim_b.value}" (${c.claim_b.source})</small>`;
                conflictAlert.appendChild(item);
            });
            content.appendChild(conflictAlert);
        }

        // Evidence chain section
        const chainHeader = document.createElement("h4");
        chainHeader.style.margin = "8px 0 4px 0";
        chainHeader.textContent = `Contributing Evidence (${data.evidence_count})`;
        content.appendChild(chainHeader);

        data.evidence_chain.forEach((ev) => {
            const card = document.createElement("article");
            card.className = "explain-card";

            const top = document.createElement("div");
            top.style.display = "flex";
            top.style.justifyContent = "space-between";
            top.style.alignItems = "center";
            top.innerHTML = `<strong>${ev.source}</strong> <span class="status active">${ev.confidence}</span>`;

            const meta = document.createElement("small");
            meta.style.color = "var(--muted)";
            meta.textContent = `${ev.collector} | ${ev.observed_at}`;

            const snippet = document.createElement("pre");
            snippet.style.margin = "4px 0 0 0";
            snippet.style.padding = "6px";
            snippet.style.background = "#070806";
            snippet.style.fontSize = "0.75rem";
            snippet.style.maxHeight = "120px";
            snippet.style.overflow = "auto";
            snippet.textContent = ev.summary_snippet || JSON.stringify(ev.raw_result, null, 2);

            card.append(top, meta, snippet);
            content.appendChild(card);
        });
    } catch (err) {
        showToast(`Failed to explain relationship: ${err.message}`);
    }
}

async function loadCases() {
    const result = await api("/investigations");
    const list = $("#cases-list");
    list.replaceChildren();
    if (!result.data.length) {
        list.textContent = "No cases yet.";
        return;
    }
    result.data.forEach((item) => {
        const row = document.createElement("div");
        row.className = "event-card";
        const title = document.createElement("strong");
        title.textContent = item.title;
        const meta = document.createElement("small");
        meta.textContent = `${item.id} | ${item.status}`;
        row.append(title, meta);
        list.appendChild(row);
    });
}

async function refreshMetrics() {
    await Promise.all([loadEntities(), loadEvidenceCount(), loadSources(), loadEvents()]);
}

function initFilters() {
    $("#event-filter").addEventListener("change", (event) => {
        const value = event.target.value;
        renderEvents(value === "all" ? state.events : state.events.filter((item) => item.category === value));
    });
    $("#source-filter").addEventListener("change", renderSources);
    $("#refresh-events").addEventListener("click", loadEvents);
    $("#load-correlations").addEventListener("click", async () => {
        const result = await api("/events/correlated");
        $("#correlation-output").textContent = pretty(result);
    });
}

async function boot() {
    initNavigation();
    initForms();
    initPalette();
    initFilters();
    initMap();
    await refreshMetrics();
    await loadCases();
    if (window.location.pathname === "/settings/sources") {
        showView("sources");
    }
}

boot().catch((error) => showToast(error.message));
