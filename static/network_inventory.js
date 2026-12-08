(() => {
    "use strict";

    const form = document.getElementById("scan-form");
    const submit = document.getElementById("scan-submit");
    const progress = document.getElementById("scan-progress");
    const rows = document.getElementById("inventory-rows");
    const empty = document.getElementById("inventory-empty");
    const scanMode = document.getElementById("scan-mode");
    const scannerRanges = document.getElementById("scanner-ranges");
    const rangeForm = document.getElementById("range-form");
    const rangeRows = document.getElementById("range-rows");
    let ranges = [];
    let selectedIds = new Set();
    let liveScansEnabled = false;
    let maxTargets = 4096;
    let maxConcurrency = 8;
    let busy = false;
    let editingId = null;

    document.querySelectorAll("[data-view]").forEach(button => {
        button.addEventListener("click", () => {
            document.querySelectorAll("[data-view]").forEach(tab => {
                const active = tab === button;
                tab.classList.toggle("active", active);
                tab.setAttribute("aria-selected", String(active));
            });
            document.querySelectorAll("[data-panel]").forEach(panel => {
                panel.hidden = panel.dataset.panel !== button.dataset.view;
            });
        });
    });

    function ipv4Number(value) {
        const parts = value.split(".");
        if (parts.length !== 4 || parts.some(part => !/^\d{1,3}$/.test(part) || Number(part) > 255)) return null;
        return parts.reduce((total, part) => total * 256 + Number(part), 0);
    }

    function intervalFor(range) {
        const start = ipv4Number(range.start_ip_address);
        const end = ipv4Number(range.end_ip_address);
        return start === null || end === null || end < start ? null : [start, end];
    }

    function targetCount(selectedRanges) {
        const intervals = selectedRanges.map(intervalFor).filter(Boolean).sort((left, right) => left[0] - right[0]);
        let total = 0;
        let start = null;
        let end = null;
        for (const interval of intervals) {
            if (start === null) {
                [start, end] = interval;
            } else if (interval[0] <= end + 1) {
                end = Math.max(end, interval[1]);
            } else {
                total += end - start + 1;
                [start, end] = interval;
            }
        }
        return start === null ? 0 : total + end - start + 1;
    }

    function activeRanges() {
        return ranges.filter(range => range.is_active);
    }

    function selectedRanges() {
        if (scanMode.value === "ALL_ACTIVE") return activeRanges();
        return activeRanges().filter(range => selectedIds.has(range.id));
    }

    function updateScanControls() {
        const mode = scanMode.value;
        const selection = selectedRanges();
        const count = targetCount(selection);
        const validSelection = mode === "ALL_ACTIVE" ? selection.length > 0 :
            mode === "SINGLE" ? selection.length === 1 : selection.length >= 2;
        document.getElementById("target-count").textContent = `${count.toLocaleString()} unique target${count === 1 ? "" : "s"}`;
        document.getElementById("selected-range-count").textContent = mode === "ALL_ACTIVE" ?
            `${selection.length} active ranges` : `${selection.length} selected`;
        submit.disabled = busy || !liveScansEnabled || !validSelection || count > maxTargets;
        const config = document.getElementById("scan-config");
        config.textContent = `Live scanning ${liveScansEnabled ? "enabled" : "disabled"}. Limit ${maxTargets.toLocaleString()} unique targets with at most ${maxConcurrency} concurrent probes.`;
    }

    function renderScannerRanges() {
        scannerRanges.replaceChildren();
        const active = activeRanges();
        if (!active.length) {
            const note = document.createElement("div");
            note.className = "range-select-empty";
            note.textContent = "No active ranges. Add a range in IP Range Management.";
            scannerRanges.appendChild(note);
            updateScanControls();
            return;
        }
        for (const range of active) {
            const row = document.createElement("label");
            row.className = "range-select-row";
            const checkbox = document.createElement("input");
            checkbox.type = "checkbox";
            checkbox.checked = scanMode.value === "ALL_ACTIVE" || selectedIds.has(range.id);
            checkbox.disabled = scanMode.value === "ALL_ACTIVE";
            checkbox.setAttribute("aria-label", `Select ${range.network_name}`);
            checkbox.addEventListener("change", () => {
                if (checkbox.checked) {
                    if (scanMode.value === "SINGLE") selectedIds.clear();
                    selectedIds.add(range.id);
                } else {
                    selectedIds.delete(range.id);
                }
                renderScannerRanges();
            });
            const name = document.createElement("span");
            name.className = "range-select-name";
            name.textContent = range.network_name;
            const interval = document.createElement("span");
            interval.className = "range-select-interval";
            interval.textContent = `${range.start_ip_address} – ${range.end_ip_address}`;
            const count = document.createElement("span");
            count.className = "range-select-count";
            const intervalValue = intervalFor(range);
            count.textContent = intervalValue ? `${(intervalValue[1] - intervalValue[0] + 1).toLocaleString()} addresses` : "Invalid range";
            row.append(checkbox, name, interval, count);
            scannerRanges.appendChild(row);
        }
        updateScanControls();
    }

    function renderRangeManagement() {
        rangeRows.replaceChildren();
        document.getElementById("range-total").textContent = String(ranges.length);
        document.getElementById("range-empty").hidden = ranges.length > 0;
        for (const range of ranges) {
            const row = document.createElement("tr");
            if (!range.is_active) row.className = "inactive-row";
            const interval = intervalFor(range);
            const cells = [
                range.network_name,
                `${range.start_ip_address} – ${range.end_ip_address}`,
                range.subnet_prefix == null ? "—" : `/${range.subnet_prefix}`,
                interval ? (interval[1] - interval[0] + 1).toLocaleString() : "Invalid",
                range.is_active ? "Active" : "Inactive",
            ];
            for (const text of cells) {
                const cell = document.createElement("td");
                cell.textContent = text;
                row.appendChild(cell);
            }
            const actions = document.createElement("td");
            const edit = document.createElement("button");
            edit.className = "row-action";
            edit.type = "button";
            edit.textContent = "Edit";
            edit.addEventListener("click", () => editRange(range));
            actions.appendChild(edit);
            if (range.is_active) {
                const deactivate = document.createElement("button");
                deactivate.className = "row-action";
                deactivate.type = "button";
                deactivate.textContent = "Deactivate";
                deactivate.addEventListener("click", () => deactivateRange(range));
                actions.appendChild(deactivate);
            }
            row.appendChild(actions);
            rangeRows.appendChild(row);
        }
    }

    async function loadRanges() {
        try {
            const response = await fetch("/api/ranges?include_inactive=true", {cache: "no-store"});
            const data = await response.json();
            if (!response.ok) throw new Error(data.detail || "Range list is unavailable.");
            ranges = data.ranges || [];
            selectedIds = new Set([...selectedIds].filter(id => ranges.some(range => range.id === id && range.is_active)));
            renderScannerRanges();
            renderRangeManagement();
            document.getElementById("range-message").textContent = "";
        } catch (error) {
            scannerRanges.textContent = error.message || "Range list is unavailable.";
            document.getElementById("range-message").textContent = error.message || "Range list is unavailable.";
            updateScanControls();
        }
    }

    function editRange(range) {
        editingId = range.id;
        document.getElementById("range-id").value = String(range.id);
        document.getElementById("range-name").value = range.network_name;
        document.getElementById("range-start").value = range.start_ip_address;
        document.getElementById("range-end").value = range.end_ip_address;
        document.getElementById("range-prefix").value = range.subnet_prefix == null ? "" : String(range.subnet_prefix);
        document.getElementById("range-description").value = range.description || "";
        document.getElementById("range-order").value = String(range.display_order || 0);
        document.getElementById("range-active").checked = range.is_active;
        document.getElementById("range-save").textContent = "Update range";
        document.getElementById("range-name").focus();
    }

    rangeForm.addEventListener("reset", () => {
        editingId = null;
        document.getElementById("range-save").textContent = "Save range";
        document.getElementById("range-message").textContent = "";
    });

    rangeForm.addEventListener("submit", async event => {
        event.preventDefault();
        const prefix = document.getElementById("range-prefix").value;
        const payload = {
            network_name: document.getElementById("range-name").value,
            start_ip_address: document.getElementById("range-start").value,
            end_ip_address: document.getElementById("range-end").value,
            subnet_prefix: prefix === "" ? null : Number(prefix),
            description: document.getElementById("range-description").value || null,
            is_active: document.getElementById("range-active").checked,
            display_order: Number(document.getElementById("range-order").value || 0),
        };
        const endpoint = editingId == null ? "/api/ranges" : `/api/ranges/${editingId}`;
        const method = editingId == null ? "POST" : "PUT";
        try {
            const response = await fetch(endpoint, {
                method,
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify(payload),
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.detail || "Range could not be saved.");
            rangeForm.reset();
            document.getElementById("range-message").textContent = "Range saved.";
            await loadRanges();
        } catch (error) {
            document.getElementById("range-message").textContent = error.message || "Range could not be saved.";
        }
    });

    async function deactivateRange(range) {
        if (!window.confirm(`Deactivate ${range.network_name}? Historical scan snapshots will remain available.`)) return;
        try {
            const response = await fetch(`/api/ranges/${range.id}/deactivate`, {method: "POST"});
            const data = await response.json();
            if (!response.ok) throw new Error(data.detail || "Range could not be deactivated.");
            selectedIds.delete(range.id);
            document.getElementById("range-message").textContent = "Range deactivated.";
            await loadRanges();
        } catch (error) {
            document.getElementById("range-message").textContent = error.message || "Range could not be deactivated.";
        }
    }

    function renderRangeProgress(rangeProgress) {
        const container = document.getElementById("range-progress");
        container.replaceChildren();
        for (const range of rangeProgress || []) {
            const row = document.createElement("div");
            row.className = "range-progress-row";
            const name = document.createElement("span");
            name.textContent = range.network_name;
            const bar = document.createElement("progress");
            bar.max = Math.max(1, range.target_count || 1);
            bar.value = range.probed_count || 0;
            const count = document.createElement("span");
            count.textContent = `${range.probed_count || 0} / ${range.target_count || 0} | ${range.status}`;
            row.append(name, bar, count);
            container.appendChild(row);
        }
    }

    async function readProgress() {
        try {
            const response = await fetch("/api/discovery/progress", {cache: "no-store"});
            if (!response.ok) return;
            const data = await response.json();
            const status = String(data.status || "idle").toUpperCase();
            progress.hidden = status === "IDLE";
            document.getElementById("progress-phase").textContent = status === "RUNNING" ? "Discovery running" : `Discovery ${status.toLowerCase()}`;
            document.getElementById("progress-count").textContent = `${data.completed_targets || 0} / ${data.total_targets || 0}`;
            document.getElementById("progress-bar").max = Math.max(1, data.total_targets || 1);
            document.getElementById("progress-bar").value = data.completed_targets || 0;
            document.getElementById("progress-current").textContent = data.session_id ? `Session ${data.session_id}` : "No active session";
            document.getElementById("progress-reachable").textContent = `${data.discovered_count || 0} discovered`;
            renderRangeProgress(data.ranges);
        } catch (_) {
            document.getElementById("scan-message").textContent = "Progress is temporarily unavailable.";
        }
    }

    function renderObservations(observations) {
        rows.replaceChildren();
        for (const observation of observations) {
            const row = document.createElement("tr");
            const values = [
                observation.ip_address,
                observation.reachability_status,
                observation.ping_response_ms == null ? "Unknown" : `${observation.ping_response_ms} ms`,
                observation.mac_address || "Unknown",
                observation.hostname || "Unknown",
                observation.oui_manufacturer || "Unknown",
                observation.classification,
            ];
            for (const value of values) {
                const cell = document.createElement("td");
                cell.textContent = value;
                row.appendChild(cell);
            }
            rows.appendChild(row);
        }
        document.getElementById("result-count").textContent = String(observations.length);
        empty.hidden = observations.length > 0;
    }

    async function pollProgress() {
        while (busy) {
            await readProgress();
            await new Promise(resolve => setTimeout(resolve, 750));
        }
    }

    form.addEventListener("submit", async event => {
        event.preventDefault();
        const mode = scanMode.value;
        const rangeIds = mode === "ALL_ACTIVE" ? [] : [...selectedIds];
        if (submit.disabled) return;
        busy = true;
        updateScanControls();
        document.getElementById("scan-message").textContent = "Discovery is running. No-response results do not indicate that an address is unused.";
        void pollProgress();
        try {
            const response = await fetch("/api/discovery/scan", {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({selection_mode: mode, range_ids: rangeIds}),
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.detail || "Discovery request failed.");
            renderObservations(data.observations || []);
            document.getElementById("scan-message").textContent = data.progress.status === "PARTIAL" ?
                "Discovery partially completed. Review range errors; unreachable addresses remain unclassified." :
                "Discovery complete. Unreachable addresses remain unclassified.";
        } catch (error) {
            document.getElementById("scan-message").textContent = error.message || "Discovery failed.";
        } finally {
            busy = false;
            updateScanControls();
            await readProgress();
        }
    });

    scanMode.addEventListener("change", () => {
        if (scanMode.value === "SINGLE" && selectedIds.size > 1) selectedIds = new Set([...selectedIds].slice(0, 1));
        renderScannerRanges();
    });
    document.getElementById("refresh-ranges").addEventListener("click", loadRanges);
    document.getElementById("range-clear").addEventListener("click", () => rangeForm.reset());

    fetch("/api/discovery/config", {cache: "no-store"})
        .then(response => response.json())
        .then(data => {
            liveScansEnabled = data.live_scans_enabled === true;
            maxTargets = data.max_targets || maxTargets;
            maxConcurrency = data.max_concurrency || maxConcurrency;
            updateScanControls();
        })
        .catch(() => {
            document.getElementById("scan-config").textContent = "Scan configuration is unavailable; discovery remains disabled.";
            updateScanControls();
        });

    void loadRanges();
    void readProgress();

    fetch("/api/oui", {cache: "no-store"})
        .then(response => response.json())
        .then(data => {
            const loaded = (data.registries || []).filter(item => item.load_success).length;
            document.getElementById("oui-status").textContent = `${loaded} / 3 IEEE registries loaded`;
        })
        .catch(() => {
            document.getElementById("oui-status").textContent = "IEEE reference status unavailable";
        });
})();