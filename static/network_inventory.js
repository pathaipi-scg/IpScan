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
    let activeView = "scanner";
    let activeObservation = null;
    let windowsCollectionEnabled = false;
    const inventoryView = window.IpScanInventoryView;
    const inventoryViews = {
        scanner: {
            head: "scanner-head", body: "inventory-rows", count: "scanner-result-count",
            empty: "scanner-empty", message: "scanner-message", search: "scanner-search",
            columns: [
                ["ip_address", "IP address"], ["mac_address", "MAC address"], ["hostname", "Hostname"],
                ["manufacturer", "Manufacturer"], ["reachability", "Reachability"],
                ["response_time_ms", "Response time"], ["classification", "Classification"],
                ["observed_at", "Scan time"], ["associated_ip_ranges", "Associated IP ranges"],
            ],
            filters: ["scanner-reachability", "scanner-classification"],
        },
        computers: {
            head: "computers-head", body: "computers-rows", count: "computers-result-count",
            empty: "computers-empty", message: "computers-message", search: "computers-search",
            columns: [
                ["ip_address", "IP address"], ["mac_address", "MAC address"], ["hostname", "Discovery hostname"],
                ["latest_successful_collection.computer_name", "Verified computer name"],
                ["latest_successful_collection.windows_product_name", "Windows OS"],
                ["latest_successful_collection.edition", "Edition"],
                ["latest_successful_collection.release_version", "Version"],
                ["latest_successful_collection.build_number", "Build"],
                ["latest_successful_collection.architecture", "Architecture"],
                ["latest_successful_collection.client_server_classification", "Client / server"],
                ["latest_collection_attempt.completed_at", "Last attempt"],
                ["latest_collection_attempt.status", "Collection status"],
            ],
            filters: ["computers-reachability", "computers-collection-status"],
        },
        "other-devices": {
            head: "other-head", body: "other-rows", count: "other-result-count",
            empty: "other-empty", message: "other-message", search: "other-search",
            columns: [
                ["ip_address", "IP address"], ["mac_address", "MAC address"], ["hostname", "Hostname"],
                ["manufacturer", "Manufacturer"], ["device_type", "Device type"],
                ["classification", "Classification"], ["reachability", "Reachability"],
                ["response_time_ms", "Response time"], ["observed_at", "Last seen"],
                ["associated_ip_ranges", "Associated IP ranges"],
            ],
            filters: ["other-classification", "other-reachability"],
        },
    };
    const inventoryState = Object.fromEntries(Object.keys(inventoryViews).map(view => [view, {
        records: [], loaded: false, sortKey: "ip_address", sortDirection: "asc",
    }]));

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
            activeView = button.dataset.view;
            if (inventoryViews[activeView] && !inventoryState[activeView].loaded) {
                void loadInventory(activeView);
            }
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
            if (!response.ok) return false;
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
            return status === "RUNNING";
        } catch (_) {
            document.getElementById("scan-message").textContent = "Progress is temporarily unavailable.";
            return false;
        }
    }

    function valueAt(record, path) {
        return path.split(".").reduce((value, part) => value == null ? null : value[part], record);
    }

    function displayValue(record, key) {
        const value = valueAt(record, key);
        if (key === "associated_ip_ranges") return value?.length ? value.join(", ") : "Unknown";
        if (key === "response_time_ms") return value == null ? "Unknown" : `${Number(value).toLocaleString(undefined, {maximumFractionDigits: 3})} ms`;
        if (key === "latest_collection_attempt.status" && value == null) return "NOT_COLLECTED";
        if (key.startsWith("latest_successful_collection.") && record.latest_successful_collection == null) return "Not Collected";
        return value == null || value === "" ? "Unknown" : String(value);
    }

    function renderInventoryHeaders(view) {
        const definition = inventoryViews[view];
        const state = inventoryState[view];
        const head = document.getElementById(definition.head);
        head.replaceChildren();
        for (const [key, label] of definition.columns) {
            const cell = document.createElement("th");
            const button = document.createElement("button");
            button.className = "table-sort";
            button.type = "button";
            button.dataset.sortView = view;
            button.dataset.sortKey = key;
            button.textContent = `${label}${state.sortKey === key ? state.sortDirection === "asc" ? " ↑" : " ↓" : ""}`;
            button.addEventListener("click", () => {
                if (state.sortKey === key) state.sortDirection = state.sortDirection === "asc" ? "desc" : "asc";
                else {
                    state.sortKey = key;
                    state.sortDirection = "asc";
                }
                renderInventoryHeaders(view);
                renderInventory(view);
            });
            cell.appendChild(button);
            head.appendChild(cell);
        }
        const detailsHeader = document.createElement("th");
        detailsHeader.textContent = "Details";
        head.appendChild(detailsHeader);
    }

    function renderInventory(view) {
        const definition = inventoryViews[view];
        const state = inventoryState[view];
        const body = document.getElementById(definition.body);
        const search = document.getElementById(definition.search).value;
        const filters = Object.fromEntries(definition.filters.map(id => {
            const control = document.getElementById(id);
            return [control.dataset.filterKey, control.value];
        }));
        const filtered = inventoryView.filterAndSort(state.records, {
            query: search,
            filters,
            sortKey: state.sortKey,
            sortDirection: state.sortDirection,
        });
        body.replaceChildren();
        for (const record of filtered) {
            const row = document.createElement("tr");
            for (const [key] of definition.columns) {
                const cell = document.createElement("td");
                const value = displayValue(record, key);
                if (key === "classification") {
                    const badge = document.createElement("span");
                    badge.className = `classification-badge classification-${String(record.classification).toLowerCase()}`;
                    badge.textContent = value;
                    cell.appendChild(badge);
                } else if (key.endsWith(".status") || key === "reachability") {
                    const badge = document.createElement("span");
                    badge.className = "status-value";
                    badge.textContent = value;
                    cell.appendChild(badge);
                } else {
                    cell.textContent = value;
                }
                row.appendChild(cell);
            }
            const actionCell = document.createElement("td");
            const detailsButton = document.createElement("button");
            detailsButton.className = "row-action";
            detailsButton.type = "button";
            detailsButton.textContent = "Details";
            detailsButton.addEventListener("click", () => void openObservationDetails(record.observation_id));
            actionCell.appendChild(detailsButton);
            row.appendChild(actionCell);
            body.appendChild(row);
        }
        document.getElementById(definition.count).textContent = String(filtered.length);
        const emptyState = document.getElementById(definition.empty);
        emptyState.hidden = filtered.length > 0;
        const emptyTitle = emptyState.querySelector("strong");
        if (state.records.length && !filtered.length) emptyTitle.textContent = "No observations match these filters";
        else if (view === "scanner") emptyTitle.textContent = "No observations in IpScan";
        else if (view === "computers") emptyTitle.textContent = "No COMPUTER observations";
        else emptyTitle.textContent = "No other-device observations";
    }

    async function loadInventory(view, {refresh = false, sessionId = null} = {}) {
        const state = inventoryState[view];
        if (!state || (state.loaded && !refresh && sessionId == null)) return;
        const message = document.getElementById(inventoryViews[view].message);
        message.textContent = "Loading database observations…";
        const query = view === "scanner" && sessionId != null ? `?session_id=${encodeURIComponent(sessionId)}` : "";
        try {
            const response = await fetch(`/api/inventory/${view}${query}`, {cache: "no-store"});
            const data = await response.json();
            if (!response.ok) throw new Error(data.detail || "Inventory is unavailable.");
            state.records = data.observations || [];
            state.loaded = true;
            renderInventory(view);
            if (view === "scanner") {
                const session = data.session;
                message.textContent = session ? `Database results for scan session ${session.session_id}.` : "No scan sessions are stored in IpScan.";
            } else message.textContent = "Results loaded from IpScan observations.";
        } catch (error) {
            state.loaded = false;
            message.textContent = error.message || "Inventory is unavailable.";
        }
    }

    function renderObservations() {
        renderInventory("scanner");
    }

    function detailValue(value, uncollected = false) {
        if (value == null || value === "") return uncollected ? "Not Collected" : "Unknown";
        if (typeof value === "object") return JSON.stringify(value);
        return String(value);
    }

    function appendDetailGroup(container, title, values) {
        const section = document.createElement("section");
        section.className = "detail-group";
        const heading = document.createElement("h3");
        heading.textContent = title;
        const grid = document.createElement("dl");
        grid.className = "detail-grid";
        for (const [label, value, uncollected] of values) {
            const wrapper = document.createElement("div");
            const term = document.createElement("dt");
            term.textContent = label;
            const description = document.createElement("dd");
            description.textContent = detailValue(value, uncollected);
            wrapper.append(term, description);
            grid.appendChild(wrapper);
        }
        section.append(heading, grid);
        container.appendChild(section);
    }

    function appendClassificationHistory(container, history) {
        const section = document.createElement("section");
        section.className = "detail-group";
        const heading = document.createElement("h3");
        heading.textContent = "Classification evidence history";
        section.appendChild(heading);
        if (!history.length) {
            const emptyHistory = document.createElement("p");
            emptyHistory.className = "scope-note";
            emptyHistory.textContent = "No classification evidence is stored for this observation.";
            section.appendChild(emptyHistory);
        } else {
            const list = document.createElement("ol");
            list.className = "evidence-history";
            for (const item of history) {
                const entry = document.createElement("li");
                const line = document.createElement("strong");
                line.textContent = `${item.classification} · ${item.source} / ${item.method}`;
                const timestamp = document.createElement("time");
                timestamp.textContent = item.evidenced_at || "Time unknown";
                const reason = document.createElement("p");
                reason.textContent = item.detail || "No evidence detail recorded.";
                entry.append(line, timestamp, reason);
                list.appendChild(entry);
            }
            section.appendChild(list);
        }
        container.appendChild(section);
    }

    function appendInterfaces(container, details) {
        const section = document.createElement("section");
        section.className = "detail-group";
        const heading = document.createElement("h3");
        heading.textContent = "Network interfaces";
        const note = document.createElement("p");
        note.className = "scope-note";
        note.textContent = details.interface_scope || "Observation-level interface information.";
        section.append(heading, note);
        const interfaces = details.interfaces || [];
        if (!interfaces.length) {
            const emptyInterfaces = document.createElement("p");
            emptyInterfaces.className = "scope-note";
            emptyInterfaces.textContent = "No interface observations are stored for this observation.";
            section.appendChild(emptyInterfaces);
        } else {
            const table = document.createElement("table");
            table.className = "detail-interface-table";
            const head = document.createElement("tr");
            for (const label of ["Adapter", "Description", "IPv4", "IPv6", "MAC", "Status", "Observed"]) {
                const cell = document.createElement("th");
                cell.textContent = label;
                head.appendChild(cell);
            }
            const thead = document.createElement("thead");
            thead.appendChild(head);
            const tbody = document.createElement("tbody");
            for (const item of interfaces) {
                const row = document.createElement("tr");
                for (const value of [item.adapter_name, item.description, item.ipv4_address,
                    (item.ipv6_addresses || []).join(", "), item.mac_address, item.status, item.observed_at]) {
                    const cell = document.createElement("td");
                    cell.textContent = detailValue(value);
                    row.appendChild(cell);
                }
                tbody.appendChild(row);
            }
            table.append(thead, tbody);
            section.appendChild(table);
        }
        container.appendChild(section);
    }

    function renderObservationDetails(details) {
        const content = document.getElementById("details-content");
        content.replaceChildren();
        document.getElementById("details-title").textContent = `${details.ip_address} · Observation ${details.observation_id}`;
        appendDetailGroup(content, "Discovery observation", [
            ["Classification", details.classification], ["Observation ID", details.observation_id],
            ["Scan session ID", details.scan_session_id], ["IP address", details.ip_address],
            ["MAC address", details.mac_address], ["Discovery hostname", details.hostname],
            ["Manufacturer", details.manufacturer], ["Device type", details.device_type],
            ["Reachability", details.reachability], ["Response time", details.response_time_ms == null ? null : `${details.response_time_ms} ms`],
            ["Observed at", details.observed_at], ["Associated IP ranges", (details.associated_ip_ranges || []).join(", ")],
        ]);
        appendClassificationHistory(content, details.classification_history || []);
        const computer = details.classification === "COMPUTER";
        const collectionPanel = document.getElementById("windows-collection-panel");
        collectionPanel.hidden = !computer;
        document.getElementById("classification-value").value = details.classification;
        document.getElementById("classification-detail").value = "";
        document.getElementById("classification-confirmed").checked = false;
        document.getElementById("classification-message").textContent = "";
        if (computer) {
            const latest = details.latest_collection_attempt;
            const successful = details.latest_successful_collection;
            appendDetailGroup(content, "Latest collection attempt", [
                ["Status", latest?.status || "Not Collected"], ["Completed", latest?.completed_at, !latest],
                ["Attempt ID", latest?.attempt_id, !latest], ["Verified computer name", latest?.computer_name, !latest],
            ]);
            appendDetailGroup(content, "Latest successful Windows details", [
                ["Computer name", successful?.computer_name, !successful],
                ["Windows OS name", successful?.windows_product_name, !successful],
                ["Edition", successful?.edition, !successful], ["Version", successful?.release_version, !successful],
                ["Build", successful?.build_number, !successful], ["Architecture", successful?.architecture, !successful],
                ["Client / server", successful?.client_server_classification, !successful],
                ["Manufacturer", successful?.manufacturer, !successful], ["Model", successful?.model, !successful],
                ["Serial number", successful?.serial_number, !successful], ["CPU", successful?.cpu, !successful],
                ["RAM", successful?.ram_bytes == null ? null : `${(successful.ram_bytes / (1024 ** 3)).toFixed(1)} GiB`, !successful],
                ["BIOS", successful?.bios, !successful], ["Domain / workgroup", successful?.domain_or_workgroup, !successful],
                ["Installation date", successful?.installation_date, !successful], ["Last boot", successful?.last_boot_time, !successful],
                ["Last successful collection", successful?.completed_at, !successful],
            ]);
            const history = document.createElement("section");
            history.className = "detail-group";
            const historyHeading = document.createElement("h3");
            historyHeading.textContent = "Collection history";
            history.appendChild(historyHeading);
            const attempts = details.collection_history || [];
            const historyText = document.createElement("p");
            historyText.className = "scope-note";
            historyText.textContent = attempts.length
                ? attempts.map(item => `${item.attempt_id}: ${item.status} (${item.completed_at || "time unknown"})`).join(" · ")
                : "No Windows collection attempts are stored for this observation.";
            history.appendChild(historyText);
            content.appendChild(history);
            appendInterfaces(content, details);
            updateWindowsCollectionControl(details);
        }
        activeObservation = details;
    }

    async function openObservationDetails(observationId, keepOpen = false) {
        try {
            const response = await fetch(`/api/observations/${observationId}`, {cache: "no-store"});
            const details = await response.json();
            if (!response.ok) throw new Error(details.detail || "Observation details are unavailable.");
            renderObservationDetails(details);
            const dialog = document.getElementById("observation-details");
            if (!keepOpen && !dialog.open) dialog.showModal();
        } catch (error) {
            document.getElementById("scanner-message").textContent = error.message || "Observation details are unavailable.";
        }
    }

    function updateWindowsCollectionControl(details) {
        const button = document.getElementById("windows-collect");
        const evidence = details.classification_evidence;
        const eligibleEvidence = evidence && evidence.source === "IpScan.OperatorReview" && evidence.method === "manual_verification";
        button.disabled = !windowsCollectionEnabled || !eligibleEvidence;
        document.getElementById("windows-collection-config").textContent = windowsCollectionEnabled
            ? eligibleEvidence ? "Enabled by server configuration; the server rechecks current COMPUTER evidence before any attempt." : "This observation lacks current approved COMPUTER evidence."
            : "Remote Windows collection is disabled by server configuration.";
        document.getElementById("windows-collection-message").textContent = "";
    }

    async function loadWindowsCollectionConfig() {
        const button = document.getElementById("windows-collect");
        try {
            const response = await fetch("/api/windows-collection/config", {cache: "no-store"});
            const data = await response.json();
            if (!response.ok) throw new Error("Unavailable");
            windowsCollectionEnabled = data.enabled === true;
            if (activeObservation?.classification === "COMPUTER") updateWindowsCollectionControl(activeObservation);
        } catch (_) {
            windowsCollectionEnabled = false;
            button.disabled = true;
            document.getElementById("windows-collection-config").textContent = "Collection configuration is unavailable; collection remains disabled.";
        }
    }

    async function submitOperatorClassification(event) {
        event.preventDefault();
        if (!activeObservation) return;
        const message = document.getElementById("classification-message");
        message.textContent = "Saving classification evidence…";
        try {
            const response = await fetch(`/api/observations/${activeObservation.observation_id}/classification`, {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({
                    classification: document.getElementById("classification-value").value,
                    evidence_detail: document.getElementById("classification-detail").value,
                    operator_confirmed: document.getElementById("classification-confirmed").checked,
                }),
            });
            const result = await response.json();
            if (!response.ok) throw new Error(result.detail || "Classification could not be saved.");
            message.textContent = `Classification recorded at ${result.evidenced_at || "database time"}.`;
            Object.values(inventoryState).forEach(state => { state.loaded = false; });
            await loadInventory(activeView, {refresh: true});
            await openObservationDetails(activeObservation.observation_id, true);
        } catch (error) {
            message.textContent = error.message || "Classification could not be saved.";
        }
    }

    async function collectWindowsDetails() {
        if (!activeObservation || !windowsCollectionEnabled) return;
        const evidence = activeObservation.classification_evidence;
        if (!evidence || evidence.source !== "IpScan.OperatorReview" || evidence.method !== "manual_verification") return;
        const message = document.getElementById("windows-collection-message");
        const button = document.getElementById("windows-collect");
        button.disabled = true;
        message.textContent = "Requesting collection…";
        try {
            const response = await fetch("/api/windows-collection", {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({
                    observation_id: activeObservation.observation_id,
                    classification_evidence_id: evidence.evidence_id,
                }),
            });
            const result = await response.json();
            if (!response.ok) throw new Error(result.detail || "Windows collection failed.");
            message.textContent = `Latest attempt: ${result.status}.`;
            Object.values(inventoryState).forEach(state => { state.loaded = false; });
            await loadInventory("computers", {refresh: true});
            await openObservationDetails(activeObservation.observation_id, true);
        } catch (error) {
            message.textContent = error.message || "Windows collection failed.";
            button.disabled = !windowsCollectionEnabled;
        }
    }

    async function pollProgress() {
        while (busy) {
            await readProgress();
            await new Promise(resolve => setTimeout(resolve, 750));
        }
    }

    async function monitorPersistedProgress() {
        let running = await readProgress();
        while (running && !busy) {
            await new Promise(resolve => setTimeout(resolve, 750));
            running = await readProgress();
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
            await loadInventory("scanner", {refresh: true, sessionId: data.session_id});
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
    document.querySelectorAll("[data-inventory-search]").forEach(control => {
        control.addEventListener("input", () => renderInventory(control.dataset.inventorySearch));
    });
    document.querySelectorAll("[data-inventory-filter]").forEach(control => {
        control.addEventListener("change", () => renderInventory(control.dataset.inventoryFilter));
    });
    document.querySelectorAll("[data-refresh-view]").forEach(button => {
        button.addEventListener("click", () => void loadInventory(button.dataset.refreshView, {refresh: true}));
    });
    document.getElementById("details-close").addEventListener("click", () => document.getElementById("observation-details").close());
    document.getElementById("classification-form").addEventListener("submit", submitOperatorClassification);
    document.getElementById("windows-collect").addEventListener("click", collectWindowsDetails);

    Object.keys(inventoryViews).forEach(renderInventoryHeaders);
    void loadInventory("scanner");
    void loadWindowsCollectionConfig();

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
    void monitorPersistedProgress();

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