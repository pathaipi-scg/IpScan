(() => {
    "use strict";

    const form = document.getElementById("scan-form");
    const targetsField = document.getElementById("scan-targets");
    const submit = document.getElementById("scan-submit");
    const progress = document.getElementById("scan-progress");
    const rows = document.getElementById("inventory-rows");
    const empty = document.getElementById("inventory-empty");
    let polling = false;

    function parseTargets(value) {
        return value.split(/[\s,;]+/).map(item => item.trim()).filter(Boolean);
    }

    targetsField.addEventListener("input", () => {
        const count = parseTargets(targetsField.value).length;
        document.getElementById("target-count").textContent = `${count} target${count === 1 ? "" : "s"}`;
    });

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

    async function readProgress() {
        try {
            const response = await fetch("/api/discovery/progress", {cache: "no-store"});
            if (!response.ok) return;
            const data = await response.json();
            progress.hidden = data.status === "idle";
            document.getElementById("progress-phase").textContent = data.phase || data.status;
            document.getElementById("progress-count").textContent = `${data.completed_targets || 0} / ${data.total_targets || 0}`;
            document.getElementById("progress-bar").max = Math.max(1, data.total_targets || 1);
            document.getElementById("progress-bar").value = data.completed_targets || 0;
            document.getElementById("progress-current").textContent = data.current_ip || "No active target";
            document.getElementById("progress-reachable").textContent = `${data.reachable_count || 0} reachable`;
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
        if (polling) return;
        polling = true;
        while (submit.disabled) {
            await readProgress();
            await new Promise(resolve => setTimeout(resolve, 750));
        }
        polling = false;
    }

    form.addEventListener("submit", async event => {
        event.preventDefault();
        const targets = parseTargets(targetsField.value);
        if (!targets.length) return;
        submit.disabled = true;
        document.getElementById("scan-message").textContent = "Discovery is running. No-response results do not indicate that an address is unused.";
        void pollProgress();
        try {
            const response = await fetch("/api/discovery/scan", {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({targets}),
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.detail || "Discovery request failed.");
            renderObservations(data.observations || []);
            document.getElementById("scan-message").textContent = "Discovery complete. Unreachable addresses remain unclassified.";
        } catch (error) {
            document.getElementById("scan-message").textContent = error.message || "Discovery failed.";
        } finally {
            submit.disabled = false;
            await readProgress();
        }
    });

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