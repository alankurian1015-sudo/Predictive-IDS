// soar.js: Security Orchestration, Automation, and Response (SOAR) frontend logic.
// Manages quarantine leases, countdown timers, playbook execution, and multi-platform defensive firewall rules.

let soarData = { quarantines: [], stats: {}, playbooks: [] };
let currentRuleData = null;
let activeRuleTab = "iptables";
let soarTicker = null;

// Format countdown remaining seconds into human-readable string
function formatRemaining(s) {
    if (s === -1 || s === null || s === undefined) return '<span style="color:#ef4444; font-weight:600;">Permanent</span>';
    if (s <= 0) return '<span style="color:var(--text-muted);">Expired</span>';
    const mins = Math.floor(s / 60);
    const secs = s % 60;
    if (mins >= 60) {
        const hrs = Math.floor(mins / 60);
        const remMins = mins % 60;
        return `<span class="mono">${hrs}h ${remMins}m</span>`;
    }
    return `<span class="mono">${mins}m ${secs < 10 ? '0' : ''}${secs}s</span>`;
}

// Local tick: Decrements remaining seconds locally every 1 second
function updateCountdowns() {
    let hasActive = false;
    soarData.quarantines.forEach((q) => {
        if (q.status === "ACTIVE" && q.duration_s > 0) {
            hasActive = true;
            if (q.remaining_s > 0) q.remaining_s -= 1;
            const el = $("rem-" + q.id);
            if (el) el.innerHTML = formatRemaining(q.remaining_s);
        }
    });
    if (!hasActive && soarTicker) {
        clearInterval(soarTicker);
        soarTicker = null;
    }
}

// ---------- Main SOAR State Loader ----------
async function loadSOAR() {
    if (document.hidden) return;
    try {
        const [qRes, pbRes] = await Promise.all([
            api("/api/soar/quarantine?all=true"),
            api("/api/soar/playbooks")
        ]);

        soarData.quarantines = qRes.quarantines || [];
        soarData.stats = qRes.stats || {};
        soarData.playbooks = pbRes.playbooks || [];

        renderSoarKPIs();
        renderQuarantineTable();
        renderPlaybooks();

        // Update sidebar nav badge
        const badge = $("soarNavBadge");
        if (badge) {
            const activeCount = soarData.stats.active_quarantines || 0;
            if (activeCount > 0) {
                badge.textContent = activeCount;
                badge.classList.remove("hidden");
            } else {
                badge.classList.add("hidden");
            }
        }

        // Start local 1-second countdown ticker if active leases exist
        const hasActiveLease = soarData.quarantines.some((q) => q.status === "ACTIVE" && q.duration_s > 0);
        if (hasActiveLease && !soarTicker) {
            soarTicker = setInterval(updateCountdowns, 1000);
        }
    } catch (e) {
        console.warn("SOAR load error:", e);
    }
}
window.loadSOAR = loadSOAR;

function renderSoarKPIs() {
    const stats = soarData.stats;
    if ($("soarActiveCount")) $("soarActiveCount").textContent = stats.active_quarantines ?? 0;
    if ($("soarHistCount")) $("soarHistCount").textContent = stats.historical_mitigations ?? 0;
    if ($("soarInterceptedCount")) $("soarInterceptedCount").textContent = (stats.total_intercepted_flows ?? 0).toLocaleString();

    const card = $("soarActiveCard");
    if (card) {
        card.classList.toggle("crit-alert", (stats.active_quarantines || 0) > 0);
    }
}

function renderQuarantineTable() {
    const tbody = $("quarantineTableBody");
    if (!tbody) return;

    if (!soarData.quarantines.length) {
        tbody.innerHTML = '<tr><td colspan="7" style="color:var(--text-muted); text-align:center; padding:18px;">No active quarantined hosts or mitigations on record.</td></tr>';
        return;
    }

    const isViewer = window.currentUser && window.currentUser.role === "viewer";
    const disabled = isViewer ? 'disabled title="Analyst permission required"' : '';

    tbody.innerHTML = soarData.quarantines.map((q) => {
        const isActive = q.status === "ACTIVE";
        const badgeClass = isActive ? "active" : (q.status === "RELEASED" ? "released" : "expired");
        const pulse = isActive ? '<span class="pulse-dot-red"></span>' : '';
        const enacted = q.enacted_at ? q.enacted_at.split("T")[1]?.slice(0, 8) : "—";

        const actions = isActive
            ? `<div class="btn-action-group">
                 <button class="btn-table-action" style="color:#10b981; border-color:rgba(16,185,129,0.3);" data-unblock-id="${q.id}" data-ip="${esc(q.target_ip)}" ${disabled}>Release</button>
                 <button class="btn-table-action" data-rules-ip="${esc(q.target_ip)}" data-sev="${esc(q.severity)}" data-reason="${esc(q.reason)}">Rules</button>
               </div>`
            : `<div class="btn-action-group">
                 <button class="btn-table-action danger" data-reblock-ip="${esc(q.target_ip)}" data-sev="${esc(q.severity)}" data-reason="${esc(q.reason)}" ${disabled}>Re-Block</button>
                 <button class="btn-table-action" data-rules-ip="${esc(q.target_ip)}" data-sev="${esc(q.severity)}" data-reason="${esc(q.reason)}">Rules</button>
               </div>`;

        return `<tr>
            <td><span class="quarantine-badge ${badgeClass}">${pulse} ${esc(q.status)}</span></td>
            <td><span class="mono" style="font-weight:700; font-size:12.5px;">${esc(q.target_ip)}</span></td>
            <td><span class="inc-sev-${esc(q.severity)}" style="font-size:11px; text-transform:uppercase;">${esc(q.severity)}</span></td>
            <td style="max-width:240px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${esc(q.reason)}">${esc(q.reason)}</td>
            <td><span class="mono" style="color:var(--text-secondary); font-size:11px;">${esc(q.enacted_by)} <span style="color:var(--text-muted);">(${enacted})</span></span></td>
            <td><span id="rem-${q.id}">${formatRemaining(q.remaining_s)}</span></td>
            <td>${actions}</td>
        </tr>`;
    }).join("");
}

function renderPlaybooks() {
    const grid = $("playbooksGrid");
    if (!grid) return;

    if (!soarData.playbooks.length) {
        grid.innerHTML = '<p style="color:var(--text-muted); font-size:12px;">No response playbooks loaded.</p>';
        return;
    }

    const isViewer = window.currentUser && window.currentUser.role === "viewer";
    const disabled = isViewer ? 'disabled title="Analyst permission required"' : '';

    grid.innerHTML = soarData.playbooks.map((pb) => {
        const stepsHtml = (pb.steps || []).map((s) => `<li>${esc(s)}</li>`).join("");
        const leaseText = pb.default_duration_s === 0 ? "Permanent" : `${Math.round(pb.default_duration_s / 60)}m Lease`;

        return `
        <div class="playbook-card">
            <div>
                <div class="playbook-header">
                    <span class="playbook-id-tag">${esc(pb.id)}</span>
                    <span class="badge-tag">${esc(pb.category)}</span>
                </div>
                <div class="playbook-title">${esc(pb.name)}</div>
                <div class="playbook-desc">${esc(pb.description)}</div>
                <ul class="playbook-steps">${stepsHtml}</ul>
            </div>
            <div style="border-top:1px solid var(--border-base); padding-top:12px; margin-top:8px;">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
                    <span style="font-size:11px; color:var(--text-muted);">Default Action:</span>
                    <span class="mono" style="font-size:11px; font-weight:600; color:var(--brand-accent);">${esc(pb.action)} (${leaseText})</span>
                </div>
                <div style="display:flex; gap:6px;">
                    <input type="text" class="form-control mono" id="pb-target-${esc(pb.id)}" placeholder="Target IP (e.g. 192.168.1.5)" style="font-size:11.5px; padding:4px 8px; flex:1;">
                    <button class="btn-primary-solid" data-exec-pb="${esc(pb.id)}" ${disabled} style="padding:4px 10px; font-size:11px; white-space:nowrap;">
                        Execute
                    </button>
                </div>
            </div>
        </div>`;
    }).join("");
}

// ---------- Defensive Firewall Rules Modal ----------
async function openFirewallRules(ip, port, severity, reason) {
    if (!ip) return;
    const modal = $("rulesModal");
    if (!modal) return;

    if ($("rulesModalTitle")) $("rulesModalTitle").textContent = "Defensive Firewall Rules";
    if ($("rulesModalSubtitle")) $("rulesModalSubtitle").textContent = `Target: ${ip} ${port ? '(Port: ' + port + ')' : ''} · ${severity || 'High'} Severity`;

    modal.classList.remove("hidden");
    if ($("ruleCode")) $("ruleCode").textContent = "Generating synthesized platform rules...";

    try {
        const query = `port=${encodeURIComponent(port || 0)}&severity=${encodeURIComponent(severity || 'High')}`;
        const data = await api(`/api/soar/rules/${encodeURIComponent(ip)}?${query}`);
        currentRuleData = data;
        displayRuleTab(activeRuleTab);
    } catch (e) {
        if ($("ruleCode")) $("ruleCode").textContent = "Failed to load rules: " + e.message;
    }
}
window.openFirewallRules = openFirewallRules;

function displayRuleTab(ruleKey) {
    activeRuleTab = ruleKey;
    document.querySelectorAll(".modal-tab-btn").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.rule === ruleKey);
    });

    if (!currentRuleData || !currentRuleData.rules) return;
    const ruleObj = currentRuleData.rules[ruleKey];
    if (!ruleObj) return;

    if ($("ruleDesc")) $("ruleDesc").textContent = ruleObj.description || "";
    if ($("ruleCode")) $("ruleCode").textContent = ruleObj.apply || "";
    if ($("ruleRollback")) $("ruleRollback").textContent = ruleObj.rollback || "";
}

// Modal tab clicking
if ($("rulesTabs")) {
    $("rulesTabs").addEventListener("click", (e) => {
        const btn = e.target.closest(".modal-tab-btn");
        if (btn && btn.dataset.rule) {
            displayRuleTab(btn.dataset.rule);
        }
    });
}

// Copy Command Button
if ($("copyRuleBtn")) {
    $("copyRuleBtn").onclick = async () => {
        const code = $("ruleCode") ? $("ruleCode").textContent : "";
        if (!code) return;
        try {
            await navigator.clipboard.writeText(code);
            const textEl = $("copyRuleText");
            if (textEl) {
                const old = textEl.textContent;
                textEl.textContent = "Copied to Clipboard!";
                setTimeout(() => { textEl.textContent = old; }, 2000);
            }
        } catch (e) {
            alert("Clipboard access denied. Please copy manually.");
        }
    };
}

// Modal Close handlers
if ($("rulesModalClose")) {
    $("rulesModalClose").onclick = () => $("rulesModal")?.classList.add("hidden");
}
window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
        $("rulesModal")?.classList.add("hidden");
    }
});

// ---------- Quarantine Table & Playbook Event Listeners ----------
if ($("quarantineTable")) {
    $("quarantineTable").addEventListener("click", async (e) => {
        const unblockBtn = e.target.closest("button[data-unblock-id]");
        if (unblockBtn && !unblockBtn.disabled) {
            try {
                await api("/api/soar/release", {
                    entry_id: Number(unblockBtn.dataset.unblockId),
                    ip: unblockBtn.dataset.ip,
                    reason: "Manual release from SOAR Console"
                });
                loadSOAR();
                if (typeof window.loadIncidents === "function") window.loadIncidents();
                if (typeof window.refresh === "function") window.refresh();
            } catch (err) { alert("Release failed: " + err.message); }
            return;
        }

        const reblockBtn = e.target.closest("button[data-reblock-ip]");
        if (reblockBtn && !reblockBtn.disabled) {
            try {
                await api("/api/soar/block", {
                    ip: reblockBtn.dataset.reblockIp,
                    severity: reblockBtn.dataset.sev || "High",
                    reason: reblockBtn.dataset.reason || "Re-enacted mitigation lease",
                    duration_s: 900
                });
                loadSOAR();
                if (typeof window.loadIncidents === "function") window.loadIncidents();
                if (typeof window.refresh === "function") window.refresh();
            } catch (err) { alert("Quarantine failed: " + err.message); }
            return;
        }

        const rulesBtn = e.target.closest("button[data-rules-ip]");
        if (rulesBtn) {
            openFirewallRules(rulesBtn.dataset.rulesIp, null, rulesBtn.dataset.sev, rulesBtn.dataset.reason);
        }
    });
}

// Playbook Execution Listener
if ($("playbooksGrid")) {
    $("playbooksGrid").addEventListener("click", async (e) => {
        const btn = e.target.closest("button[data-exec-pb]");
        if (!btn || btn.disabled) return;

        const pbId = btn.dataset.execPb;
        const targetInput = $("pb-target-" + pbId);
        const targetIp = targetInput ? targetInput.value.trim() : "";

        if (!targetIp || (!targetIp.includes(".") && !targetIp.includes(":"))) {
            alert("Please enter a valid IPv4 or IPv6 address to target.");
            if (targetInput) targetInput.focus();
            return;
        }

        btn.disabled = true;
        const origText = btn.textContent;
        btn.textContent = "Executing…";

        try {
            const res = await api("/api/soar/playbook/execute", {
                playbook_id: pbId,
                target_ip: targetIp,
                severity: "Critical"
            });
            if (res.ok) {
                if (targetInput) targetInput.value = "";
                loadSOAR();
                if (typeof window.loadIncidents === "function") window.loadIncidents();
                openFirewallRules(targetIp, null, "Critical", res.playbook.name);
            }
        } catch (err) {
            alert("Playbook execution failed: " + err.message);
        } finally {
            btn.disabled = false;
            btn.textContent = origText;
        }
    });
}

// Manual Containment Form
if ($("manualBlockForm")) {
    $("manualBlockForm").onsubmit = async (e) => {
        e.preventDefault();
        const ip = $("blockIpInput").value.trim();
        const duration = Number($("blockDurationSelect").value);
        const severity = $("blockSeveritySelect").value;
        const reason = $("blockReasonInput").value.trim() || "Manual SOC Operator containment";
        const msgEl = $("blockFormMsg");

        if (!ip) return;
        const submitBtn = $("btnBlockSubmit");
        if (submitBtn) submitBtn.disabled = true;
        if (msgEl) { msgEl.textContent = "Enacting quarantine lease…"; msgEl.style.color = "var(--text-muted)"; }

        try {
            const res = await api("/api/soar/block", {
                ip: ip,
                duration_s: duration,
                severity: severity,
                reason: reason
            });
            if (res.ok) {
                if (msgEl) {
                    msgEl.textContent = `Enforced quarantine on ${ip}!`;
                    msgEl.style.color = "var(--status-safe)";
                }
                $("blockIpInput").value = "";
                $("blockReasonInput").value = "";
                loadSOAR();
                if (typeof window.loadIncidents === "function") window.loadIncidents();
                setTimeout(() => { if (msgEl) msgEl.textContent = ""; }, 3000);
            }
        } catch (err) {
            if (msgEl) {
                msgEl.textContent = "Error: " + err.message;
                msgEl.style.color = "var(--status-critical)";
            }
        } finally {
            if (submitBtn) submitBtn.disabled = false;
        }
    };
}

if ($("soarRefreshBtn")) {
    $("soarRefreshBtn").onclick = () => loadSOAR();
}

// Initial load
loadSOAR();
setInterval(loadSOAR, 4000);
