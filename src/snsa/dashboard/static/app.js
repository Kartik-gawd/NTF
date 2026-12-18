/* SNSA Dashboard — Vanilla JS Application */

// ──────────────────────────────────────────
// Navigation
// ──────────────────────────────────────────
document.querySelectorAll('.nav-item').forEach(item => {
    item.addEventListener('click', () => {
        document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
        document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
        item.classList.add('active');
        const pageId = 'page-' + item.dataset.page;
        document.getElementById(pageId).classList.add('active');
        closeDetail();
        loadPageData(item.dataset.page);
    });
});

// ──────────────────────────────────────────
// API helper
// ──────────────────────────────────────────
async function api(path, options = {}) {
    if (typeof options === 'string') {
        const method = options;
        const body = arguments[2];
        options = {
            method: method,
            headers: { 'Content-Type': 'application/json' },
            body: body ? JSON.stringify(body) : undefined
        };
    }
    const resp = await fetch('/api/' + path, options);
    return resp.json();
}

// ──────────────────────────────────────────
// Severity badge
// ──────────────────────────────────────────
function sevBadge(severity) {
    const s = (severity || '').toLowerCase().replace(/\s.*/,'');
    const cls = {critical:'badge-critical', high:'badge-high',
                 medium:'badge-medium', low:'badge-low'}[s] || 'badge-info';
    return `<span class="badge ${cls}">${esc(severity)}</span>`;
}

function esc(s) {
    if (s == null) return '';
    const d = document.createElement('div');
    d.textContent = String(s);
    return d.innerHTML;
}

function ts(iso) {
    if (!iso) return '';
    return iso.replace('T', ' ').substring(0, 19);
}

// ──────────────────────────────────────────
// Bar chart renderer
// ──────────────────────────────────────────
function renderBarChart(containerId, items, labelKey, countKey, colorFn) {
    const el = document.getElementById(containerId);
    if (!items || items.length === 0) {
        el.innerHTML = '<div class="empty-state">No data available</div>';
        return;
    }
    const max = Math.max(...items.map(i => i[countKey]));
    el.innerHTML = '<div class="bar-chart">' + items.map(i => {
        const pct = max > 0 ? (i[countKey] / max * 100) : 0;
        const cls = colorFn ? colorFn(i[labelKey]) : '';
        return `<div class="bar-row">
            <span class="bar-label" title="${esc(i[labelKey])}">${esc(i[labelKey])}</span>
            <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>
            <span class="bar-count">${i[countKey]}</span>
        </div>`;
    }).join('') + '</div>';
}

const DONUT_COLORS = {
    'critical': '#f85149',
    'high': '#f0883e',
    'medium': '#d29922',
    'low': '#3fb950',
    'info': '#58a6ff'
};

function renderDonutChart(containerId, items, labelKey, countKey, totalLabel) {
    const el = document.getElementById(containerId);
    if (!items || items.length === 0) {
        el.innerHTML = '<div class="empty-state">No data available</div>';
        return;
    }
    const total = items.reduce((sum, i) => sum + i[countKey], 0);
    
    let currentOffset = 0;
    const circumference = 2 * Math.PI * 42; // r=42
    
    const svgSegments = items.map(i => {
        const val = i[countKey];
        const pct = val / total;
        // Subtracting 3px from the segment length creates a clean gap between segments
        const segmentLength = Math.max(0, (pct * circumference) - 3);
        const dasharray = `${segmentLength} ${circumference}`;
        const dashoffset = -currentOffset;
        currentOffset += pct * circumference;
        
        let color = '#777';
        if (i[labelKey]) {
            const key = String(i[labelKey]).toLowerCase();
            if (DONUT_COLORS[key]) color = DONUT_COLORS[key];
        }
        
        return `<g class="donut-segment-group">
            <title>${esc(i[labelKey])}: ${val} alerts</title>
            <circle class="donut-segment" cx="50" cy="50" r="42" stroke="${color}" stroke-dasharray="${dasharray}" stroke-dashoffset="${dashoffset}" style="transform-origin: center; transition: stroke-width 0.2s, filter 0.2s;"></circle>
        </g>`;
    }).join('');
    
    const legendHtml = items.map(i => {
        let color = '#777';
        if (i[labelKey]) {
            const key = String(i[labelKey]).toLowerCase();
            if (DONUT_COLORS[key]) color = DONUT_COLORS[key];
        }
        return `<div class="donut-legend-item"><div class="donut-legend-color" style="background:${color}"></div>${esc(i[labelKey])} (${i[countKey]})</div>`;
    }).join('');

    el.innerHTML = `
        <div class="donut-container" style="width: 140px; height: 140px; margin: 0 auto;">
            <svg class="donut-chart" viewBox="0 0 100 100">
                <circle cx="50" cy="50" r="42" fill="transparent" stroke="var(--border)" stroke-width="16"></circle>
                ${svgSegments}
            </svg>
            <div class="donut-label">
                <div class="donut-label-val">${total}</div>
                <div class="donut-label-txt">${esc(totalLabel)}</div>
            </div>
        </div>
        <div class="donut-legend">${legendHtml}</div>
    `;
}

function severityColor(s) {
    return 'severity-' + (s || '').toLowerCase();
}

// ──────────────────────────────────────────
// Detail panel
// ──────────────────────────────────────────
function openDetail(title, html, actionsHtml = '') {
    document.getElementById('detail-title').textContent = title;
    document.getElementById('detail-actions').innerHTML = actionsHtml;
    document.getElementById('detail-body').innerHTML = html;
    document.getElementById('detail-panel').classList.add('open');
}

function closeDetail() {
    document.getElementById('detail-panel').classList.remove('open');
    document.getElementById('detail-actions').innerHTML = '';
}

function detailField(label, value) {
    return `<div class="detail-field"><label>${esc(label)}</label>
            <div class="value">${value}</div></div>`;
}

window.switchDetailTab = function(idx) {
    const btns = document.querySelectorAll('#detail-body .detail-tab-btn');
    const contents = document.querySelectorAll('#detail-body .detail-tab-content');
    btns.forEach((b, i) => {
        b.style.color = i === idx ? 'var(--text-primary)' : 'var(--text-secondary)';
        b.style.borderBottomColor = i === idx ? 'var(--accent)' : 'transparent';
    });
    contents.forEach((c, i) => {
        c.style.display = i === idx ? 'block' : 'none';
    });
};

window.showFindingDetail = async function(f) {
    try {
        const domain = f.evidence?.qname || f.evidence?.transaction?.qname || f.evidence?.latest_qname || f.evidence?.sni || f.evidence?.sld || '—';
        
        let closeBtnHtml = '';
        if (f.detection_id) {
            let isClosed = false;
            try {
                const closedIds = new Set(JSON.parse(localStorage.getItem('closed_alerts') || '[]'));
                isClosed = closedIds.has(String(f.detection_id));
            } catch(e) {}
            if (isClosed) {
                closeBtnHtml = `<button onclick="restoreAlertGroup(event, '${f.detection_id}'); closeDetail();" style="background:var(--bg-primary); border:1px solid var(--border); color:var(--text-primary); border-radius:4px; padding:6px 12px; cursor:pointer; font-weight:600;">Reopen Finding</button>`;
            } else {
                closeBtnHtml = `<button onclick="closeAlertGroup(event, '${f.detection_id}'); closeDetail();" style="background:var(--bg-primary); border:1px solid var(--border); color:var(--text-primary); border-radius:4px; padding:6px 12px; cursor:pointer; font-weight:600;">Close Finding</button>`;
            }
        }
        
        const ruleHtml = [
            detailField('Detection ID', esc(f.detection_id)),
            detailField('Rule', esc(f.rule_id)),
            detailField('Domain', esc(domain)),
            detailField('Severity', sevBadge(f.severity)),
            detailField('Timestamp', ts(f.timestamp)),
            detailField('Source', esc(f.src_ip || '—')),
            detailField('Destination', esc(f.dst_ip || '—')),
            detailField('Entity IP', esc(f.entity_ip || f.src_ip || '—')),
            detailField('Confidence', f.confidence != null ? (f.confidence * 100).toFixed(0) + '%' : '—'),
            detailField('Reason', esc(f.reason)),
            detailField('Evidence', '<pre>' + esc(JSON.stringify(f.evidence, null, 2)) + '</pre>'),
        ].join('');
        
        openDetail('Finding Detail', `<div id="detail-loading" style="padding:16px; color:var(--text-secondary);">Loading events...</div>`, closeBtnHtml);
        
        let startIso = f.window_start || f.timestamp || '';
        let endIso = f.window_end || f.timestamp || '';
        
        // Ensure they are properly ISO formatted if they are missing the 'T'
        if (startIso && !startIso.includes('T')) startIso = startIso.replace(' ', 'T') + 'Z';
        if (endIso && !endIso.includes('T')) endIso = endIso.replace(' ', 'T') + 'Z';
        
        let eventsHtml = `<table class="data-table" style="font-size: 11px;">
            <thead><tr><th>Time</th><th>Dst</th><th>Query</th><th>Type</th><th>Rcode</th><th>TTL</th><th>Triggered</th></tr></thead>
            <tbody>`;
            
        let evCount = 0;
        if (startIso && endIso) {
            let url = `events?start=${encodeURIComponent(startIso)}&end=${encodeURIComponent(endIso)}&limit=500`;
            if (f.src_ip) url += `&host=${encodeURIComponent(f.src_ip)}`;
            const events = await api(url);
            
            if (Array.isArray(events)) {
                evCount = events.length;
                events.forEach(e => {
                    const badges = `<span class="badge" style="background:var(--accent); color:#000; font-size:9px;">${esc(f.rule_id)}</span>`;
                    eventsHtml += `<tr style="cursor:pointer;" onclick='openEventDetail(${JSON.stringify(e).replace(/'/g, "&#39;")})'>
                        <td>${ts(e.timestamp).split(' ')[1] || '—'}</td>
                        <td>${esc(e.dst_ip || '—')}</td>
                        <td title="${esc(e.payload?.qname || e.payload?.sni || '')}">${esc(e.payload?.qname || e.payload?.sni || '—')}</td>
                        <td>${esc(e.payload?.qtype || '—')}</td>
                        <td>${esc(e.payload?.rcode || '—')}</td>
                        <td>${esc(e.payload?.ttl || '—')}</td>
                        <td>${badges}</td>
                    </tr>`;
                });
                if(events.length === 0) eventsHtml += `<tr><td colspan="7" style="text-align:center; color:var(--text-secondary);">No raw events found in window</td></tr>`;
            } else {
                eventsHtml += `<tr><td colspan="7" style="color:red;">Error loading events</td></tr>`;
            }
        }
        eventsHtml += '</tbody></table>';

        const tabsHtml = `
            <div class="detail-tabs" style="display:flex; border-bottom:1px solid var(--border); margin-bottom:16px;">
                <button class="detail-tab-btn active" onclick="switchDetailTab(0)" style="background:none; border:none; padding:8px 16px; color:var(--text-primary); cursor:pointer; border-bottom:2px solid var(--accent); font-weight:600;">Rule Matches</button>
                <button class="detail-tab-btn" onclick="switchDetailTab(1)" style="background:none; border:none; padding:8px 16px; color:var(--text-secondary); cursor:pointer; border-bottom:2px solid transparent; font-weight:600;">Events (${evCount})</button>
            </div>
            <div class="detail-tab-content" style="display:block;">${ruleHtml}</div>
            <div class="detail-tab-content" style="display:none; overflow-x:auto;">${eventsHtml}</div>
        `;
        document.getElementById('detail-body').innerHTML = tabsHtml;
    } catch (err) {
        document.getElementById('detail-body').innerHTML = `<div style="padding:16px; color:red;">Error: ${err.message}<br><br><pre>${err.stack}</pre></div>`;
    }
};

function showEventDetail(e) {
    const html = [
        detailField('Event ID', e.id),
        detailField('Timestamp', ts(e.timestamp)),
        detailField('Protocol', esc(e.protocol)),
        detailField('Type', esc(e.event_type)),
        detailField('Source', esc((e.src_ip || '') + (e.src_port ? ':'+e.src_port : ''))),
        detailField('Destination', esc((e.dst_ip || '') + (e.dst_port ? ':'+e.dst_port : ''))),
        detailField('Payload', '<pre>' + esc(JSON.stringify(e.payload, null, 2)) + '</pre>'),
    ].join('');
    openDetail('Event Detail', html);
}

// ──────────────────────────────────────────
// Page loaders
// ──────────────────────────────────────────
let _cache = {};

async function loadPageData(page) {
    if (page === 'dashboard') await loadDashboard();
    else if (page === 'alerts') await loadAlerts();
    else if (page === 'closed-alerts') await loadClosedAlerts();
    else if (page === 'events') await loadEvents();
    else if (page === 'dns-analysis') await loadDNSAnalysis();
    else if (page === 'rules') await loadRules();
    else if (page === 'about') await loadAbout();
}

// ── Dashboard ──
async function loadDashboard() {
    const stats = await api('stats');
    const dns = await api('dns/analysis'); // we still use this temporarily for some dashboard widgets if no generic alternative
    _cache.dns = dns;

    const closedCount = stats.closed_alerts !== undefined ? stats.closed_alerts : 0;

    document.getElementById('kpi-grid').innerHTML = [
        kpi('Total Events', stats.total_events),
        kpi('Closed Alerts', closedCount),
        kpi('Total Findings', stats.total_findings, stats.total_findings > 0),
        kpi('High / Critical', stats.high_critical, stats.high_critical > 0),
    ].join('');

    // Recent findings table
    const findings = await api('findings?limit=10');
    const tbody = document.querySelector('#dashboard-findings-table tbody');
    if (findings.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No findings</td></tr>';
    } else {
        tbody.innerHTML = findings.map(f => `<tr onclick='showFindingDetail(${JSON.stringify(f).replace(/'/g,"&#39;")})'>
            <td>${sevBadge(f.severity)}</td>
            <td>${esc(f.rule_id)}</td>
            <td>${ts(f.timestamp)}</td>
            <td>${esc(f.src_ip || '—')}</td>
            <td>${esc(f.evidence?.qname || f.evidence?.transaction?.qname || f.evidence?.latest_qname || f.evidence?.sni || f.protocol || '—')}</td>
            <td title="${esc(f.reason)}">${esc(f.reason)}</td>
        </tr>`).join('');
    }

    renderDonutChart('chart-severity', dns.severity_distribution, 'severity', 'count', 'Alerts');
    renderBarChart('chart-rules', dns.rule_distribution, 'rule_id', 'count');
    renderBarChart('chart-protocols', stats.protocol_distribution, 'protocol', 'count');
    renderBarChart('chart-sources', dns.top_sources, 'src_ip', 'count');
}

function kpi(label, value, isAlert) {
    return `<div class="kpi-card${isAlert ? ' alert' : ''}">
        <div class="kpi-label">${esc(label)}</div>
        <div class="kpi-value">${value}</div>
    </div>`;
}

// ── Sidebar Toggle ──
document.getElementById('sidebar-toggle').addEventListener('click', () => {
    document.body.classList.toggle('sidebar-closed');
});

// ── Alerts ──
window.closeAlertGroup = async function(event, idsStr) {
    if (event) event.stopPropagation();
    const ids = (idsStr || '').split(',').map(s => s.trim()).filter(Boolean);
    if (!ids.length) return;
    try {
        await api('alerts/status', 'POST', { detection_ids: ids, status: 'closed' });
    } catch (e) {
        console.error('Failed to close alert in database:', e);
    }
    await loadAlerts();
    await loadClosedAlerts();
    try { const s = await api('stats'); if (s && document.getElementById('kpi-grid')) { loadDashboard(); } } catch(e) {}
};

window.restoreAlertGroup = async function(event, idsStr) {
    if (event) event.stopPropagation();
    const idsToRestore = (idsStr || '').split(',').map(s => s.trim()).filter(Boolean);
    if (!idsToRestore.length) return;
    try {
        await api('alerts/status', 'POST', { detection_ids: idsToRestore, status: 'open' });
    } catch (e) {
        console.error('Failed to restore alert in database:', e);
    }
    await loadClosedAlerts();
    await loadAlerts();
    try { const s = await api('stats'); if (s && document.getElementById('kpi-grid')) { loadDashboard(); } } catch(e) {}
};

window.showIncidentDetail = async function(inc) {
    try {
        const rulesList = (inc.contributing_rule_ids || []).map(r => `<li>${esc(r)}</li>`).join('');
        
        let closeBtnHtml = '';
        if (inc.findings && inc.findings.length > 0) {
            const allIds = inc.findings.map(f => f.detection_id).join(',');
            let isClosed = false;
            try {
                const closedIds = new Set(JSON.parse(localStorage.getItem('closed_alerts') || '[]'));
                isClosed = inc.findings.every(f => closedIds.has(String(f.detection_id)));
            } catch(e) {}
            if (isClosed) {
                closeBtnHtml = `<button onclick="restoreAlertGroup(event, '${allIds}'); closeDetail();" style="background:var(--bg-primary); border:1px solid var(--border); color:var(--text-primary); border-radius:4px; padding:6px 12px; cursor:pointer; font-weight:600;">Reopen Incident</button>`;
            } else {
                closeBtnHtml = `<button onclick="closeAlertGroup(event, '${allIds}'); closeDetail();" style="background:var(--bg-primary); border:1px solid var(--border); color:var(--text-primary); border-radius:4px; padding:6px 12px; cursor:pointer; font-weight:600;">Close Incident</button>`;
            }
        }
        
        const firstIso = inc.first_seen ? new Date(inc.first_seen).toISOString() : '';
        const lastIso = inc.last_seen ? new Date(inc.last_seen).toISOString() : '';
        
        const ruleHtml = [
            detailField('Incident ID', esc(inc.id)),
            detailField('Entity IP', esc(inc.entity)),
            detailField('Severity', sevBadge(inc.severity)),
            detailField('Time Range', `${ts(firstIso)} to ${ts(lastIso)}`),
            detailField('Alerts', `${inc.alert_count} alerts across ${inc.rule_count} rules`),
            detailField('Contributing Rules', `<ul style="margin:0; padding-left:16px;">${rulesList}</ul>`)
        ].join('');
        
        openDetail('Incident Detail', `<div id="detail-loading" style="padding:16px; color:var(--text-secondary);">Loading events...</div>`, closeBtnHtml);
        
        let eventsHtml = `<table class="data-table" style="font-size: 11px;">
            <thead><tr><th>Time</th><th>Dst</th><th>Query</th><th>Type</th><th>Rcode</th><th>TTL</th></tr></thead>
            <tbody>`;
            
        let evCount = 0;
        if (inc.entity && firstIso && lastIso) {
            const url = `events?host=${encodeURIComponent(inc.entity)}&start=${encodeURIComponent(firstIso)}&end=${encodeURIComponent(lastIso)}&limit=500`;
            const events = await api(url);
            if (Array.isArray(events)) {
                evCount = events.length;
                events.forEach(e => {
                    eventsHtml += `<tr style="cursor:pointer;" onclick='openEventDetail(${JSON.stringify(e).replace(/'/g, "&#39;")})'>
                        <td>${ts(e.timestamp).split(' ')[1] || '—'}</td>
                        <td>${esc(e.dst_ip || '—')}</td>
                        <td title="${esc(e.payload?.qname || e.payload?.sni || '')}">${esc(e.payload?.qname || e.payload?.sni || '—')}</td>
                        <td>${esc(e.payload?.qtype || '—')}</td>
                        <td>${esc(e.payload?.rcode || '—')}</td>
                        <td>${esc(e.payload?.ttl || '—')}</td>
                    </tr>`;
                });
                if(events.length === 0) eventsHtml += `<tr><td colspan="6" style="text-align:center; color:var(--text-secondary);">No raw events found in window</td></tr>`;
            } else {
                eventsHtml += `<tr><td colspan="6" style="color:red;">Error loading events</td></tr>`;
            }
        }
        eventsHtml += '</tbody></table>';

        const tabsHtml = `
            <div class="detail-tabs" style="display:flex; border-bottom:1px solid var(--border); margin-bottom:16px;">
                <button class="detail-tab-btn active" onclick="switchDetailTab(0)" style="background:none; border:none; padding:8px 16px; color:var(--text-primary); cursor:pointer; border-bottom:2px solid var(--accent); font-weight:600;">Rule Matches</button>
                <button class="detail-tab-btn" onclick="switchDetailTab(1)" style="background:none; border:none; padding:8px 16px; color:var(--text-secondary); cursor:pointer; border-bottom:2px solid transparent; font-weight:600;">Events (${evCount})</button>
            </div>
            <div class="detail-tab-content" style="display:block;">${ruleHtml}</div>
            <div class="detail-tab-content" style="display:none; overflow-x:auto;">${eventsHtml}</div>
        `;
        document.getElementById('detail-body').innerHTML = tabsHtml;
    } catch (err) {
        document.getElementById('detail-body').innerHTML = `<div style="padding:16px; color:red;">Error: ${err.message}<br><br><pre>${err.stack}</pre></div>`;
    }
};

window.toggleIncident = function(event, iIdx, isClosed) {
    if (event.target.tagName === 'BUTTON') return;
    const prefix = isClosed ? 'closed-' : '';
    const els = document.querySelectorAll(`.${prefix}inc-child-${iIdx}.layer1-row`);
    let isHidden = false;
    if (els.length > 0) isHidden = els[0].style.display === 'none';
    
    els.forEach(el => el.style.display = isHidden ? 'table-row' : 'none');
    
    if (!isHidden) {
        document.querySelectorAll(`.${prefix}inc-child-${iIdx}[class*="layer1-child-"]`).forEach(el => el.style.display = 'none');
    }
};

window.toggleLayer1 = function(event, iIdx, rIdx, isClosed) {
    if (event.target.tagName === 'BUTTON') return;
    const prefix = isClosed ? 'closed-' : '';
    const els = document.querySelectorAll(`.${prefix}layer1-child-${iIdx}-${rIdx}`);
    let isHidden = false;
    if (els.length > 0) isHidden = els[0].style.display === 'none';
    els.forEach(el => el.style.display = isHidden ? 'table-row' : 'none');
};

window.dismissAlertGroup = window.closeAlertGroup;

window.filterBySeverity = function(sev) {
    const sel = document.getElementById('alert-severity-filter');
    if (sel) {
        sel.value = sev;
        loadAlerts();
    }
};

function renderAlertSummaryBar(summary, alertsCount, currentFilter) {
    const filterText = currentFilter ? ` (Filtered by ${esc(currentFilter)})` : '';
    return `
    <div style="display:flex; gap:16px; align-items:center; background:var(--bg-card); padding:12px 18px; border-radius:8px; border:1px solid var(--border); font-size:13px; font-weight:500; flex-wrap:wrap;">
        <span style="color:var(--text-muted); font-size:11px; text-transform:uppercase; letter-spacing:0.5px;">Global Totals:</span>
        <span style="color:var(--text-primary); cursor:pointer;" onclick="filterBySeverity('')" title="Click to show all">Total Alerts: <strong>${(summary.total || 0).toLocaleString()}</strong></span>
        <span style="color:var(--severity-critical); cursor:pointer;" onclick="filterBySeverity('Critical')" title="Click to filter Critical">● Critical: <strong>${(summary.critical || 0).toLocaleString()}</strong></span>
        <span style="color:var(--severity-high); cursor:pointer;" onclick="filterBySeverity('High')" title="Click to filter High">● High: <strong>${(summary.high || 0).toLocaleString()}</strong></span>
        <span style="color:var(--severity-medium); cursor:pointer;" onclick="filterBySeverity('Medium')" title="Click to filter Medium">● Medium: <strong>${(summary.medium || 0).toLocaleString()}</strong></span>
        <span style="color:var(--severity-low); cursor:pointer;" onclick="filterBySeverity('Low')" title="Click to filter Low">● Low: <strong>${(summary.low || 0).toLocaleString()}</strong></span>
        <span style="margin-left:auto; color:var(--text-muted); font-size:12px;">
            Showing latest <strong>${alertsCount}</strong>${filterText}
        </span>
    </div>`;
}

function renderAlertsTable(alerts, isClosed) {
    if (!alerts || alerts.length === 0) {
        return `<tr><td colspan="8" class="empty-state">No ${isClosed ? 'closed' : 'active'} alerts found</td></tr>`;
    }
    
    return alerts.map(a => {
        const allIdsStr = (a.detection_ids || []).join(',');
        const actionBtn = isClosed
            ? `<button onclick="restoreAlertGroup(event, '${allIdsStr}')" style="background:transparent; border:1px solid var(--border); color:var(--text-secondary); border-radius:4px; padding:4px 8px; cursor:pointer; font-size:11px;">Reopen</button>`
            : `<button onclick="closeAlertGroup(event, '${allIdsStr}')" style="background:transparent; border:1px solid var(--border); color:var(--text-secondary); border-radius:4px; padding:4px 8px; cursor:pointer; font-size:11px;">Close</button>`;
            
        const ruleBadges = (a.rules || []).map(r => 
            `<span class="badge" style="background:var(--bg-primary); border:1px solid var(--border); color:var(--text-primary); margin-right:4px; font-size:11px; display:inline-block; margin-bottom:2px;">${esc(r)}</span>`
        ).join('');
        
        return `<tr onclick='showAlertDetail(${JSON.stringify(a).replace(/'/g,"&#39;")})' style="cursor:pointer;">
            <td>${sevBadge(a.severity)}</td>
            <td>${ruleBadges}</td>
            <td>${ts(a.timestamp)}</td>
            <td>${esc(a.entity_ip)}</td>
            <td>${esc(a.dst_ip || '—')}</td>
            <td title="${esc(a.domain)}"><strong style="color:var(--text-primary);">${esc(a.domain)}</strong></td>
            <td title="${esc(a.reason)}" style="max-width:280px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">${esc(a.reason)}</td>
            <td onclick="event.stopPropagation()">${actionBtn}</td>
        </tr>`;
    }).join('');
}

window.showAlertDetail = async function(alertJson) {
    const alert = typeof alertJson === 'string' ? JSON.parse(alertJson) : alertJson;
    document.getElementById('detail-title').innerText = `Alert Details: ${alert.domain !== '—' ? alert.domain : alert.entity_ip}`;
    
    // Close / Reopen button
    const isClosed = alert.status === 'closed';
    const allIdsStr = (alert.detection_ids || []).join(',');
    
    let closeBtnHtml = isClosed
        ? `<button onclick="restoreAlertGroup(event, '${allIdsStr}'); closeDetail();" style="background:var(--bg-primary); border:1px solid var(--border); color:var(--text-primary); border-radius:4px; padding:6px 12px; cursor:pointer; font-weight:600;">Reopen Alert</button>`
        : `<button onclick="closeAlertGroup(event, '${allIdsStr}'); closeDetail();" style="background:var(--bg-primary); border:1px solid var(--border); color:var(--text-secondary); border-radius:4px; padding:6px 12px; cursor:pointer; font-weight:600;">Close Alert</button>`;
        
    document.getElementById('detail-actions').innerHTML = closeBtnHtml;
    
    // Show panel with loading indicator
    document.getElementById('detail-body').innerHTML = `
        <div style="padding:40px; text-align:center; color:var(--text-muted);">
            <div style="margin-bottom:8px;">Querying database for full event payload and rule breakdown...</div>
        </div>`;
    document.getElementById('detail-panel').classList.add('open');

    // On-demand query to SQLite
    try {
        const detail = await api(`alerts/detail?event_id=${encodeURIComponent(alert.event_id || '')}&detection_ids=${encodeURIComponent((alert.detection_ids || []).join(','))}`);
        
        const findingsList = detail.findings || [];
        let html = '';
        
        // Overview Section
        let tx = null;
        let volumeSummary = null;
        let resolvedDomain = (alert.domain && alert.domain !== '—') ? alert.domain : '';
        for (const f of findingsList) {
            const ev = f.evidence || {};
            if (!tx && ev.transaction) {
                tx = ev.transaction;
            }
            if (!volumeSummary && ev.events_fired && ev.first_seen && ev.last_seen) {
                volumeSummary = {
                    events_fired: ev.events_fired,
                    first_seen: ev.first_seen,
                    last_seen: ev.last_seen,
                };
            }
            if (!resolvedDomain) {
                resolvedDomain = ev.qname || (ev.transaction && ev.transaction.qname) || ev.latest_qname || ev.sni || ev.sld || '';
            }
        }
        if (!resolvedDomain && detail.event && detail.event.payload) {
            resolvedDomain = detail.event.payload.qname || detail.event.payload.sni || '';
        }
        if (!resolvedDomain) {
            resolvedDomain = '—';
        }
        if (resolvedDomain !== '—') {
            document.getElementById('detail-title').innerText = `Alert Details: ${resolvedDomain}`;
        }

        html += `<div style="background:var(--bg-primary); padding:16px; border-radius:8px; border:1px solid var(--border); margin-bottom:20px;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
                <div>${sevBadge(alert.severity)} <span style="font-size:16px; font-weight:700; margin-left:8px; color:var(--text-primary);">${esc(resolvedDomain)}</span></div>
                <div style="font-size:12px; color:var(--text-muted);">${ts(alert.timestamp)}</div>
            </div>
            <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:12px; font-size:13px; margin-bottom:${tx ? '12px' : '0'};">
                <div><span style="color:var(--text-muted);">Domain:</span> <strong>${esc(resolvedDomain)}</strong></div>
                <div><span style="color:var(--text-muted);">Entity IP:</span> <strong>${esc(alert.entity_ip)}</strong></div>
                <div><span style="color:var(--text-muted);">Destination:</span> <strong>${esc(alert.dst_ip || '—')}</strong></div>
                <div><span style="color:var(--text-muted);">Protocol:</span> <strong>${esc(alert.protocol)}</strong></div>
                <div><span style="color:var(--text-muted);">Rules Triggered:</span> <strong>${(alert.rules || []).length}</strong></div>
            </div>
            ${tx ? `<div style="margin-top:10px; padding-top:10px; border-top:1px dashed var(--border); display:grid; grid-template-columns:repeat(auto-fit, minmax(140px, 1fr)); gap:8px; font-size:12px;">
                <div><span style="color:var(--text-muted);">Query Observed:</span> <strong style="color:var(--severity-low);">✓ Yes</strong></div>
                <div><span style="color:var(--text-muted);">Response Observed:</span> <strong style="color:${tx.response_observed ? 'var(--severity-low)' : 'var(--text-muted)'};">${tx.response_observed ? '✓ Yes' : '✗ No'}</strong></div>
                <div><span style="color:var(--text-muted);">QTYPE:</span> <strong>${esc(tx.qtype || '—')}</strong></div>
                <div><span style="color:var(--text-muted);">RCODE:</span> <strong>${esc(tx.rcode || '—')}</strong></div>
                <div><span style="color:var(--text-muted);">Latency:</span> <strong>${tx.latency_ms !== null && tx.latency_ms !== undefined ? tx.latency_ms + 'ms' : '—'}</strong></div>
                <div><span style="color:var(--text-muted);">Tx State:</span> <strong style="font-family:monospace; color:var(--accent);">${esc(tx.state || '—')}</strong></div>
            </div>` : ''}
            ${volumeSummary ? `<div style="margin-top:10px; padding-top:10px; border-top:1px dashed var(--border); display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:8px; font-size:12px;">
                <div><span style="color:var(--text-muted);">Events Fired:</span> <strong style="color:var(--severity-high);">${esc(volumeSummary.events_fired)}</strong></div>
                <div><span style="color:var(--text-muted);">First Occurred:</span> <strong>${ts(volumeSummary.first_seen)}</strong></div>
                <div><span style="color:var(--text-muted);">Last Occurred:</span> <strong>${ts(volumeSummary.last_seen)}</strong></div>
            </div>` : ''}
        </div>`;
        
        // Triggered Rules Section
        html += `<div style="margin-bottom:16px;"><h4 style="margin:0 0 10px 0; color:var(--text-primary); font-size:14px; text-transform:uppercase; letter-spacing:0.5px;">Triggered Rules & Configured Values (${findingsList.length})</h4></div>`;
        
        findingsList.forEach(f => {
            html += `<div style="background:var(--bg-card); border:1px solid var(--border); border-left:4px solid var(--severity-${f.severity.toLowerCase()}); border-radius:6px; padding:14px; margin-bottom:14px;">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
                    <div style="font-weight:700; font-size:14px; color:var(--text-primary);">${esc(f.rule_id)}</div>
                    <div>${sevBadge(f.severity)}</div>
                </div>
                <div style="color:var(--text-secondary); font-size:13px; margin-bottom:10px;">${esc(f.reason)}</div>
                <div style="font-size:11px; text-transform:uppercase; color:var(--text-muted); font-weight:600; margin-bottom:6px;">Rule Computed Evidence / Feature Values:</div>
                <pre style="background:var(--bg-primary); padding:10px; border-radius:4px; border:1px solid var(--border); font-size:12px; overflow-x:auto; margin:0;">${esc(JSON.stringify(f.evidence, null, 2))}</pre>
            </div>`;
        });
        
        // Underlying Event Payload Section
        html += `<div style="margin-top:20px; margin-bottom:12px;"><h4 style="margin:0 0 10px 0; color:var(--text-primary); font-size:14px; text-transform:uppercase; letter-spacing:0.5px;">Underlying Event Packet Details</h4></div>`;
        
        if (detail.event) {
            html += `<div style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:14px; margin-bottom:12px;">
                <div style="font-weight:600; font-size:13px; color:var(--text-primary); margin-bottom:8px;">${detail.event.event_type === 'query' ? 'DNS Query Event' : 'Triggering Packet Event'} (ID: ${detail.event.id})</div>
                <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:10px; font-size:13px; margin-bottom:12px;">
                    <div><span style="color:var(--text-muted);">Event Type:</span> <strong>${esc(detail.event.event_type || 'packet')}</strong></div>
                    <div><span style="color:var(--text-muted);">Ports:</span> <strong>${esc(detail.event.src_port || '—')} → ${esc(detail.event.dst_port || '—')}</strong></div>
                </div>
                <div style="font-size:11px; text-transform:uppercase; color:var(--text-muted); font-weight:600; margin-bottom:6px;">Decoded Payload:</div>
                <pre style="background:var(--bg-primary); padding:10px; border-radius:4px; border:1px solid var(--border); font-size:12px; overflow-x:auto; margin:0;">${esc(JSON.stringify(detail.event.payload, null, 2))}</pre>
                ${detail.event.raw_evidence ? `<div style="margin-top:10px; font-size:11px; text-transform:uppercase; color:var(--text-muted); font-weight:600; margin-bottom:6px;">Raw Packet / Evidence:</div>
                <pre style="background:var(--bg-primary); padding:10px; border-radius:4px; border:1px solid var(--border); font-size:12px; overflow-x:auto; margin:0;">${esc(detail.event.raw_evidence)}</pre>` : ''}
            </div>`;
        }

        if (detail.response_event) {
            html += `<div style="background:var(--bg-card); border:1px solid var(--border); border-radius:6px; padding:14px; margin-bottom:12px;">
                <div style="font-weight:600; font-size:13px; color:var(--text-primary); margin-bottom:8px;">Correlated DNS Response Event (ID: ${detail.response_event.id})</div>
                <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:10px; font-size:13px; margin-bottom:12px;">
                    <div><span style="color:var(--text-muted);">Event Type:</span> <strong>response</strong></div>
                    <div><span style="color:var(--text-muted);">Ports:</span> <strong>${esc(detail.response_event.src_port || '—')} → ${esc(detail.response_event.dst_port || '—')}</strong></div>
                    <div><span style="color:var(--text-muted);">RCODE:</span> <strong>${esc(detail.response_event.payload ? detail.response_event.payload.rcode : '—')}</strong></div>
                </div>
                <div style="font-size:11px; text-transform:uppercase; color:var(--text-muted); font-weight:600; margin-bottom:6px;">Response Payload & Answers:</div>
                <pre style="background:var(--bg-primary); padding:10px; border-radius:4px; border:1px solid var(--border); font-size:12px; overflow-x:auto; margin:0;">${esc(JSON.stringify(detail.response_event.payload, null, 2))}</pre>
            </div>`;
        }

        if (!detail.event && !detail.response_event) {
            html += `<div style="padding:14px; background:var(--bg-card); border:1px solid var(--border); border-radius:6px; color:var(--text-muted); font-size:13px;">
                Raw packet payload was discarded per database retention (older than latest 500 events). All rule findings and evidence above are fully preserved.
            </div>`;
        }
        
        document.getElementById('detail-body').innerHTML = html;
    } catch(err) {
        document.getElementById('detail-body').innerHTML = `<div style="padding:20px; color:var(--severity-high);">Failed to query database for alert details: ${esc(err.message)}</div>`;
    }
};

async function loadAlerts() {
    const protocol = document.getElementById('alert-protocol-filter').value;
    const severity = document.getElementById('alert-severity-filter').value;
    const search = document.getElementById('alert-search').value;
    
    let url = 'alerts?status=open&limit=500';
    if (protocol) url += '&protocol=' + encodeURIComponent(protocol);
    if (severity) url += '&severity=' + encodeURIComponent(severity);
    if (search) url += '&search=' + encodeURIComponent(search);
    
    const res = await api(url);
    const summary = res.summary || { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
    const activeAlerts = res.alerts || [];
    
    const summaryBar = document.getElementById('alert-summary-bar');
    if (summaryBar) {
        summaryBar.innerHTML = renderAlertSummaryBar(summary, activeAlerts.length, severity);
    }
    
    const tbody = document.querySelector('#alerts-table tbody');
    if (tbody) {
        tbody.innerHTML = renderAlertsTable(activeAlerts, false);
    }
}

async function loadClosedAlerts() {
    let url = 'alerts?status=closed&limit=500';
    const res = await api(url);
    const summary = res.summary || { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
    const closedAlerts = res.alerts || [];
    
    const summaryBar = document.getElementById('closed-alert-summary-bar');
    if (summaryBar) {
        summaryBar.innerHTML = renderAlertSummaryBar(summary, closedAlerts.length, '');
    }
    
    const tbody = document.querySelector('#closed-alerts-table tbody');
    if (tbody) {
        tbody.innerHTML = renderAlertsTable(closedAlerts, true);
    }
}

// Wire up alert filters
['alert-protocol-filter', 'alert-severity-filter'].forEach(id => {
    document.getElementById(id).addEventListener('change', loadAlerts);
});
document.getElementById('alert-search').addEventListener('input', debounce(loadAlerts, 300));

// ── Events ──
async function loadEvents() {
    const protocol = document.getElementById('event-protocol-filter').value;
    const etype = document.getElementById('event-type-filter').value;
    const search = document.getElementById('event-search').value;
    let url = 'events?limit=500';
    if (protocol) url += '&protocol=' + encodeURIComponent(protocol);
    if (etype) url += '&event_type=' + encodeURIComponent(etype);
    if (search) url += '&search=' + encodeURIComponent(search);
    
    const [events, findings] = await Promise.all([
        api(url),
        api('findings?limit=1000')
    ]);
    
    const findingsByIp = {};
    findings.forEach(f => {
        const ip = f.src_ip || 'unknown';
        if (!findingsByIp[ip]) findingsByIp[ip] = [];
        findingsByIp[ip].push(f);
    });

    const tbody = document.querySelector('#events-table tbody');
    if (events.length === 0) {
        tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No events match</td></tr>';
    } else {
        tbody.innerHTML = events.map(e => {
            const eTs = new Date(e.timestamp).getTime();
            let triggered = [];
            const hostFindings = findingsByIp[e.src_ip || 'unknown'] || [];
            hostFindings.forEach(f => {
                const start = f.window_start ? new Date(f.window_start).getTime() : new Date(f.timestamp).getTime();
                const end = f.window_end ? new Date(f.window_end).getTime() : new Date(f.timestamp).getTime();
                if (eTs >= start && eTs <= end) {
                    triggered.push(f.rule_id);
                }
            });
            triggered = Array.from(new Set(triggered));
            const badges = triggered.map(r => `<span class="badge" style="background:var(--accent); color:#000; font-size:10px;">${esc(r)}</span>`).join(' ');
            
            return `<tr onclick='showEventDetail(${JSON.stringify(e).replace(/'/g,"&#39;")})'>
                <td>${ts(e.timestamp)}</td>
                <td>${esc(e.protocol)}</td>
                <td>${esc(e.src_ip || '—')}</td>
                <td>${esc(e.dst_ip || '—')}</td>
                <td>${esc(e.event_type)}</td>
                <td title="${esc(e.payload?.qname || e.payload?.sni || '—')}">${esc(e.payload?.qname || e.payload?.sni || '—')}</td>
                <td>${esc(e.payload?.qtype || '—')}</td>
                <td>${esc(e.payload?.rcode || '—')}</td>
                <td>${badges || '<span style="color:var(--text-secondary)">—</span>'}</td>
            </tr>`;
        }).join('');
    }
}

['event-protocol-filter', 'event-type-filter'].forEach(id => {
    document.getElementById(id).addEventListener('change', loadEvents);
});
document.getElementById('event-search').addEventListener('input', debounce(loadEvents, 300));

// ── DNS Analysis ──
async function loadDNSAnalysis() {
    const dns = await api('dns/analysis');
    document.getElementById('dns-kpis').innerHTML = [
        kpi('Total Queries', dns.total_queries),
        kpi('Total Responses', dns.total_responses),
        kpi('Unique Domains', dns.unique_domains),
        kpi('NXDOMAIN Count', dns.nxdomain_count, dns.nxdomain_count > 0),
    ].join('');

    renderBarChart('dns-qtypes', dns.query_types, 'qtype', 'count');
    renderBarChart('dns-top-domains', dns.top_domains, 'domain', 'count');
    renderDonutChart('dns-severity', dns.severity_distribution, 'severity', 'count', 'Alerts');
    renderBarChart('dns-rules', dns.rule_distribution, 'rule_id', 'count');
}

// ── Rules ──
// -- Events --
window.openEventDetail = function(e) {
    document.getElementById('event-modal-body').innerHTML = `
        <div style="margin-bottom:6px;"><strong>Timestamp:</strong> ${ts(e.timestamp)}</div>
        <div style="margin-bottom:6px;"><strong>Protocol:</strong> ${esc(e.protocol)}</div>
        <div style="margin-bottom:6px;"><strong>Type:</strong> ${esc(e.event_type)}</div>
        <div style="margin-bottom:6px;"><strong>Source IP:</strong> ${esc(e.src_ip)}</div>
        <div style="margin-bottom:12px;"><strong>Destination IP:</strong> ${esc(e.dst_ip)}</div>
        <div style="margin-bottom:4px;"><strong>Payload:</strong></div>
        <pre style="background:var(--bg-primary); padding:10px; border:1px solid var(--border); border-radius:4px; overflow-x:auto; margin:0;">${esc(JSON.stringify(e.payload, null, 2))}</pre>
        ${e.raw_evidence ? `<div style="margin-top:12px; margin-bottom:4px;"><strong>Raw Evidence:</strong></div>
        <pre style="background:var(--bg-primary); padding:10px; border:1px solid var(--border); border-radius:4px; overflow-x:auto; margin:0;">${esc(e.raw_evidence)}</pre>` : ''}
    `;
    document.getElementById('event-modal').style.display = 'flex';
};

async function loadRules() {
    const [rules, wlRes] = await Promise.all([
        api('rules'),
        api('dns/whitelist').catch(() => ({ domains: [] })),
    ]);
    const whitelistedDomains = (wlRes && wlRes.domains) ? wlRes.domains : [];
    
    // We want all 6 protocols
    const protocols = ['DNS', 'TLS', 'ARP', 'DHCP', 'mDNS', 'ICMP'];
    
    // Group rules by protocol
    const ruleGroups = {
        'DNS': [], 'TLS': [], 'ARP': [], 'DHCP': [], 'mDNS': [], 'ICMP': []
    };
    
    // Assign rules to their protocol bucket (assume DNS if undefined)
    rules.forEach(r => {
        let proto = r.protocol || 'DNS';
        if (ruleGroups[proto]) {
            ruleGroups[proto].push(r);
        } else {
            ruleGroups['DNS'].push(r);
        }
    });

    let html = `
        <div style="background: rgba(88,166,255,0.1); border-left: 4px solid var(--severity-info); padding: 16px; margin-bottom: 24px; border-radius: 0 8px 8px 0;">
            <h3 style="margin-top:0; margin-bottom: 8px; color: var(--text-primary);">How Rules Work</h3>
            <p style="margin:0; font-size: 13px; color: var(--text-secondary); line-height: 1.5;">
                Rules in NTF are fully dynamic and maintain state across multiple packets. 
                Activate or deactivate them below.
            </p>
        </div>
    `;

    protocols.forEach(proto => {
        const protoRules = ruleGroups[proto];
        html += `
            <div class="protocol-dropdown" style="margin-bottom: 8px; border: 1px solid var(--border); border-radius: 8px; background: var(--bg-card); overflow: hidden;">
                <div class="protocol-header" onclick="this.nextElementSibling.style.display = this.nextElementSibling.style.display === 'none' ? 'block' : 'none'" style="padding: 16px; cursor: pointer; display: flex; justify-content: space-between; align-items: center; background: var(--bg-primary);">
                    <h3 style="margin:0; font-size: 16px; color: var(--text-primary);">${proto} Rules <span style="font-size:12px; color:var(--text-secondary); font-weight:normal; margin-left:8px;">(${protoRules.length})</span></h3>
                    <span style="color:var(--text-secondary);">▼</span>
                </div>
                <div class="protocol-rules" style="display: ${proto === 'DNS' ? 'block' : 'none'}; padding: 16px; border-top: 1px solid var(--border);">
        `;

        if (proto === 'DNS') {
            html += `
                <div style="margin-bottom: 16px; border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; background: rgba(88,166,255,0.06); display: flex; justify-content: space-between; align-items: center; gap: 12px;">
                    <div>
                        <div style="font-size: 14px; font-weight: 600; color: var(--text-primary);">Domain Whitelist</div>
                        <div style="font-size: 12px; color: var(--text-secondary); margin-top: 2px;">Suppress DNS alerts for trusted domains. <span id="dns-whitelist-count" style="color: var(--accent); font-weight: 600;">${whitelistedDomains.length} whitelisted</span></div>
                    </div>
                    <button onclick="openWhitelistModal()" style="background: var(--bg-card); color: var(--text-primary); border: 1px solid var(--border); padding: 8px 14px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 600;">Manage Whitelist</button>
                </div>
            `;
        }

        if (protoRules.length === 0) {
            html += `<p style="margin:0; font-size:13px; color:var(--text-secondary); font-style:italic;">No rules implemented for ${proto} yet.</p>`;
        } else {
            html += protoRules.map(r => {
                // Rule descriptions override
                let desc = r.description;
                if (r.rule_id === "dns_dga") desc = "Detects Domain Generation Algorithm (DGA) characteristics. Methods: _shannon_entropy(), _ngram_naturalness_score(), _vowel_consonant_ratios(), _unique_char_ratio(), _consecutive_consonant_stats(), _dictionary_coverage().";
                if (r.rule_id === "dns_nxdomain_anomaly") desc = "Detects anomalous NXDOMAIN behaviors. Methods: _count_windows() for burst volume, _first_seen_in_window() for domain distinctness, and re-uses lexical anomalies from DGA.";
                if (r.rule_id === "dns_tunneling") desc = "Detects possible DNS tunneling. Methods: regex checks (_BASE32_RE, _HEX_RE), _shannon_entropy() floor checking, _dictionary_coverage() plain-English filtering, and _is_allowlisted().";
                if (r.rule_id === "dns_unusual_query") desc = "Identifies automated scanning and enumeration via stateful tracking. Methods: _count_windows() for query volume/bursts, _first_seen_in_window() for cardinality, and RCODE parsing.";
                if (r.rule_id === "dns_suspicious_patterns") desc = "Catches specific anomalous query patterns. Methods: EDNS0 payload size evaluation, _cached_cname_chain_length(), answer IP distinctness, and _INVALID_CHARS_RE scanning.";

                return `
                <div class="rule-card" style="margin-bottom: 16px; border: 1px solid var(--border); border-radius: 8px; padding: 16px; background: var(--bg-primary);">
                    <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom: 8px;">
                        <div>
                            <h4 onclick="openRuleConfig('${r.rule_id}', '${esc(r.name)}')" title="Click to configure" style="margin:0 0 4px 0; font-size:16px; color:var(--text-primary); cursor:pointer; display:inline-block; border-bottom:1px dashed var(--text-secondary);">${esc(r.name)}</h4>
                            <div class="rule-id" style="font-family: monospace; font-size:12px; color:var(--accent);">${esc(r.rule_id)}</div>
                        </div>
                        
                        <div style="display:flex; align-items:center; gap:12px;">
                            <span class="rule-status-label" style="font-size:12px; color:var(--text-secondary); font-weight:600;">${r.enabled ? 'Active' : 'Not Active'}</span>
                            <label class="toggle-switch">
                                <input type="checkbox" ${r.enabled ? 'checked' : ''} onchange="toggleRule(this, '${r.rule_id}')">
                                <span class="toggle-slider"></span>
                            </label>
                        </div>
                    </div>
                    <p style="margin:12px 0 0 0; font-size:13px; color:var(--text-secondary); line-height:1.5;">${esc(desc)}</p>
                </div>
            `}).join('');
        }
        
        html += `
                </div>
            </div>
        `;
    });
    
    document.getElementById('rules-list').innerHTML = html;
}

window.toggleRule = async function(checkbox, ruleId) {
    const enabled = !!checkbox.checked;
    const label = checkbox.closest('div')?.querySelector('.rule-status-label');
    if (label) {
        label.textContent = enabled ? 'Active' : 'Not Active';
    }
    try {
        const res = await api('rules/toggle', 'POST', { rule_id: ruleId, enabled });
        if (res && res.error) {
            throw new Error(res.error);
        }
    } catch (err) {
        checkbox.checked = !enabled;
        if (label) {
            label.textContent = !enabled ? 'Active' : 'Not Active';
        }
        console.error('Failed to toggle rule:', err);
    }
};

function renderWhitelistModal(domains) {
    const body = document.getElementById('whitelist-modal-body');
    const countEl = document.getElementById('dns-whitelist-count');
    if (countEl) {
        countEl.textContent = `${domains.length} whitelisted`;
    }
    if (!domains || domains.length === 0) {
        body.innerHTML = `<p style="margin:0; font-size:13px; color:var(--text-secondary); font-style:italic;">No domains whitelisted yet. Add a domain above (e.g. bing.com) to suppress DNS alerts for it.</p>`;
        return;
    }
    body.innerHTML = domains.map(item => {
        const d = item.domain || item;
        return `
            <div style="display:flex; justify-content:space-between; align-items:center; padding:10px 12px; margin-bottom:8px; border:1px solid var(--border); border-radius:6px; background:var(--bg-primary);">
                <span style="font-family:monospace; font-size:13px; color:var(--text-primary);">${esc(d)}</span>
                <button onclick="removeWhitelistedDomain('${esc(d)}')" title="Remove ${esc(d)}" style="background:none; border:none; color:var(--text-secondary); font-size:20px; line-height:1; cursor:pointer; padding:0 4px;">&times;</button>
            </div>
        `;
    }).join('');
}

window.openWhitelistModal = async function() {
    const errEl = document.getElementById('whitelist-modal-error');
    if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }
    document.getElementById('whitelist-modal').style.display = 'flex';
    const res = await api('dns/whitelist').catch(() => ({ domains: [] }));
    renderWhitelistModal(res.domains || []);
    const input = document.getElementById('whitelist-domain-input');
    if (input) { input.value = ''; input.focus(); }
};

window.addWhitelistedDomain = async function() {
    const input = document.getElementById('whitelist-domain-input');
    const errEl = document.getElementById('whitelist-modal-error');
    const domain = (input?.value || '').trim();
    if (!domain) return;
    if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }
    const res = await api('dns/whitelist', 'POST', { domain });
    if (res && res.error) {
        if (errEl) { errEl.textContent = res.error; errEl.style.display = 'block'; }
        return;
    }
    if (input) input.value = '';
    renderWhitelistModal(res.domains || []);
};

window.removeWhitelistedDomain = async function(domain) {
    const res = await api('dns/whitelist/remove', 'POST', { domain });
    if (res && res.domains) {
        renderWhitelistModal(res.domains);
    }
};


const tooltips = {
    "score_threshold": "Minimum heuristic score (0.0 to 1.0) required to trigger an alert. Lower values increase sensitivity, higher values reduce false positives.",
    "weights": "Importance multipliers for detection features. All weights are auto-normalized to sum to 1.0 on save.",
    "thresholds": "Absolute cutoffs used for tagging and feature activation.",
    "window_seconds": "Duration of the sliding time window (in seconds) used to aggregate stateful host events.",
    "burst_window_seconds": "Short sub-window (in seconds) used to detect concentrated query bursts vs gradual trickle.",
    "min_samples": "Minimum number of events required within the time window before behavioral scoring activates.",
    "threshold": "Absolute event count required in the time window to trigger an alert.",
    "burst_volume_cap": "Upper count bound where burst volume is scored at maximum (1.0).",
    "allowlist_score_dampening": "Score multiplier (e.g. 0.3) applied when a domain matches known benign infrastructure.",
    "allowlist_dampening": "Score dampening multiplier applied to benign infrastructure domains.",
    "tranco_score_dampening": "Score multiplier applied if the domain appears in the top 1M Tranco popularity list.",
    "tld_frequency_default": "Default anomaly penalty score assigned to rare or unseen Top Level Domains.",
    "allowlist": "List of trusted domain suffixes exempted or dampened from detection.",
    "allowlisted_suffixes": "List of trusted domain suffixes exempted or dampened from detection.",
    "benign_suffixes": "Known benign OS and captive-portal probe suffixes that legitimately produce NXDOMAIN spikes.",
    "trusted_source_ips": "Whitelisted source IPs (e.g. internal recursive resolvers or vulnerability scanners).",
    "tunneling_qtypes": "DNS query types commonly abused for tunneling (e.g. TXT, NULL).",
    "finding_cooldown_seconds": "Minimum seconds between consecutive findings for the same entity to prevent alert storms.",
    "authorized_dhcp_servers": "List of authorized DHCP server IPs.",
    "monitored_names": "Names to monitor for poisoning/spoofing attacks.",
    "gateway_ips": "Known gateway IPs for higher-priority alerting.",
    "redundancy_protocol_dampening": "Score dampening for redundancy protocols (e.g. VRRP/HSRP).",
    "flip_count_cap": "Upper limit for MAC flip count scoring.",
    "discover_rate_cap": "Upper limit for DHCP discover rate scoring.",
};

// Sensitivity level → score_threshold mapping
const SENSITIVITY_LEVELS = [
    { level: 1, label: "Strict",      desc: "Fewest alerts, highest confidence only", threshold: 0.50 },
    { level: 2, label: "Moderate",    desc: "Reduced alerts, good confidence",        threshold: 0.42 },
    { level: 3, label: "Balanced",    desc: "Default — balanced detection",           threshold: 0.35 },
    { level: 4, label: "Sensitive",   desc: "More alerts, catches subtle threats",    threshold: 0.28 },
    { level: 5, label: "Aggressive",  desc: "Maximum detection, more false positives", threshold: 0.20 },
];

function thresholdToLevel(threshold) {
    let closest = 3;
    let minDist = Infinity;
    for (const s of SENSITIVITY_LEVELS) {
        const d = Math.abs(s.threshold - threshold);
        if (d < minDist) { minDist = d; closest = s.level; }
    }
    return closest;
}

function levelToThreshold(level) {
    const s = SENSITIVITY_LEVELS.find(x => x.level === level);
    return s ? s.threshold : 0.35;
}

function humanizeKey(key) {
    return key.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

window.openRuleConfig = async function(ruleId, ruleName) {
    document.getElementById('config-modal-title').textContent = 'Configuration for ' + ruleName;
    document.getElementById('config-modal-body').innerHTML = '<div style="color:var(--text-secondary);">Loading...</div>';
    document.getElementById('config-modal').style.display = 'flex';
    
    try {
        const configStr = await api(`rules/${ruleId}/config`);
        const config = typeof configStr === 'string' ? JSON.parse(configStr) : configStr;
        
        let html = '';
        
        // ── 1. Sensitivity Slider ──
        const currentThreshold = config.score_threshold ?? 0.35;
        const currentLevel = thresholdToLevel(currentThreshold);
        const levelInfo = SENSITIVITY_LEVELS.find(x => x.level === currentLevel);
        
        html += `
        <div style="margin-bottom:24px; padding:20px; background:var(--bg-primary); border:1px solid var(--border); border-radius:8px;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
                <h4 style="margin:0; color:var(--text-primary); font-size:15px;">Detection Sensitivity</h4>
                <span id="sens-badge" style="padding:4px 12px; border-radius:12px; font-size:12px; font-weight:600;
                    background:${currentLevel <= 2 ? 'rgba(76,175,80,0.2);color:#4caf50' : currentLevel === 3 ? 'rgba(255,193,7,0.2);color:#ffc107' : 'rgba(255,87,34,0.2);color:#ff5722'};">
                    Level ${currentLevel} — ${levelInfo.label}
                </span>
            </div>
            <input type="range" id="sens-slider" min="1" max="5" step="1" value="${currentLevel}"
                style="width:100%; accent-color:var(--accent); cursor:pointer; height:6px;"
                oninput="updateSensitivity(this.value)">
            <div style="display:flex; justify-content:space-between; font-size:11px; color:var(--text-muted); margin-top:4px;">
                <span>1 · Strict</span><span>2 · Moderate</span><span>3 · Balanced</span><span>4 · Sensitive</span><span>5 · Aggressive</span>
            </div>
            <p id="sens-desc" style="margin:8px 0 0; font-size:12px; color:var(--text-secondary);">${levelInfo.desc}</p>
            <div style="margin-top:8px; font-size:12px; color:var(--text-muted);">
                Threshold: <code id="sens-threshold" style="color:var(--accent);">${currentThreshold.toFixed(2)}</code>
            </div>
        </div>`;
        
        // ── 2. Weight Sliders ──
        const weights = config.weights;
        if (weights && typeof weights === 'object') {
            html += `
            <div style="margin-bottom:24px; padding:20px; background:var(--bg-primary); border:1px solid var(--border); border-radius:8px;">
                <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
                    <h4 style="margin:0; color:var(--text-primary); font-size:15px;">Feature Weights</h4>
                    <span id="weight-sum-badge" style="padding:4px 10px; border-radius:12px; font-size:11px; font-weight:600; background:rgba(76,175,80,0.15); color:#4caf50;">
                        Σ = 1.00
                    </span>
                </div>
                <p style="margin:0 0 16px; font-size:12px; color:var(--text-muted);">Adjust relative importance of each feature. Weights auto-normalize to 1.0 on save.</p>`;
            
            for (const [wk, wv] of Object.entries(weights)) {
                const pct = (wv * 100).toFixed(0);
                html += `
                <div style="margin-bottom:12px;" class="weight-row">
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                        <label style="font-size:13px; color:var(--text-secondary);">${humanizeKey(wk)}</label>
                        <span class="weight-val-badge" data-wkey="${esc(wk)}" style="padding:2px 8px; border-radius:8px; font-size:11px; font-weight:600; font-family:monospace;
                            background:rgba(88,166,255,0.12); color:var(--accent); min-width:38px; text-align:center;">${wv.toFixed(2)}</span>
                    </div>
                    <input type="range" class="weight-slider" data-wkey="${esc(wk)}" min="0" max="100" step="1" value="${pct}"
                        style="width:100%; accent-color:var(--accent); cursor:pointer; height:4px;"
                        oninput="updateWeightBadge(this)">
                </div>`;
            }
            html += `</div>`;
        }
        
        // ── 3. Other parameters (non-weights, non-threshold) ──
        const skipKeys = new Set(['weights', 'score_threshold', 'calibration_metadata']);
        const otherEntries = Object.entries(config).filter(([k]) => !skipKeys.has(k));
        
        if (otherEntries.length > 0) {
            html += `
            <details style="margin-bottom:24px; border:1px solid var(--border); border-radius:8px; background:var(--bg-primary);">
                <summary style="padding:16px; cursor:pointer; font-size:14px; font-weight:600; color:var(--text-primary); user-select:none;">
                    Advanced Parameters (${otherEntries.length})
                </summary>
                <div style="padding:0 16px 16px;">
                <table style="width:100%; text-align:left; border-collapse:collapse; font-size:13px;">
                <tbody>`;
            
            for (const [k, v] of otherEntries) {
                const tip = tooltips[k] || "Configuration parameter: " + k;
                const infoIcon = `<i title="${esc(tip)}" style="cursor:help; margin-left:6px; display:inline-flex; align-items:center; justify-content:center; width:14px; height:14px; background:var(--accent); color:#000; border-radius:50%; font-size:9px; font-style:normal; font-weight:bold;">i</i>`;
                
                if (typeof v === 'object' && v !== null) {
                    html += `<tr><td style="padding:12px 0; color:var(--text-secondary); border-bottom:1px solid var(--border); vertical-align:top; width:35%;"><span style="background:rgba(255,255,255,0.05); padding:3px 6px; border-radius:4px; font-family:monospace; font-size:12px;">${esc(k)}</span>${infoIcon}</td>`;
                    html += `<td style="padding:12px 0; border-bottom:1px solid var(--border);"><textarea data-key="${esc(k)}" autocomplete="off" style="width:100%; min-height:80px; background:var(--bg-card); border:1px solid var(--border); color:var(--text-primary); padding:8px; border-radius:4px; font-family:monospace; font-size:12px; resize:vertical;">${esc(JSON.stringify(v, null, 2))}</textarea></td></tr>`;
                } else {
                    html += `<tr><td style="padding:12px 0; color:var(--text-secondary); border-bottom:1px solid var(--border); vertical-align:middle; width:35%;"><span style="background:rgba(255,255,255,0.05); padding:3px 6px; border-radius:4px; font-family:monospace; font-size:12px;">${esc(k)}</span>${infoIcon}</td>`;
                    html += `<td style="padding:12px 0; border-bottom:1px solid var(--border);"><input type="text" data-key="${esc(k)}" value="${esc(v)}" autocomplete="off" style="width:100%; background:var(--bg-card); border:1px solid var(--border); color:var(--text-primary); padding:8px; border-radius:4px; font-family:monospace; font-size:12px;"/></td></tr>`;
                }
            }
            html += `</tbody></table></div></details>`;
        }
        
        // ── 4. Raw JSON (collapsed) ──
        html += `
        <details style="margin-bottom:12px; border:1px solid var(--border); border-radius:8px; background:var(--bg-primary);">
            <summary style="padding:12px 16px; cursor:pointer; font-size:13px; color:var(--text-muted); user-select:none;">
                Raw JSON View (read-only)
            </summary>
            <pre style="padding:16px; margin:0; font-size:11px; color:var(--text-secondary); overflow-x:auto; max-height:300px;">${esc(JSON.stringify(config, null, 2))}</pre>
        </details>`;
        
        document.getElementById('config-modal-body').innerHTML = html;
        
        // ── Save handler ──
        document.getElementById('config-save-btn').onclick = async () => {
            const newConfig = {};
            
            // Sensitivity → score_threshold
            const sensSlider = document.getElementById('sens-slider');
            if (sensSlider) {
                newConfig.score_threshold = levelToThreshold(parseInt(sensSlider.value));
            }
            
            // Weights — collect raw values and normalize to 1.0
            const weightSliders = document.querySelectorAll('.weight-slider');
            if (weightSliders.length > 0) {
                const rawWeights = {};
                let rawSum = 0;
                weightSliders.forEach(sl => {
                    const v = parseInt(sl.value);
                    rawWeights[sl.dataset.wkey] = v;
                    rawSum += v;
                });
                const normWeights = {};
                for (const [wk, wv] of Object.entries(rawWeights)) {
                    normWeights[wk] = rawSum > 0 ? Math.round((wv / rawSum) * 10000) / 10000 : 0;
                }
                // Fix rounding: ensure exactly 1.0
                const normVals = Object.values(normWeights);
                const normSum = normVals.reduce((a, b) => a + b, 0);
                const diff = 1.0 - normSum;
                if (Math.abs(diff) > 0.0001) {
                    const maxKey = Object.keys(normWeights).reduce((a, b) => normWeights[a] > normWeights[b] ? a : b);
                    normWeights[maxKey] = Math.round((normWeights[maxKey] + diff) * 10000) / 10000;
                }
                newConfig.weights = normWeights;
            }
            
            // Advanced params
            document.querySelectorAll('#config-modal-body details:first-of-type input, #config-modal-body details:first-of-type textarea').forEach(el => {
                const key = el.getAttribute('data-key');
                if (!key) return;
                let val = el.value;
                if (el.tagName === 'TEXTAREA') {
                    try { val = JSON.parse(val); } catch(e) {}
                } else {
                    if (!isNaN(val) && val.trim() !== '') val = Number(val);
                }
                newConfig[key] = val;
            });
            
            const btn = document.getElementById('config-save-btn');
            btn.textContent = 'Saving...';
            btn.disabled = true;
            try {
                await api(`rules/${ruleId}/config`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(newConfig)
                });
                btn.textContent = '✓ Saved';
                btn.style.background = '#4caf50';
                setTimeout(() => {
                    btn.textContent = 'Save Changes';
                    btn.style.background = '';
                    btn.disabled = false;
                    document.getElementById('config-modal').style.display = 'none';
                }, 800);
            } catch(err) {
                btn.textContent = 'Error — Retry';
                btn.style.background = '#f44336';
                btn.disabled = false;
                setTimeout(() => { btn.textContent = 'Save Changes'; btn.style.background = ''; }, 2000);
            }
        };
        
    } catch (e) {
        document.getElementById('config-modal-body').innerHTML = '<div style="color:red;">Error loading config: ' + esc(e.message) + '<br>This rule might not support dynamic configuration yet.</div>';
    }
};

// Helper: update sensitivity badge when slider moves
window.updateSensitivity = function(val) {
    const level = parseInt(val);
    const info = SENSITIVITY_LEVELS.find(x => x.level === level);
    if (!info) return;
    const badge = document.getElementById('sens-badge');
    const colors = level <= 2 ? 'background:rgba(76,175,80,0.2);color:#4caf50' : level === 3 ? 'background:rgba(255,193,7,0.2);color:#ffc107' : 'background:rgba(255,87,34,0.2);color:#ff5722';
    badge.style.cssText = `padding:4px 12px;border-radius:12px;font-size:12px;font-weight:600;${colors}`;
    badge.textContent = `Level ${level} — ${info.label}`;
    document.getElementById('sens-desc').textContent = info.desc;
    document.getElementById('sens-threshold').textContent = info.threshold.toFixed(2);
};

// Helper: update weight badge when slider moves
window.updateWeightBadge = function(slider) {
    const wk = slider.dataset.wkey;
    const badge = document.querySelector(`.weight-val-badge[data-wkey="${wk}"]`);
    if (badge) {
        const raw = parseInt(slider.value);
        // Show proportional value
        let total = 0;
        document.querySelectorAll('.weight-slider').forEach(s => total += parseInt(s.value));
        const norm = total > 0 ? (raw / total) : 0;
        badge.textContent = norm.toFixed(2);
    }
    // Update sum badge
    let total = 0;
    document.querySelectorAll('.weight-slider').forEach(s => total += parseInt(s.value));
    const sumBadge = document.getElementById('weight-sum-badge');
    if (sumBadge) {
        sumBadge.textContent = total > 0 ? 'Σ = 1.00 (auto)' : 'Σ = 0.00';
        sumBadge.style.color = total > 0 ? '#4caf50' : '#f44336';
    }
};

async function loadAbout() {
    const sys = await api('system');
    document.getElementById('system-info').innerHTML = `
        <div style="background:var(--bg-card); padding:40px; border-radius:12px; border:1px solid var(--border); text-align:center; max-width:680px; margin:0 auto; box-shadow:0 8px 24px rgba(0,0,0,0.3);">
            <h1 style="font-family:'Courier New', Courier, monospace; color:#ff5722; font-size:48px; margin-bottom:8px; text-shadow: 2px 2px 4px rgba(0,0,0,0.6); letter-spacing:4px;">NTF</h1>
            <h3 style="color:var(--text-primary); font-weight:600; font-size:20px; margin-bottom:12px; letter-spacing:1px;">No Trace Forgotten</h3>
            <p style="color:var(--text-secondary); margin-bottom:32px; font-size:14px; line-height:1.6;">
                A specialized <strong>Network Security Intelligence</strong> platform developed as a major project for <strong>USICT</strong> (University School of Information, Communication and Technology).<br><br>
                Developed By: <strong>Lucky</strong> (Project Owner)
            </p>
            
            <div style="display:grid; grid-template-columns:1fr 1fr; gap:16px; text-align:left; background:var(--bg-primary); padding:24px; border-radius:8px; border:1px solid var(--border);">
                <div class="info-item" style="border:none; padding:0; background:transparent;"><label>Current Mode</label><div class="value">${esc(sys.mode)}</div></div>
                <div class="info-item" style="border:none; padding:0; background:transparent;"><label>Active Protocol</label><div class="value">${esc(sys.active_protocol)}</div></div>
                <div class="info-item" style="border:none; padding:0; background:transparent;"><label>Detection Rules</label><div class="value">${sys.detection_rules}</div></div>
                <div class="info-item" style="border:none; padding:0; background:transparent;"><label>Storage Backend</label><div class="value">${esc(sys.storage)}</div></div>
            </div>
            
            <div style="margin-top:32px; text-align:left;">
                <label style="display:block; font-size:11px; text-transform:uppercase; color:var(--text-muted); margin-bottom:8px;">Supported Protocols</label>
                <ul class="protocol-list" style="margin-top:0;">
                    <li class="active-proto">DNS ✓</li>
                    <li class="active-proto">TLS ✓</li>
                    <li class="active-proto">ARP ✓</li>
                    <li class="active-proto">ICMP ✓</li>
                    <li class="active-proto">mDNS ✓</li>
                    <li class="active-proto">DHCP ✓</li>
                </ul>
            </div>
        </div>
    `;
}

// ──────────────────────────────────────────
// Utilities
// ──────────────────────────────────────────
function debounce(fn, ms) {
    let t;
    return function(...args) { clearTimeout(t); t = setTimeout(() => fn.apply(this, args), ms); };
}

// ──────────────────────────────────────────
// Initial load
// ──────────────────────────────────────────
loadDashboard();
