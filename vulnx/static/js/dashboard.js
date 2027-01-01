let data = JSON.parse(document.getElementById('dashboard-data').textContent);

const shell = document.querySelector('.dashboard-shell');
const sidebar = document.getElementById('dashboard-sidebar');
const menu = document.querySelector('.menu-toggle');
const notificationButton = document.querySelector('.notification-button[aria-controls="notifications"]');
const notifications = document.getElementById('notifications');
const search = document.getElementById('dashboard-search');
const statusDetail = document.getElementById('status-detail');
const emptyMessage = document.getElementById('search-empty');
const announcement = document.getElementById('filter-announcement');
const chart = document.getElementById('trend-chart');
const period = document.getElementById('chart-period');
const riskBarsContainer = document.getElementById('asset-risk-bars');
const refreshBtn = document.getElementById('refresh-dashboard-btn');
const errorBanner = document.getElementById('dashboard-error');
const svgNamespace = 'http://www.w3.org/2000/svg';

let selectedSeverity = null;

const RISK_BAR_COLORS = {
    Critical: '#f26d7d',
    High: '#f39c6b',
    Medium: '#f0cb6e',
    Low: '#67d9ec',
    Informational: '#9e91fa',
    Unscored: '#70819e',
    None: '#354960',
};

function closeMenu() {
    shell.classList.remove('nav-open');
    menu.setAttribute('aria-expanded', 'false');
}

function closeNotifications() {
    if (!notifications || !notificationButton) return;
    notifications.hidden = true;
    notificationButton.setAttribute('aria-expanded', 'false');
}

if (menu) {
    menu.addEventListener('click', () => {
        const open = shell.classList.toggle('nav-open');
        menu.setAttribute('aria-expanded', String(open));
    });
}

document.querySelectorAll('.dash-nav a').forEach((link) => link.addEventListener('click', closeMenu));
window.matchMedia('(min-width: 761px)').addEventListener('change', closeMenu);

if (notificationButton && notifications) {
    notificationButton.addEventListener('click', () => {
        const open = notifications.hidden;
        notifications.hidden = !open;
        notificationButton.setAttribute('aria-expanded', String(open));
    });
}

document.addEventListener('click', (event) => {
    if (!event.target.closest('.notification-wrap')) closeNotifications();
    if (sidebar && menu && !sidebar.contains(event.target) && !menu.contains(event.target)) closeMenu();
});

document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    if (shell.classList.contains('nav-open')) {
        closeMenu();
        menu.focus();
    }
    if (notifications && !notifications.hidden) {
        closeNotifications();
        notificationButton.focus();
    }
});

function applyFilters() {
    const query = search.value.trim().toLowerCase();
    const rows = Array.from(document.querySelectorAll('[data-search-row]'));
    let matches = 0;
    rows.forEach((row) => {
        const matchesSearch = row.textContent.toLowerCase().includes(query);
        const matchesSeverity =
            !selectedSeverity ||
            !row.hasAttribute('data-finding-severity') ||
            row.dataset.findingSeverity === selectedSeverity;
        row.hidden = !(matchesSearch && matchesSeverity);
        if (!row.hidden) matches++;
    });
    document.querySelectorAll('[data-empty-row]').forEach((row) => {
        row.hidden = Boolean(query || selectedSeverity);
    });
    emptyMessage.hidden = !(Boolean(query || selectedSeverity) && matches === 0);
    announcement.textContent = (query || selectedSeverity) ? matches + ' matching rows.' : '';
}

if (search) {
    search.addEventListener('input', applyFilters);
    search.addEventListener('search', applyFilters);
}

function svgElement(tag, attributes, text) {
    const element = document.createElementNS(svgNamespace, tag);
    Object.entries(attributes).forEach(([name, value]) => element.setAttribute(name, value));
    if (text !== undefined) element.textContent = text;
    return element;
}

function drawTrend() {
    const series = data[period.value] || { labels: [], values: [] };
    const width = Math.max(240, Math.round(chart.clientWidth || 520));
    const height = 200, left = 30, right = 30, top = 18, bottom = 32;
    const max = Math.max(4, Math.ceil(Math.max(...series.values, 0) / 4) * 4);
    const step = (width - left - right) / Math.max(series.values.length - 1, 1);
    const points = series.values.map((value, index) => [
        left + index * step,
        height - bottom - (value / max) * (height - top - bottom),
    ]);
    const svg = svgElement('svg', { viewBox: '0 0 ' + width + ' ' + height, 'aria-hidden': 'true' });
    for (let index = 0; index <= 4; index++) {
        const y = top + (index * (height - top - bottom)) / 4;
        const value = max * (1 - index / 4);
        svg.append(svgElement('line', { x1: left, y1: y, x2: width - right, y2: y, stroke: '#34445d' }));
        svg.append(svgElement('text', { x: 20, y: y + 4, 'text-anchor': 'end', fill: '#a9b8cc', 'font-size': 11 }, value));
    }
    svg.append(svgElement('polyline', {
        points: points.map(([x, y]) => x + ',' + y).join(' '),
        fill: 'none', stroke: '#67d9ec', 'stroke-width': 3, 'stroke-linejoin': 'round',
    }));
    points.forEach(([x, y], index) => {
        const dot = svgElement('circle', { cx: x, cy: y, r: 4, fill: '#67d9ec' });
        dot.append(svgElement('title', {}, series.labels[index] + ': ' + series.values[index]));
        svg.append(dot);
        svg.append(svgElement('text', { x, y: 191, 'text-anchor': 'middle', fill: '#a9b8cc', 'font-size': 11 }, series.labels[index]));
    });
    const caption = document.createElement('p');
    caption.className = 'chart-caption';
    const totalScans = series.values.reduce((sum, v) => sum + v, 0);
    caption.textContent = totalScans
        ? series.labels.map((label, index) => label + ': ' + series.values[index]).join(' | ')
        : 'No assessments recorded in this period yet.';
    chart.replaceChildren(svg, caption);
    chart.setAttribute('aria-label', 'Assessments over time. ' + caption.textContent);
}

function drawSeverityDonut() {
    const items = data.severity_distribution || [];
    const total = items.reduce((sum, item) => sum + item.value, 0);
    const donutTotal = document.getElementById('donut-total');
    if (donutTotal) donutTotal.textContent = total;

    let offset = 0;
    const segments = items.map((item) => {
        const start = offset;
        offset += total ? (item.value / total) * 100 : 0;
        return item.color + ' ' + start + '% ' + offset + '%';
    });
    const donut = document.getElementById('severity-donut');
    if (donut) {
        donut.style.background = total ? 'conic-gradient(' + segments.join(',') + ')' : '#34445d';
    }

    const legend = document.getElementById('severity-legend');
    if (!legend) return;
    legend.replaceChildren();
    items.forEach((item) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'legend-item';
        btn.dataset.severity = item.label;
        btn.setAttribute('aria-pressed', String(selectedSeverity === item.label));

        const dot = document.createElement('span');
        dot.className = 'legend-dot';
        dot.style.setProperty('--dot', item.color);
        const label = document.createElement('span');
        label.textContent = item.label;
        const val = document.createElement('strong');
        val.textContent = item.value;
        btn.append(dot, label, val);

        btn.addEventListener('click', () => {
            selectedSeverity = selectedSeverity === item.label ? null : item.label;
            legend.querySelectorAll('.legend-item').forEach((el) => {
                el.setAttribute('aria-pressed', String(el.dataset.severity === selectedSeverity));
            });
            statusDetail.textContent = selectedSeverity
                ? item.label + ': ' + item.value + ' finding(s) (' + (total ? (item.value / total) * 100 : 0).toFixed(1) + '%). Select again to clear.'
                : 'Select a severity tier to filter latest findings. Select again to clear.';
            applyFilters();
        });
        legend.append(btn);
    });
}

function drawAssetRiskBars() {
    if (!riskBarsContainer) return;
    const assets = data.asset_risks || [];
    riskBarsContainer.replaceChildren();
    if (!assets.length) {
        const empty = document.createElement('p');
        empty.className = 'status-detail';
        empty.textContent = 'No registered assets yet. Add an authorized asset and run an assessment to see risk distribution.';
        riskBarsContainer.append(empty);
        return;
    }

    assets.forEach((asset) => {
        const card = document.createElement('div');
        card.className = 'dash-risk-item';

        const head = document.createElement('div');
        head.className = 'dash-risk-head';
        const title = document.createElement('strong');
        title.textContent = asset.asset_name + ' (' + asset.target + ')';
        const pill = document.createElement('span');
        pill.className = 'dash-sev-pill dash-sev-' + String(asset.risk_level || 'none').toLowerCase();
        const scoreLabel = asset.risk_score !== null && asset.risk_score !== undefined
            ? Number(asset.risk_score).toFixed(1) + '/100'
            : 'Unscored';
        pill.textContent = asset.risk_level + ' · ' + scoreLabel;
        head.append(title, pill);

        const track = document.createElement('div');
        track.className = 'dash-risk-track';
        const fill = document.createElement('div');
        fill.className = 'dash-risk-fill';
        const pct = asset.risk_score !== null && asset.risk_score !== undefined
            ? Math.max(asset.active_findings > 0 ? 4 : 0, Math.min(100, asset.risk_score))
            : (asset.active_findings > 0 ? 12 : 0);
        fill.style.width = pct + '%';
        fill.style.background = RISK_BAR_COLORS[asset.risk_level] || '#67d9ec';
        track.append(fill);

        const meta = document.createElement('div');
        meta.className = 'dash-risk-meta';
        meta.textContent =
            asset.active_findings + ' active finding(s) · Peak CVSS: ' +
            (asset.max_cvss !== null && asset.max_cvss !== undefined ? Number(asset.max_cvss).toFixed(1) : 'Not scored');

        card.append(head, track, meta);
        riskBarsContainer.append(card);
    });
}

function createCell(label, content) {
    const td = document.createElement('td');
    td.dataset.label = label;
    if (content instanceof Node) {
        td.append(content);
    } else {
        td.textContent = content ?? '';
    }
    return td;
}

function createEmptyRow(colSpan, text) {
    const tr = document.createElement('tr');
    tr.setAttribute('data-empty-row', '');
    const td = document.createElement('td');
    td.colSpan = colSpan;
    td.textContent = text;
    tr.append(td);
    return tr;
}

function renderRecentAssessments(items) {
    const body = document.getElementById('recent-assessments-body');
    if (!body) return;
    body.replaceChildren();
    if (!items || !items.length) {
        body.append(createEmptyRow(5, 'No assessments yet. Run an authorized scan from Assessments.'));
        return;
    }
    items.forEach((scan) => {
        const tr = document.createElement('tr');
        tr.setAttribute('data-search-row', '');

        const link = document.createElement('a');
        link.className = 'dash-inline-link';
        link.href = '/assessments/' + scan.id;
        link.textContent = '#' + scan.id + ' · ' + scan.asset_name;

        const statusPill = document.createElement('span');
        statusPill.className = 'status-pill';
        statusPill.textContent = scan.status;

        tr.append(
            createCell('Asset', link),
            createCell('Status', statusPill),
            createCell('Open Ports', String(scan.open_ports)),
            createCell('Findings', String(scan.total_findings)),
            createCell('Date', scan.started_at || '')
        );
        body.append(tr);
    });
}

function renderLatestFindings(items) {
    const body = document.getElementById('latest-findings-body');
    if (!body) return;
    body.replaceChildren();
    if (!items || !items.length) {
        body.append(createEmptyRow(5, 'No potential findings recorded yet.'));
        return;
    }
    items.forEach((finding) => {
        const tr = document.createElement('tr');
        tr.setAttribute('data-search-row', '');
        const riskLevel = finding.risk_level || 'Unscored';
        tr.dataset.findingSeverity = riskLevel;

        const link = document.createElement('a');
        link.className = 'dash-inline-link';
        link.href = '/assessments/' + finding.assessment_id;
        link.textContent = finding.cve_id;

        const cvssText = (finding.cvss_score !== null && finding.cvss_score !== undefined)
            ? Number(finding.cvss_score).toFixed(1)
            : 'N/A';

        const sevPill = document.createElement('span');
        sevPill.className = 'dash-sev-pill dash-sev-' + riskLevel.toLowerCase();
        sevPill.textContent = riskLevel;

        const statusPill = document.createElement('span');
        statusPill.className = 'status-pill';
        statusPill.textContent = finding.status;

        tr.append(
            createCell('CVE', link),
            createCell('Asset', finding.asset_name || ''),
            createCell('CVSS', cvssText),
            createCell('Severity', sevPill),
            createCell('Status', statusPill)
        );
        body.append(tr);
    });
}

function renderRecentRecords(items) {
    const body = document.getElementById('recent-records-body');
    if (!body) return;
    body.replaceChildren();
    if (!items || !items.length) {
        body.append(createEmptyRow(5, 'No records yet.'));
        return;
    }
    items.forEach((record) => {
        const tr = document.createElement('tr');
        tr.setAttribute('data-search-row', '');

        const statusPill = document.createElement('span');
        statusPill.className = 'status-pill';
        statusPill.textContent = record.status;

        tr.append(
            createCell('Record', record.title),
            createCell('Category', record.category),
            createCell('Owner', record.owner),
            createCell('Status', statusPill),
            createCell('Created', record.created)
        );
        body.append(tr);
    });
}

function renderRecentActivity(items) {
    const body = document.getElementById('recent-activity-body');
    if (!body) return;
    body.replaceChildren();
    if (!items || !items.length) {
        body.append(createEmptyRow(4, 'No activity yet.'));
        return;
    }
    items.forEach((entry) => {
        const tr = document.createElement('tr');
        tr.setAttribute('data-search-row', '');

        const kindPill = document.createElement('span');
        kindPill.className = 'status-pill';
        kindPill.textContent = entry.kind;

        tr.append(
            createCell('Activity', entry.title),
            createCell('Member', entry.person),
            createCell('Time', entry.time),
            createCell('Type', kindPill)
        );
        body.append(tr);
    });
}

function renderNotifications(items) {
    const panel = document.getElementById('notifications');
    const countEl = document.getElementById('notification-count');
    const latest = (items || []).slice(0, 3);
    if (countEl) countEl.textContent = String(latest.length);
    if (!panel) return;
    panel.replaceChildren();
    const heading = document.createElement('strong');
    heading.textContent = 'Recent updates';
    panel.append(heading);
    if (!latest.length) {
        const p = document.createElement('p');
        p.textContent = 'No recent activity.';
        panel.append(p);
        return;
    }
    latest.forEach((entry) => {
        const p = document.createElement('p');
        p.textContent = entry.title;
        panel.append(p);
    });
}

if (refreshBtn) {
    refreshBtn.addEventListener('click', async () => {
        refreshBtn.disabled = true;
        refreshBtn.textContent = 'Refreshing…';
        if (errorBanner) errorBanner.hidden = true;
        try {
            const resp = await fetch('/api/dashboard/analytics');
            const fresh = await resp.json().catch(() => ({}));
            if (!resp.ok) throw new Error(fresh.error || 'Could not refresh dashboard analytics.');

            data = {
                weekly: fresh.weekly,
                monthly: fresh.monthly,
                severity_distribution: fresh.severity_distribution,
                asset_risks: fresh.asset_risks,
            };
            (fresh.metrics || []).forEach((m) => {
                const v = document.querySelector('[data-kpi-value="' + m.icon + '"]');
                const d = document.querySelector('[data-kpi-detail="' + m.icon + '"]');
                if (v) v.textContent = m.value;
                if (d) d.textContent = m.detail;
            });
            const sc = fresh.summary?.severity_counts || {};
            document.getElementById('sev-count-critical').textContent = sc.Critical ?? 0;
            document.getElementById('sev-count-high').textContent = sc.High ?? 0;
            document.getElementById('sev-count-medium').textContent = sc.Medium ?? 0;
            document.getElementById('sev-count-low').textContent = sc.Low ?? 0;
            document.getElementById('sev-overall-risk').textContent = fresh.summary?.overall_risk_level || 'None';

            drawTrend();
            drawSeverityDonut();
            drawAssetRiskBars();
            renderRecentAssessments(fresh.recent_assessments);
            renderLatestFindings(fresh.latest_findings);
            renderRecentRecords(fresh.records);
            renderRecentActivity(fresh.activity);
            renderNotifications(fresh.activity);
            applyFilters();
        } catch (err) {
            if (errorBanner) {
                errorBanner.textContent = err.message;
                errorBanner.hidden = false;
            }
        } finally {
            refreshBtn.disabled = false;
            refreshBtn.textContent = 'Refresh';
        }
    });
}

period.addEventListener('change', drawTrend);
window.addEventListener('resize', drawTrend);
drawTrend();
drawSeverityDonut();
drawAssetRiskBars();
