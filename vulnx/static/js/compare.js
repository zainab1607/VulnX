const bootstrap = JSON.parse(document.getElementById('compare-bootstrap').textContent);
const allAssessments = bootstrap.assessments || [];

const form = document.getElementById('compare-form');
const assetSelect = document.getElementById('compare-asset');
const baselineSelect = document.getElementById('compare-baseline');
const currentSelect = document.getElementById('compare-current');
const errorBox = document.getElementById('compare-error');
const resultsContainer = document.getElementById('compare-results');
const portsBody = document.getElementById('cmp-ports-body');
const findingsBody = document.getElementById('cmp-findings-body');

function showError(message) {
    if (!message) {
        errorBox.hidden = true;
        errorBox.textContent = '';
        return;
    }
    errorBox.textContent = message;
    errorBox.hidden = false;
}

function makeDiffPill(label, variant) {
    const span = document.createElement('span');
    span.className = 'diff-pill diff-' + variant;
    span.textContent = label;
    return span;
}

function formatScore(val) {
    return val !== null && val !== undefined ? Number(val).toFixed(1) : 'Unscored';
}

function formatCvss(val) {
    return val !== null && val !== undefined ? Number(val).toFixed(1) : 'Not scored';
}

function populateScanDropdowns(assetId, preBase = '', preCurr = '') {
    baselineSelect.innerHTML = '<option value="">Select baseline scan...</option>';
    currentSelect.innerHTML = '<option value="">Select newer scan...</option>';

    const matching = allAssessments.filter((item) => String(item.asset_id) === String(assetId));
    matching.forEach((item) => {
        const label = '#' + item.id + ' · ' + item.started_at + ' (' + item.status + ')';
        baselineSelect.add(new Option(label, String(item.id)));
        currentSelect.add(new Option(label, String(item.id)));
    });

    if (preBase) baselineSelect.value = String(preBase);
    if (preCurr) currentSelect.value = String(preCurr);
    if (!baselineSelect.value && matching.length >= 2) {
        // Default: older as baseline, newest as current
        currentSelect.value = preCurr || String(matching[0].id);
        const other = matching.find((m) => String(m.id) !== currentSelect.value);
        if (other) baselineSelect.value = String(other.id);
    }
}

function renderComparison(data) {
    showError('');
    resultsContainer.hidden = false;

    const base = data.baseline;
    const curr = data.current;
    const rc = data.risk_comparison;
    const counts = data.summary_counts;

    document.getElementById('cmp-base-title').textContent =
        'Assessment #' + base.id + ' · ' + base.asset_name;
    document.getElementById('cmp-base-meta').textContent =
        base.target + ' · ' + base.started_at + ' · ' + base.status;
    document.getElementById('cmp-base-score').textContent = formatScore(rc.baseline_score);
    document.getElementById('cmp-base-level').textContent = rc.baseline_level;
    document.getElementById('cmp-base-ports').textContent = base.open_ports + ' / ' + base.total_ports;
    document.getElementById('cmp-base-findings').textContent = base.total_findings;

    document.getElementById('cmp-curr-title').textContent =
        'Assessment #' + curr.id + ' · ' + curr.asset_name;
    document.getElementById('cmp-curr-meta').textContent =
        curr.target + ' · ' + curr.started_at + ' · ' + curr.status;
    document.getElementById('cmp-curr-score').textContent = formatScore(rc.current_score);
    document.getElementById('cmp-curr-level').textContent = rc.current_level;
    document.getElementById('cmp-curr-ports').textContent = curr.open_ports + ' / ' + curr.total_ports;
    document.getElementById('cmp-curr-findings').textContent = curr.total_findings;

    const deltaText =
        rc.score_delta !== null && rc.score_delta !== undefined
            ? (rc.score_delta > 0 ? '+' : '') + Number(rc.score_delta).toFixed(1)
            : 'Unscored';
    document.getElementById('cmp-risk-delta').textContent = deltaText;
    document.getElementById('cmp-risk-trend').textContent =
        'Trend: ' + rc.trend + ' (' + rc.baseline_level + ' → ' + rc.current_level + ')';

    const totalPortChanges = counts.new_ports + counts.removed_ports + counts.changed_services;
    document.getElementById('cmp-port-delta').textContent = totalPortChanges;
    document.getElementById('cmp-port-detail').textContent =
        counts.new_ports + ' new · ' + counts.removed_ports + ' removed · ' + counts.changed_services + ' changed';
    document.getElementById('cmp-new-findings').textContent = counts.new_findings;
    document.getElementById('cmp-resolved-findings').textContent = counts.resolved_findings;

    // Ports diff table
    portsBody.replaceChildren();
    const portRows = [
        ...data.ports.new.map((p) => ({ kind: 'New', variant: 'new', port: p, before: null, after: p })),
        ...data.ports.removed.map((p) => ({ kind: 'Removed', variant: 'removed', port: p, before: p, after: null })),
        ...data.ports.changed.map((c) => ({ kind: 'Changed', variant: 'changed', port: c.after, before: c.before, after: c.after })),
        ...data.ports.unchanged.map((p) => ({ kind: 'Unchanged', variant: 'unchanged', port: p, before: p, after: p })),
    ];

    if (!portRows.length) {
        portsBody.innerHTML = '<tr><td colspan="4" class="records-state">No ports recorded in either assessment.</td></tr>';
    } else {
        portRows.forEach((entry) => {
            const tr = document.createElement('tr');
            const c1 = document.createElement('td');
            c1.dataset.label = 'Change';
            c1.append(makeDiffPill(entry.kind, entry.variant));
            const c2 = document.createElement('td');
            c2.dataset.label = 'Port';
            c2.className = 'target-code';
            c2.textContent = entry.port.port_number + '/' + String(entry.port.protocol || 'tcp').toUpperCase();
            const c3 = document.createElement('td');
            c3.dataset.label = 'Baseline';
            c3.textContent = entry.before
                ? entry.before.service + ' (' + entry.before.state + ') · ' + entry.before.full_version
                : 'Not detected';
            const c4 = document.createElement('td');
            c4.dataset.label = 'Comparison';
            c4.textContent = entry.after
                ? entry.after.service + ' (' + entry.after.state + ') · ' + entry.after.full_version
                : 'No longer detected';
            tr.append(c1, c2, c3, c4);
            portsBody.append(tr);
        });
    }

    // Findings diff table
    findingsBody.replaceChildren();
    const findingRows = [
        ...data.findings.new.map((f) => ({
            kind: 'New',
            variant: 'new',
            cve: f.cve_id,
            title: f.title,
            svc: f.affected_service + (f.port_number ? ' (:' + f.port_number + ')' : ''),
            sev: f.risk_level + ' · CVSS ' + formatCvss(f.cvss_score),
            note: 'Newly mapped in comparison scan',
        })),
        ...data.findings.resolved.map((f) => ({
            kind: 'Resolved',
            variant: 'removed',
            cve: f.cve_id,
            title: f.title,
            svc: f.affected_service + (f.port_number ? ' (:' + f.port_number + ')' : ''),
            sev: f.risk_level + ' · CVSS ' + formatCvss(f.cvss_score),
            note: f.resolution_reason || 'Resolved',
        })),
        ...data.findings.severity_changed.map((f) => ({
            kind: 'Severity Changed',
            variant: 'changed',
            cve: f.cve_id,
            title: f.title,
            svc: f.affected_service + (f.port_number ? ' (:' + f.port_number + ')' : ''),
            sev: f.before_risk_level + ' (' + formatCvss(f.before_cvss) + ') → ' + f.after_risk_level + ' (' + formatCvss(f.after_cvss) + ')',
            note: 'CVSS / severity shifted between scans',
        })),
        ...data.findings.unchanged.map((f) => ({
            kind: 'Unchanged',
            variant: 'unchanged',
            cve: f.cve_id,
            title: f.title,
            svc: f.affected_service + (f.port_number ? ' (:' + f.port_number + ')' : ''),
            sev: f.risk_level + ' · CVSS ' + formatCvss(f.cvss_score),
            note: 'Present in both scans (' + f.status + ')',
        })),
    ];

    if (!findingRows.length) {
        findingsBody.innerHTML = '<tr><td colspan="5" class="records-state">No vulnerability findings recorded in either assessment.</td></tr>';
    } else {
        findingRows.forEach((entry) => {
            const tr = document.createElement('tr');
            const c1 = document.createElement('td');
            c1.dataset.label = 'Change';
            c1.append(makeDiffPill(entry.kind, entry.variant));
            const c2 = document.createElement('td');
            c2.dataset.label = 'CVE';
            const code = document.createElement('div');
            code.className = 'target-code';
            code.textContent = entry.cve;
            const title = document.createElement('div');
            title.className = 'muted-text';
            title.textContent = entry.title;
            c2.append(code, title);
            const c3 = document.createElement('td');
            c3.dataset.label = 'Service';
            c3.textContent = entry.svc;
            const c4 = document.createElement('td');
            c4.dataset.label = 'Severity';
            c4.textContent = entry.sev;
            const c5 = document.createElement('td');
            c5.dataset.label = 'Notes';
            c5.textContent = entry.note;
            tr.append(c1, c2, c3, c4, c5);
            findingsBody.append(tr);
        });
    }
}

assetSelect.addEventListener('change', () => {
    populateScanDropdowns(assetSelect.value);
    resultsContainer.hidden = true;
    showError('');
});

form.addEventListener('submit', async (event) => {
    event.preventDefault();
    showError('');
    if (!baselineSelect.value || !currentSelect.value) {
        showError('Select both a baseline assessment and a comparison assessment.');
        return;
    }
    try {
        const params = new URLSearchParams({
            baseline_id: baselineSelect.value,
            current_id: currentSelect.value,
        });
        const resp = await fetch('/api/history/compare?' + params.toString());
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.error || 'Comparison failed.');
        renderComparison(data);
        const url = '/history/compare?asset_id=' + encodeURIComponent(assetSelect.value) + '&' + params.toString();
        window.history.replaceState(null, '', url);
    } catch (error) {
        resultsContainer.hidden = true;
        showError(error.message);
    }
});

if (bootstrap.selected_asset_id) {
    assetSelect.value = String(bootstrap.selected_asset_id);
    populateScanDropdowns(
        bootstrap.selected_asset_id,
        bootstrap.selected_baseline_id,
        bootstrap.selected_current_id
    );
}
if (bootstrap.comparison) {
    renderComparison(bootstrap.comparison);
}

const shell = document.querySelector('.dashboard-shell');
const menu = document.querySelector('.menu-toggle');
function closeMenu() {
    shell.classList.remove('nav-open');
    menu.setAttribute('aria-expanded', 'false');
}
menu.addEventListener('click', () => {
    menu.setAttribute('aria-expanded', String(shell.classList.toggle('nav-open')));
});
document.addEventListener('click', (event) => {
    if (!event.target.closest('.dash-sidebar') && !menu.contains(event.target)) closeMenu();
});
document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeMenu();
});
