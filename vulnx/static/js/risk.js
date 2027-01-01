let overview = JSON.parse(document.getElementById('risk-initial-data').textContent);

const riskFilter = document.getElementById('rec-risk-filter');
const priorityFilter = document.getElementById('rec-priority-filter');
const statusFilter = document.getElementById('rec-status-filter');
const feedback = document.getElementById('risk-feedback');
const recDialog = document.getElementById('recommendation-dialog');

const VALID_STATUSES = ['Open', 'Under Review', 'Resolved'];

const BAR_COLORS = {
    Critical: '#f26d7d',
    High: '#f39c6b',
    Medium: '#f0cb6e',
    Low: '#67d9ec',
    Informational: '#9e91fa',
    Unscored: '#70819e',
    None: '#354960',
};

function getCsrfToken() {
    return document.querySelector('meta[name="csrf-token"]')?.content || '';
}

function showFeedback(message, type = 'success') {
    feedback.textContent = message;
    feedback.className = 'records-feedback ' + (type === 'error' ? 'is-error' : 'is-success');
    feedback.hidden = false;
}

function formatCvss(value) {
    return value !== null && value !== undefined ? Number(value).toFixed(1) : 'Not scored';
}

function formatScore(value) {
    return value !== null && value !== undefined ? Number(value).toFixed(1) + ' / 100' : 'Unscored';
}

function makePill(text, className) {
    const span = document.createElement('span');
    span.className = className;
    span.textContent = text;
    return span;
}

function priorityClass(priority) {
    if (priority.startsWith('P1')) return 'priority-pill priority-p1';
    if (priority.startsWith('P2')) return 'priority-pill priority-p2';
    if (priority.startsWith('P3')) return 'priority-pill priority-p3';
    if (priority === 'Completed') return 'priority-pill priority-completed';
    return 'priority-pill';
}

function renderSummary() {
    const s = overview.summary;
    const c = s.severity_counts;
    const ac = s.active_severity_counts;
    document.getElementById('risk-total').textContent = s.total_findings;
    document.getElementById('risk-total-detail').textContent =
        s.active_findings + ' active · ' + s.resolved_findings + ' resolved';
    document.getElementById('risk-critical').textContent = c.Critical;
    document.getElementById('risk-critical-detail').textContent = ac.Critical + ' unresolved';
    document.getElementById('risk-high').textContent = c.High;
    document.getElementById('risk-high-detail').textContent = ac.High + ' unresolved';
    document.getElementById('risk-medium').textContent = c.Medium;
    document.getElementById('risk-medium-detail').textContent = ac.Medium + ' unresolved';
    document.getElementById('risk-low').textContent = c.Low;
    document.getElementById('risk-low-detail').textContent =
        c.Informational + ' info · ' + c.Unscored + ' unscored';

    const posture = document.getElementById('risk-posture-summary');
    posture.textContent =
        'Overall Risk Level: ' + s.overall_risk_level +
        ' · Peak CVSS: ' + formatCvss(s.max_cvss) +
        (s.average_cvss !== null && s.average_cvss !== undefined
            ? ' · Avg Active CVSS: ' + Number(s.average_cvss).toFixed(1)
            : '');
}

function renderDistribution() {
    const items = overview.distribution || [];
    const total = items.reduce((sum, item) => sum + item.count, 0);
    document.getElementById('risk-donut-total').textContent = total;

    let offset = 0;
    const segments = items.map((item) => {
        const start = offset;
        offset += total ? (item.count / total) * 100 : 0;
        return item.color + ' ' + start + '% ' + offset + '%';
    });
    document.getElementById('risk-donut').style.background =
        total ? 'conic-gradient(' + segments.join(',') + ')' : '#34445d';

    const legend = document.getElementById('risk-legend');
    legend.replaceChildren();
    items.forEach((item) => {
        const row = document.createElement('div');
        row.className = 'legend-item';
        const dot = document.createElement('span');
        dot.className = 'legend-dot';
        dot.style.setProperty('--dot', item.color);
        const label = document.createElement('span');
        label.textContent = item.label;
        const pct = total ? ((item.count / total) * 100).toFixed(0) + '%' : '0%';
        const count = document.createElement('strong');
        count.textContent = item.count + ' (' + pct + ')';
        row.append(dot, label, count);
        legend.append(row);
    });
}

function renderTopAssets() {
    const container = document.getElementById('top-assets-bars');
    const top = overview.highest_risk_assets || [];
    container.replaceChildren();

    if (!top.length) {
        const empty = document.createElement('div');
        empty.className = 'records-state';
        empty.innerHTML = '<strong>No active risk detected</strong><p>All assets have zero unresolved findings.</p>';
        container.append(empty);
        return;
    }

    top.forEach((asset) => {
        const card = document.createElement('div');
        card.className = 'risk-bar-item';

        const header = document.createElement('div');
        header.className = 'risk-bar-header';
        const title = document.createElement('strong');
        title.textContent = asset.asset_name + ' (' + asset.target + ')';
        const badge = makePill(
            asset.risk_level + ' · ' + formatScore(asset.risk_score),
            'risk-pill risk-pill-' + asset.risk_level.toLowerCase()
        );
        header.append(title, badge);

        const track = document.createElement('div');
        track.className = 'risk-bar-track';
        const fill = document.createElement('div');
        fill.className = 'risk-bar-fill';
        const widthPct = asset.risk_score !== null && asset.risk_score !== undefined
            ? Math.max(4, Math.min(100, asset.risk_score))
            : 12;
        fill.style.width = widthPct + '%';
        fill.style.background = BAR_COLORS[asset.risk_level] || '#67d9ec';
        track.append(fill);

        const meta = document.createElement('div');
        meta.className = 'risk-bar-meta';
        meta.textContent =
            asset.active_findings + ' active finding(s) · Peak CVSS: ' + formatCvss(asset.max_cvss);

        card.append(header, track, meta);
        container.append(card);
    });
}

function renderAssetTable() {
    const body = document.getElementById('asset-risk-body');
    const empty = document.getElementById('asset-risk-empty');
    const rows = overview.asset_risks || [];
    body.replaceChildren();

    rows.forEach((asset) => {
        const tr = document.createElement('tr');

        const nameTd = document.createElement('td');
        nameTd.dataset.label = 'Asset';
        nameTd.textContent = asset.asset_name;
        tr.append(nameTd);

        const targetTd = document.createElement('td');
        targetTd.dataset.label = 'Target';
        targetTd.className = 'target-code';
        targetTd.textContent = asset.target;
        tr.append(targetTd);

        const envTd = document.createElement('td');
        envTd.dataset.label = 'Environment';
        envTd.append(makePill(asset.environment, 'env-pill env-' + asset.environment.toLowerCase()));
        tr.append(envTd);

        const countTd = document.createElement('td');
        countTd.dataset.label = 'Active Findings';
        countTd.textContent = asset.active_findings + ' active / ' + asset.total_findings + ' total';
        tr.append(countTd);

        const cvssTd = document.createElement('td');
        cvssTd.dataset.label = 'Peak CVSS';
        cvssTd.append(makePill(formatCvss(asset.max_cvss), 'cvss-badge'));
        tr.append(cvssTd);

        const scoreTd = document.createElement('td');
        scoreTd.dataset.label = 'Risk Score';
        scoreTd.textContent = formatScore(asset.risk_score);
        tr.append(scoreTd);

        const levelTd = document.createElement('td');
        levelTd.dataset.label = 'Risk Level';
        levelTd.append(makePill(asset.risk_level, 'risk-pill risk-pill-' + asset.risk_level.toLowerCase()));
        tr.append(levelTd);

        body.append(tr);
    });

    empty.hidden = rows.length > 0;
}

function renderAssessmentTable() {
    const body = document.getElementById('assessment-risk-body');
    const empty = document.getElementById('assessment-risk-empty');
    const rows = overview.assessment_summaries || [];
    body.replaceChildren();

    rows.forEach((item) => {
        const tr = document.createElement('tr');

        const idTd = document.createElement('td');
        idTd.dataset.label = 'Assessment';
        idTd.textContent = '#' + item.assessment_id + ' · ' + item.started_at;
        tr.append(idTd);

        const assetTd = document.createElement('td');
        assetTd.dataset.label = 'Asset';
        assetTd.textContent = item.asset_name + ' (' + item.target + ')';
        tr.append(assetTd);

        const findingsTd = document.createElement('td');
        findingsTd.dataset.label = 'Findings';
        findingsTd.textContent = item.active_findings + ' active / ' + item.total_findings + ' total';
        tr.append(findingsTd);

        const cvssTd = document.createElement('td');
        cvssTd.dataset.label = 'Peak CVSS';
        cvssTd.append(makePill(formatCvss(item.max_cvss), 'cvss-badge'));
        tr.append(cvssTd);

        const scoreTd = document.createElement('td');
        scoreTd.dataset.label = 'Risk Score';
        scoreTd.textContent = formatScore(item.risk_score);
        tr.append(scoreTd);

        const levelTd = document.createElement('td');
        levelTd.dataset.label = 'Risk Level';
        levelTd.append(makePill(item.risk_level, 'risk-pill risk-pill-' + item.risk_level.toLowerCase()));
        tr.append(levelTd);

        const actionTd = document.createElement('td');
        actionTd.dataset.label = 'Report';
        const link = document.createElement('a');
        link.className = 'record-button';
        link.href = '/assessments/' + item.assessment_id;
        link.textContent = 'View';
        actionTd.append(link);
        tr.append(actionTd);

        body.append(tr);
    });

    empty.hidden = rows.length > 0;
}

function openRecommendationModal(rec) {
    document.getElementById('rec-dialog-title').textContent = rec.title;
    document.getElementById('rec-cve').textContent = rec.cve_id || 'N/A';
    const cvssLabel =
        rec.cvss_score !== null && rec.cvss_score !== undefined
            ? Number(rec.cvss_score).toFixed(1) +
              (rec.cvss_version ? ' (' + rec.cvss_version + ')' : '')
            : 'Not scored';
    document.getElementById('rec-cvss').textContent = cvssLabel;
    document.getElementById('rec-vector').textContent = rec.cvss_vector || 'Not available';
    document.getElementById('rec-classification').textContent =
        (rec.verification_status || 'Potential') + ' Vulnerability';
    document.getElementById('rec-risk-level').textContent = rec.risk_level;
    document.getElementById('rec-priority').textContent = rec.priority;
    document.getElementById('rec-asset').textContent =
        rec.asset_name + (rec.asset_target ? ' (' + rec.asset_target + ')' : '');
    document.getElementById('rec-status').textContent = rec.status;
    document.getElementById('rec-explanation').textContent = rec.explanation;
    document.getElementById('rec-remediation').textContent = rec.remediation;
    document.getElementById('rec-assessment-link').href = '/assessments/' + rec.assessment_id;
    recDialog.showModal();
}

async function refreshOverview() {
    const resp = await fetch('/api/risk/overview');
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || 'Failed to refresh risk overview.');
    overview = data;
    renderAll();
}

async function updateRecommendationStatus(rec, selectEl) {
    const previous = rec.status;
    const nextStatus = selectEl.value;
    selectEl.disabled = true;
    try {
        const resp = await fetch('/api/findings/' + rec.finding_id + '/status', {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': getCsrfToken(),
            },
            body: JSON.stringify({ status: nextStatus }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.error || 'Status update failed.');
        await refreshOverview();
        showFeedback('Updated remediation status for ' + (rec.cve_id || rec.title) + ' to "' + nextStatus + '".');
    } catch (error) {
        selectEl.value = previous;
        showFeedback(error.message, 'error');
    } finally {
        selectEl.disabled = false;
    }
}

function renderRecommendations() {
    const body = document.getElementById('recommendations-body');
    const empty = document.getElementById('recommendations-empty');
    const recs = (overview.recommendations || []).filter((item) => {
        if (riskFilter.value && item.risk_level !== riskFilter.value) return false;
        if (priorityFilter.value && item.priority !== priorityFilter.value) return false;
        if (statusFilter.value && item.status !== statusFilter.value) return false;
        return true;
    });

    body.replaceChildren();
    recs.forEach((rec) => {
        const tr = document.createElement('tr');

        const titleTd = document.createElement('td');
        titleTd.dataset.label = 'Finding';
        const strong = document.createElement('div');
        strong.textContent = rec.title;
        titleTd.append(strong);
        const sub = document.createElement('div');
        sub.className = 'muted-text';
        sub.textContent =
            (rec.cve_id ? rec.cve_id + ' · ' : '') +
            rec.affected_service +
            ' · CVSS ' + formatCvss(rec.cvss_score);
        titleTd.append(sub);
        tr.append(titleTd);

        const assetTd = document.createElement('td');
        assetTd.dataset.label = 'Asset';
        assetTd.textContent = rec.asset_name;
        tr.append(assetTd);

        const riskTd = document.createElement('td');
        riskTd.dataset.label = 'Risk Level';
        riskTd.append(makePill(rec.risk_level, 'risk-pill risk-pill-' + rec.risk_level.toLowerCase()));
        tr.append(riskTd);

        const prioTd = document.createElement('td');
        prioTd.dataset.label = 'Priority';
        prioTd.append(makePill(rec.priority, priorityClass(rec.priority)));
        tr.append(prioTd);

        const statusTd = document.createElement('td');
        statusTd.dataset.label = 'Status';
        if (rec.can_manage) {
            const select = document.createElement('select');
            select.className = 'finding-status-select';
            select.setAttribute('aria-label', 'Remediation status for ' + rec.title);
            VALID_STATUSES.forEach((opt) => select.add(new Option(opt, opt, false, opt === rec.status)));
            select.addEventListener('change', () => updateRecommendationStatus(rec, select));
            statusTd.append(select);
        } else {
            statusTd.append(makePill(rec.status, 'status-pill'));
        }
        tr.append(statusTd);

        const actionTd = document.createElement('td');
        actionTd.dataset.label = 'Details';
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'record-button';
        btn.textContent = 'View Plan';
        btn.addEventListener('click', () => openRecommendationModal(rec));
        actionTd.append(btn);
        tr.append(actionTd);

        body.append(tr);
    });

    empty.hidden = recs.length > 0;
}

function renderAll() {
    renderSummary();
    renderDistribution();
    renderTopAssets();
    renderAssetTable();
    renderAssessmentTable();
    renderRecommendations();
}

[riskFilter, priorityFilter, statusFilter].forEach((el) =>
    el.addEventListener('change', renderRecommendations)
);

document.querySelectorAll('[data-close-rec-dialog]').forEach((btn) =>
    btn.addEventListener('click', () => recDialog.close())
);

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

renderAll();
