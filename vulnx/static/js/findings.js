let findings = [];
let page = 1;
const pageSize = 8;

const body = document.getElementById('findings-body');
const cveFilter = document.getElementById('cve-filter');
const severityFilter = document.getElementById('severity-filter');
const assetFilter = document.getElementById('asset-filter');
const statusFilter = document.getElementById('status-filter');
const loadingState = document.getElementById('findings-loading');
const emptyState = document.getElementById('findings-empty');
const feedback = document.getElementById('findings-feedback');
const detailDialog = document.getElementById('finding-detail-dialog');

const VALID_STATUSES = ['Open', 'Under Review', 'Resolved'];

function getCsrfToken() {
    return document.querySelector('meta[name="csrf-token"]')?.content || '';
}

function showFeedback(message, type = 'success') {
    feedback.textContent = message;
    feedback.className = 'records-feedback ' + (type === 'error' ? 'is-error' : 'is-success');
    feedback.hidden = false;
}

function updateStats(stats) {
    if (!stats) return;
    document.getElementById('stat-findings-total').textContent = stats.total;
    document.getElementById('stat-findings-severe').textContent = stats.critical + stats.high;
    document.getElementById('stat-findings-active').textContent = stats.open + stats.under_review;
    document.getElementById('stat-findings-resolved').textContent = stats.resolved;
}

async function apiRequest(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body) headers['Content-Type'] = 'application/json';
    if (options.method && options.method !== 'GET') {
        headers['X-CSRFToken'] = getCsrfToken();
    }
    const response = await fetch(url, { ...options, headers });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
        throw new Error(data.error || 'Request failed. Please try again.');
    }
    return data;
}

function openFindingDetail(finding) {
    document.getElementById('finding-detail-title').textContent = finding.title;
    document.getElementById('detail-cve').textContent = finding.cve_id;
    const scoreText =
        finding.cvss_score !== null && finding.cvss_score !== undefined
            ? Number(finding.cvss_score).toFixed(1) +
              (finding.cvss_version ? ' (' + finding.cvss_version + ')' : '')
            : 'Not scored';
    document.getElementById('detail-cvss').textContent = scoreText;
    document.getElementById('detail-vector').textContent = finding.cvss_vector || 'Not available';
    document.getElementById('detail-classification').textContent =
        finding.classification_label || 'Potential Vulnerability';
    document.getElementById('detail-severity').textContent = finding.risk_level || finding.severity;
    document.getElementById('detail-status').textContent = finding.status;
    document.getElementById('detail-asset').textContent =
        finding.asset_name + (finding.asset_target ? ' (' + finding.asset_target + ')' : '');
    document.getElementById('detail-service').textContent =
        finding.affected_service + (finding.port_number ? ' / Port ' + finding.port_number : '');
    document.getElementById('detail-version').textContent = finding.affected_version || 'Not detected';
    document.getElementById('detail-source').textContent = finding.source;
    document.getElementById('detail-description').textContent = finding.description;
    document.getElementById('detail-remediation').textContent = finding.remediation;
    document.getElementById('detail-assessment-link').href = '/assessments/' + finding.assessment_id;
    detailDialog.showModal();
}

async function handleStatusChange(finding, selectEl) {
    const previous = finding.status;
    const nextStatus = selectEl.value;
    selectEl.disabled = true;
    try {
        const data = await apiRequest('/api/findings/' + finding.id + '/status', {
            method: 'PATCH',
            body: JSON.stringify({ status: nextStatus }),
        });
        findings = findings.map((item) => (item.id === finding.id ? data.finding : item));
        updateStats(data.stats);
        render();
        showFeedback('Updated ' + finding.cve_id + ' status to "' + nextStatus + '".');
    } catch (error) {
        selectEl.value = previous;
        showFeedback(error.message, 'error');
    } finally {
        selectEl.disabled = false;
    }
}

function render() {
    const pages = Math.max(1, Math.ceil(findings.length / pageSize));
    page = Math.min(page, pages);
    body.replaceChildren();

    findings.slice((page - 1) * pageSize, page * pageSize).forEach((finding) => {
        const row = document.createElement('tr');

        const cveCell = document.createElement('td');
        cveCell.dataset.label = 'CVE ID';
        const cveCode = document.createElement('span');
        cveCode.className = 'target-code';
        cveCode.textContent = finding.cve_id;
        cveCell.append(cveCode);
        row.append(cveCell);

        const assetCell = document.createElement('td');
        assetCell.dataset.label = 'Asset';
        assetCell.textContent = finding.asset_name;
        if (finding.asset_target) {
            const sub = document.createElement('div');
            sub.className = 'muted-text';
            sub.textContent = finding.asset_target;
            assetCell.append(sub);
        }
        row.append(assetCell);

        const serviceCell = document.createElement('td');
        serviceCell.dataset.label = 'Service';
        serviceCell.textContent =
            finding.affected_service + (finding.port_number ? ' (:' + finding.port_number + ')' : '');
        const verLine = document.createElement('div');
        verLine.className = 'muted-text';
        verLine.textContent = finding.affected_version || 'Not detected';
        serviceCell.append(verLine);
        row.append(serviceCell);

        const cvssCell = document.createElement('td');
        cvssCell.dataset.label = 'CVSS';
        const cvssBadge = document.createElement('span');
        cvssBadge.className = 'cvss-badge';
        cvssBadge.textContent =
            finding.cvss_score !== null && finding.cvss_score !== undefined
                ? Number(finding.cvss_score).toFixed(1)
                : 'Unscored';
        cvssCell.append(cvssBadge);
        if (finding.cvss_version) {
            const verTag = document.createElement('div');
            verTag.className = 'muted-text';
            verTag.textContent = finding.cvss_version;
            cvssCell.append(verTag);
        }
        row.append(cvssCell);

        const severityCell = document.createElement('td');
        severityCell.dataset.label = 'Severity';
        const riskLevel = finding.risk_level || finding.severity;
        const sevPill = document.createElement('span');
        sevPill.className = 'severity-pill severity-' + riskLevel.toLowerCase();
        sevPill.textContent = riskLevel;
        severityCell.append(sevPill);
        const classTag = document.createElement('div');
        classTag.className = 'muted-text';
        classTag.textContent = finding.verification_status || 'Potential';
        severityCell.append(classTag);
        row.append(severityCell);

        const statusCell = document.createElement('td');
        statusCell.dataset.label = 'Status';
        if (finding.can_manage) {
            const select = document.createElement('select');
            select.className = 'finding-status-select';
            select.setAttribute('aria-label', 'Update status for ' + finding.cve_id);
            VALID_STATUSES.forEach((opt) => {
                const option = new Option(opt, opt, false, opt === finding.status);
                select.add(option);
            });
            select.addEventListener('change', () => handleStatusChange(finding, select));
            statusCell.append(select);
        } else {
            const pill = document.createElement('span');
            pill.className = 'status-pill';
            pill.textContent = finding.status;
            statusCell.append(pill);
        }
        row.append(statusCell);

        const actionsCell = document.createElement('td');
        actionsCell.dataset.label = 'Actions';
        const viewBtn = document.createElement('button');
        viewBtn.type = 'button';
        viewBtn.className = 'record-button';
        viewBtn.textContent = 'Inspect';
        viewBtn.addEventListener('click', () => openFindingDetail(finding));
        actionsCell.append(viewBtn);
        row.append(actionsCell);

        body.append(row);
    });

    loadingState.hidden = true;
    emptyState.hidden = findings.length > 0;
    document.getElementById('findings-page-summary').textContent =
        'Page ' + page + ' of ' + pages + ' · ' + findings.length + ' potential findings';
    document.getElementById('findings-prev').disabled = page === 1;
    document.getElementById('findings-next').disabled = page === pages;
}

async function loadFindings() {
    loadingState.hidden = false;
    emptyState.hidden = true;
    const params = new URLSearchParams();
    if (cveFilter.value.trim()) params.set('cve', cveFilter.value.trim());
    if (severityFilter.value) params.set('severity', severityFilter.value);
    if (assetFilter.value) params.set('asset_id', assetFilter.value);
    if (statusFilter.value) params.set('status', statusFilter.value);

    try {
        const query = params.toString();
        const data = await apiRequest('/api/findings' + (query ? '?' + query : ''));
        findings = data.findings || [];
        updateStats(data.stats);
        page = 1;
        render();
    } catch (error) {
        loadingState.hidden = true;
        emptyState.hidden = false;
        showFeedback(error.message, 'error');
    }
}

document.querySelectorAll('[data-close-finding-dialog]').forEach((btn) =>
    btn.addEventListener('click', () => detailDialog.close())
);

cveFilter.addEventListener('input', loadFindings);
[severityFilter, assetFilter, statusFilter].forEach((control) =>
    control.addEventListener('change', loadFindings)
);

document.getElementById('findings-prev').addEventListener('click', () => {
    page--;
    render();
});
document.getElementById('findings-next').addEventListener('click', () => {
    page++;
    render();
});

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

loadFindings();
