let assessments = [];

const form = document.getElementById('assessment-form');
const assetSelect = document.getElementById('assessment-asset');
const profileSelect = document.getElementById('assessment-profile');
const startBtn = document.getElementById('start-assessment-btn');
const progressBox = document.getElementById('assessment-progress');
const progressText = document.getElementById('assessment-progress-text');
const feedback = document.getElementById('assessments-feedback');
const latestBody = document.getElementById('latest-ports-body');
const latestEmpty = document.getElementById('latest-ports-empty');
const latestSubtitle = document.getElementById('latest-results-subtitle');
const latestDetailLink = document.getElementById('latest-detail-link');
const historyBody = document.getElementById('assessments-history-body');
const historyFilter = document.getElementById('history-status-filter');
const loadingState = document.getElementById('assessments-loading');
const emptyState = document.getElementById('assessments-empty');

function getCsrfToken() {
    return document.querySelector('meta[name="csrf-token"]')?.content || '';
}

function showFeedback(message, type = 'success') {
    feedback.textContent = message;
    feedback.className = 'records-feedback ' + (type === 'error' ? 'is-error' : 'is-success');
    feedback.hidden = false;
}

function hideFeedback() {
    feedback.hidden = true;
    feedback.textContent = '';
}

function updateStats(stats) {
    if (!stats) return;
    document.getElementById('stat-assessments-total').textContent = stats.total;
    document.getElementById('stat-assessments-completed').textContent = stats.completed;
    document.getElementById('stat-assessments-failed').textContent = stats.failed;
    document.getElementById('stat-open-ports').textContent = stats.open_ports;
}

function createPill(text, className) {
    const span = document.createElement('span');
    span.className = className;
    span.textContent = text;
    return span;
}

function renderPorts(assessment) {
    latestBody.replaceChildren();
    if (!assessment) {
        latestSubtitle.textContent = 'Run an assessment or select one from history to inspect discovered services.';
        latestDetailLink.hidden = true;
        latestEmpty.hidden = false;
        return;
    }

    latestSubtitle.textContent =
        'Assessment #' + assessment.id + ' · ' + assessment.asset_name +
        ' (' + assessment.target + ') · ' + assessment.status;
    latestDetailLink.href = '/assessments/' + assessment.id;
    latestDetailLink.hidden = false;

    const ports = assessment.ports || [];
    if (!ports.length) {
        latestEmpty.hidden = false;
        latestEmpty.querySelector('strong').textContent =
            assessment.status === 'Failed' ? 'Assessment failed' : 'No ports discovered';
        latestEmpty.querySelector('p').textContent =
            assessment.error_message || 'No matching ports were reported for this assessment.';
        return;
    }

    latestEmpty.hidden = true;
    ports.forEach((port) => {
        const row = document.createElement('tr');

        const portCell = document.createElement('td');
        portCell.dataset.label = 'Port';
        portCell.className = 'target-code';
        portCell.textContent = port.port_number;
        row.append(portCell);

        const protoCell = document.createElement('td');
        protoCell.dataset.label = 'Protocol';
        protoCell.textContent = (port.protocol || 'tcp').toUpperCase();
        row.append(protoCell);

        const stateCell = document.createElement('td');
        stateCell.dataset.label = 'State';
        stateCell.append(
            createPill(port.state, 'port-state-pill port-state-' + String(port.state || '').toLowerCase())
        );
        row.append(stateCell);

        const serviceCell = document.createElement('td');
        serviceCell.dataset.label = 'Service';
        serviceCell.textContent = port.service || 'unknown';
        row.append(serviceCell);

        const versionCell = document.createElement('td');
        versionCell.dataset.label = 'Version';
        versionCell.textContent = port.full_version || 'Not detected';
        row.append(versionCell);

        latestBody.append(row);
    });
}

function renderHistory() {
    const statusFilter = historyFilter.value;
    const filtered = assessments.filter(
        (item) => !statusFilter || item.status === statusFilter
    );

    historyBody.replaceChildren();
    filtered.forEach((item) => {
        const row = document.createElement('tr');

        const idCell = document.createElement('td');
        idCell.dataset.label = 'ID';
        idCell.textContent = '#' + item.id;
        row.append(idCell);

        const assetCell = document.createElement('td');
        assetCell.dataset.label = 'Asset';
        assetCell.textContent = item.asset_name;
        row.append(assetCell);

        const targetCell = document.createElement('td');
        targetCell.dataset.label = 'Target';
        const code = document.createElement('span');
        code.className = 'target-code';
        code.textContent = item.target;
        targetCell.append(code);
        row.append(targetCell);

        const statusCell = document.createElement('td');
        statusCell.dataset.label = 'Status';
        statusCell.append(
            createPill(item.status, 'scan-status-pill scan-status-' + item.status.toLowerCase())
        );
        row.append(statusCell);

        const portsCell = document.createElement('td');
        portsCell.dataset.label = 'Open Ports';
        portsCell.textContent = item.open_ports + ' open / ' + item.total_ports + ' total';
        row.append(portsCell);

        const startedCell = document.createElement('td');
        startedCell.dataset.label = 'Started';
        startedCell.textContent = item.started_at;
        row.append(startedCell);

        const actionsCell = document.createElement('td');
        actionsCell.dataset.label = 'Actions';
        const group = document.createElement('div');
        group.className = 'record-actions';

        const previewBtn = document.createElement('button');
        previewBtn.type = 'button';
        previewBtn.className = 'record-button';
        previewBtn.textContent = 'Preview';
        previewBtn.addEventListener('click', () => renderPorts(item));
        group.append(previewBtn);

        const detailLink = document.createElement('a');
        detailLink.className = 'record-button';
        detailLink.href = '/assessments/' + item.id;
        detailLink.textContent = 'Details';
        group.append(detailLink);

        actionsCell.append(group);
        row.append(actionsCell);
        historyBody.append(row);
    });

    loadingState.hidden = true;
    emptyState.hidden = filtered.length > 0;
}

async function loadAssessments() {
    loadingState.hidden = false;
    emptyState.hidden = true;
    try {
        const response = await fetch('/api/assessments');
        const data = await response.json().catch(() => ({}));
        if (!response.ok) {
            throw new Error(data.error || 'Failed to load assessments.');
        }
        assessments = data.assessments || [];
        updateStats(data.stats);
        renderHistory();
        renderPorts(assessments[0] || null);
    } catch (error) {
        loadingState.hidden = true;
        emptyState.hidden = false;
        showFeedback(error.message, 'error');
    }
}

form.addEventListener('submit', async (event) => {
    event.preventDefault();
    hideFeedback();

    const assetId = assetSelect.value;
    if (!assetId) {
        showFeedback('Select an authorized asset before starting an assessment.', 'error');
        return;
    }

    const selectedLabel = assetSelect.options[assetSelect.selectedIndex]?.textContent.trim() || 'selected asset';
    startBtn.disabled = true;
    assetSelect.disabled = true;
    profileSelect.disabled = true;
    progressText.textContent = 'Scanning ' + selectedLabel + ' with conservative TCP service discovery...';
    progressBox.hidden = false;

    try {
        const response = await fetch('/api/assessments', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRFToken': getCsrfToken(),
            },
            body: JSON.stringify({
                asset_id: Number(assetId),
                scan_profile: profileSelect.value,
            }),
        });
        const data = await response.json().catch(() => ({}));
        if (data.stats) updateStats(data.stats);
        if (data.assessment) {
            assessments.unshift(data.assessment);
            renderHistory();
            renderPorts(data.assessment);
        }
        if (!response.ok) {
            throw new Error(data.error || 'Assessment failed.');
        }
        const warningNote = (data.nvd_warnings && data.nvd_warnings.length)
            ? ' Note: NVD live lookup warning (' + data.nvd_warnings[0] + '); offline catalog fallback used.'
            : '';
        showFeedback(
            'Assessment #' + data.assessment.id + ' completed: ' +
            data.assessment.open_ports + ' open port(s) discovered.' + warningNote
        );
    } catch (error) {
        showFeedback(error.message, 'error');
    } finally {
        progressBox.hidden = true;
        startBtn.disabled = false;
        assetSelect.disabled = false;
        profileSelect.disabled = false;
    }
});

historyFilter.addEventListener('change', renderHistory);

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

loadAssessments();
