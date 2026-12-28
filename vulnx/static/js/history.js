let historyItems = JSON.parse(document.getElementById('history-initial-data').textContent);

const searchInput = document.getElementById('history-search');
const assetSelect = document.getElementById('history-asset-filter');
const statusSelect = document.getElementById('history-status-select');
const dateFromInput = document.getElementById('history-date-from');
const dateToInput = document.getElementById('history-date-to');
const feedback = document.getElementById('history-feedback');
const tableBody = document.getElementById('history-table-body');
const tableEmpty = document.getElementById('history-empty');
const timelineList = document.getElementById('history-timeline');
const timelineEmpty = document.getElementById('timeline-empty');

function showError(msg) {
    if (!msg) {
        feedback.hidden = true;
        feedback.textContent = '';
        return;
    }
    feedback.textContent = msg;
    feedback.className = 'records-feedback is-error';
    feedback.hidden = false;
}

function makeBadge(text, className) {
    const span = document.createElement('span');
    span.className = className;
    span.textContent = text;
    return span;
}

function updateSummaryCards(items) {
    document.getElementById('hist-total').textContent = items.length;
    document.getElementById('hist-completed').textContent =
        items.filter((i) => i.status === 'Completed').length;
    document.getElementById('hist-ports').textContent =
        items.reduce((sum, i) => sum + (i.total_ports || 0), 0);
    document.getElementById('hist-findings').textContent =
        items.reduce((sum, i) => sum + (i.total_findings || 0), 0);
}

function render(items) {
    updateSummaryCards(items);
    tableBody.replaceChildren();
    timelineList.replaceChildren();

    items.forEach((item) => {
        const sc = item.severity_counts || {};
        const tr = document.createElement('tr');

        const idTd = document.createElement('td');
        idTd.dataset.label = 'ID';
        idTd.className = 'target-code';
        idTd.textContent = '#' + item.id;
        tr.append(idTd);

        const assetTd = document.createElement('td');
        assetTd.dataset.label = 'Asset';
        const nameDiv = document.createElement('div');
        nameDiv.textContent = item.asset_name;
        const targetDiv = document.createElement('div');
        targetDiv.className = 'muted-text target-code';
        targetDiv.textContent = item.target;
        assetTd.append(nameDiv, targetDiv);
        tr.append(assetTd);

        const dateTd = document.createElement('td');
        dateTd.dataset.label = 'Date';
        dateTd.textContent = item.started_at;
        tr.append(dateTd);

        const statusTd = document.createElement('td');
        statusTd.dataset.label = 'Status';
        statusTd.append(
            makeBadge(item.status, 'scan-status-pill scan-status-' + item.status.toLowerCase())
        );
        tr.append(statusTd);

        const portsTd = document.createElement('td');
        portsTd.dataset.label = 'Ports';
        portsTd.textContent = item.open_ports + ' open / ' + item.total_ports;
        tr.append(portsTd);

        const findingsTd = document.createElement('td');
        findingsTd.dataset.label = 'Findings';
        const totalLine = document.createElement('div');
        totalLine.textContent = item.total_findings + ' total';
        const group = document.createElement('div');
        group.className = 'severity-mini-group';
        group.append(
            makeBadge('C:' + (sc.Critical || 0), 'sev-mini sev-mini-c'),
            makeBadge('H:' + (sc.High || 0), 'sev-mini sev-mini-h'),
            makeBadge('M:' + (sc.Medium || 0), 'sev-mini sev-mini-m'),
            makeBadge('L:' + (sc.Low || 0), 'sev-mini sev-mini-l')
        );
        findingsTd.append(totalLine, group);
        tr.append(findingsTd);

        const durTd = document.createElement('td');
        durTd.dataset.label = 'Duration';
        durTd.textContent = item.duration_label;
        tr.append(durTd);

        const actTd = document.createElement('td');
        actTd.dataset.label = 'Actions';
        const actions = document.createElement('div');
        actions.className = 'record-actions';
        const viewLink = document.createElement('a');
        viewLink.className = 'record-button';
        viewLink.href = '/assessments/' + item.id;
        viewLink.textContent = 'Details';
        actions.append(viewLink);

        const compareLink = document.createElement('a');
        compareLink.className = 'record-button';
        compareLink.href = '/history/compare?asset_id=' + item.asset_id + '&current_id=' + item.id;
        compareLink.textContent = 'Compare';
        actions.append(compareLink);

        actTd.append(actions);
        tr.append(actTd);
        tableBody.append(tr);

        // Timeline entry
        const li = document.createElement('li');
        li.className = 'timeline-item';
        const head = document.createElement('div');
        head.className = 'timeline-head';
        const title = document.createElement('strong');
        title.textContent = 'Assessment #' + item.id + ' · ' + item.asset_name + ' (' + item.target + ')';
        const right = document.createElement('div');
        right.className = 'record-actions';
        right.append(
            makeBadge(item.status, 'scan-status-pill scan-status-' + item.status.toLowerCase()),
            makeBadge(item.risk_level, 'risk-pill risk-pill-' + item.risk_level.toLowerCase())
        );
        head.append(title, right);

        const meta = document.createElement('div');
        meta.className = 'timeline-meta';
        meta.textContent =
            item.started_at +
            ' · Duration: ' + item.duration_label +
            ' · Ports: ' + item.open_ports + ' open / ' + item.total_ports +
            ' · Findings: ' + item.total_findings +
            ' (C:' + (sc.Critical || 0) + ' H:' + (sc.High || 0) + ' M:' + (sc.Medium || 0) + ' L:' + (sc.Low || 0) + ')';

        li.append(head, meta);
        timelineList.append(li);
    });

    tableEmpty.hidden = items.length > 0;
    timelineEmpty.hidden = items.length > 0;
}

async function fetchHistory() {
    showError('');
    const params = new URLSearchParams();
    if (searchInput.value.trim()) params.set('search', searchInput.value.trim());
    if (assetSelect.value) params.set('asset_id', assetSelect.value);
    if (statusSelect.value) params.set('status', statusSelect.value);
    if (dateFromInput.value) params.set('date_from', dateFromInput.value);
    if (dateToInput.value) params.set('date_to', dateToInput.value);

    try {
        const query = params.toString();
        const resp = await fetch('/api/history' + (query ? '?' + query : ''));
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.error || 'Failed to load history.');
        historyItems = data.history || [];
        render(historyItems);
    } catch (error) {
        showError(error.message);
    }
}

searchInput.addEventListener('input', fetchHistory);
[assetSelect, statusSelect, dateFromInput, dateToInput].forEach((el) =>
    el.addEventListener('change', fetchHistory)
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

render(historyItems);
