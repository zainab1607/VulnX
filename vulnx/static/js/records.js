let records = [];
let page = 1;
let editingId = null;
const pageSize = 5;

const body = document.getElementById('records-body');
const search = document.getElementById('records-search');
const categoryFilter = document.getElementById('category-filter');
const severityFilter = document.getElementById('severity-filter');
const statusFilter = document.getElementById('status-filter');
const dialog = document.getElementById('record-dialog');
const viewDialog = document.getElementById('record-view-dialog');
const form = document.getElementById('record-form');
const formError = document.getElementById('record-form-error');
const saveButton = document.getElementById('save-record-button');
const feedback = document.getElementById('records-feedback');
const loadingState = document.getElementById('records-loading');
const emptyState = document.getElementById('records-empty');

function getCsrfToken() {
    return document.querySelector('meta[name="csrf-token"]')?.content || '';
}

function showFeedback(message, type = 'success') {
    feedback.textContent = message;
    feedback.className = 'records-feedback ' + (type === 'error' ? 'is-error' : 'is-success');
    feedback.hidden = false;
}

function showFormError(message) {
    if (!message) {
        formError.textContent = '';
        formError.hidden = true;
        return;
    }
    formError.textContent = message;
    formError.hidden = false;
}

function ensureCategoryOption(select, value) {
    if (!value) return;
    const exists = Array.from(select.options).some((option) => option.value === value);
    if (!exists) {
        select.add(new Option(value, value));
    }
}

async function apiRequest(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.body) {
        headers['Content-Type'] = 'application/json';
    }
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

function createBadge(text, className) {
    const badge = document.createElement('span');
    badge.className = className;
    badge.textContent = text;
    return badge;
}

function render() {
    const query = search.value.trim().toLowerCase();
    const filtered = records.filter((record) => {
        const matchesQuery =
            record.title.toLowerCase().includes(query) ||
            record.description.toLowerCase().includes(query);
        const matchesCategory = !categoryFilter.value || record.category === categoryFilter.value;
        const matchesSeverity = !severityFilter.value || record.severity === severityFilter.value;
        const matchesStatus = !statusFilter.value || record.status === statusFilter.value;
        return matchesQuery && matchesCategory && matchesSeverity && matchesStatus;
    });

    const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
    page = Math.min(page, pages);
    body.replaceChildren();

    filtered.slice((page - 1) * pageSize, page * pageSize).forEach((record) => {
        const row = document.createElement('tr');

        const titleCell = document.createElement('td');
        titleCell.dataset.label = 'Title';
        titleCell.textContent = record.title;
        row.append(titleCell);

        const categoryCell = document.createElement('td');
        categoryCell.dataset.label = 'Category';
        categoryCell.textContent = record.category;
        row.append(categoryCell);

        const severityCell = document.createElement('td');
        severityCell.dataset.label = 'Severity';
        severityCell.append(
            createBadge(record.severity, 'severity-pill severity-' + record.severity.toLowerCase())
        );
        row.append(severityCell);

        const statusCell = document.createElement('td');
        statusCell.dataset.label = 'Status';
        statusCell.append(createBadge(record.status, 'status-pill'));
        row.append(statusCell);

        const actions = document.createElement('td');
        actions.dataset.label = 'Actions';
        const actionGroup = document.createElement('div');
        actionGroup.className = 'record-actions';

        const viewBtn = document.createElement('button');
        viewBtn.type = 'button';
        viewBtn.className = 'record-button';
        viewBtn.textContent = 'View';
        viewBtn.setAttribute('aria-label', 'View ' + record.title);
        viewBtn.addEventListener('click', () => openView(record.id));
        actionGroup.append(viewBtn);

        if (record.can_edit) {
            const editBtn = document.createElement('button');
            editBtn.type = 'button';
            editBtn.className = 'record-button';
            editBtn.dataset.recordId = record.id;
            editBtn.textContent = 'Edit';
            editBtn.setAttribute('aria-label', 'Edit ' + record.title);
            editBtn.addEventListener('click', () => openForm(record));
            actionGroup.append(editBtn);

            const deleteBtn = document.createElement('button');
            deleteBtn.type = 'button';
            deleteBtn.className = 'record-button record-danger';
            deleteBtn.textContent = 'Delete';
            deleteBtn.setAttribute('aria-label', 'Delete ' + record.title);
            deleteBtn.addEventListener('click', () => handleDelete(record));
            actionGroup.append(deleteBtn);
        }

        actions.append(actionGroup);
        row.append(actions);
        body.append(row);
    });

    loadingState.hidden = true;
    emptyState.hidden = filtered.length > 0;
    document.getElementById('page-summary').textContent =
        'Page ' + page + ' of ' + pages + ' · ' + filtered.length + ' records';
    document.getElementById('previous-page').disabled = page === 1;
    document.getElementById('next-page').disabled = page === pages;
}

async function loadRecords() {
    loadingState.hidden = false;
    emptyState.hidden = true;
    try {
        const data = await apiRequest('/api/records');
        records = data.records || [];
        records.forEach((record) => {
            ensureCategoryOption(categoryFilter, record.category);
            ensureCategoryOption(form.elements.category, record.category);
        });
        render();
    } catch (error) {
        loadingState.hidden = true;
        emptyState.hidden = false;
        showFeedback(error.message, 'error');
    }
}

async function openView(recordId) {
    try {
        const data = await apiRequest('/api/records/' + recordId);
        const record = data.record;
        document.getElementById('view-dialog-title').textContent = record.title;
        document.getElementById('view-category').textContent = record.category;
        document.getElementById('view-severity').textContent = record.severity;
        document.getElementById('view-status').textContent = record.status;
        document.getElementById('view-owner').textContent = record.owner;
        document.getElementById('view-created').textContent = record.created_at;
        document.getElementById('view-description').textContent = record.description;
        viewDialog.showModal();
    } catch (error) {
        showFeedback(error.message, 'error');
    }
}

function openForm(record = null) {
    editingId = record ? record.id : null;
    form.reset();
    showFormError('');
    form.elements.title.setCustomValidity('');
    form.elements.description.setCustomValidity('');
    document.getElementById('dialog-title').textContent = record ? 'Edit record' : 'Add record';
    if (record) {
        ensureCategoryOption(form.elements.category, record.category);
        form.elements.title.value = record.title;
        form.elements.description.value = record.description;
        form.elements.category.value = record.category;
        form.elements.severity.value = record.severity;
        form.elements.status.value = record.status;
    } else {
        form.elements.severity.value = 'Medium';
        form.elements.status.value = 'Open';
    }
    dialog.showModal();
}

async function handleDelete(record) {
    if (!window.confirm('Delete record "' + record.title + '"?')) return;
    try {
        await apiRequest('/api/records/' + record.id, { method: 'DELETE' });
        records = records.filter((item) => item.id !== record.id);
        render();
        showFeedback('Record deleted.');
    } catch (error) {
        showFeedback(error.message, 'error');
    }
}

document.getElementById('add-record').addEventListener('click', () => openForm());
document.querySelectorAll('[data-close-dialog]').forEach((button) =>
    button.addEventListener('click', () => dialog.close())
);
document.querySelectorAll('[data-close-view]').forEach((button) =>
    button.addEventListener('click', () => viewDialog.close())
);

form.addEventListener('submit', async (event) => {
    event.preventDefault();
    showFormError('');

    const title = form.elements.title.value.trim();
    const description = form.elements.description.value.trim();
    if (!title) {
        form.elements.title.setCustomValidity('Enter a title.');
        form.elements.title.reportValidity();
        return;
    }
    if (!description) {
        form.elements.description.setCustomValidity('Enter a description.');
        form.elements.description.reportValidity();
        return;
    }

    const payload = {
        title,
        description,
        category: form.elements.category.value,
        severity: form.elements.severity.value,
        status: form.elements.status.value,
    };

    saveButton.disabled = true;
    try {
        const isEdit = editingId !== null;
        const data = await apiRequest(
            isEdit ? '/api/records/' + editingId : '/api/records',
            {
                method: isEdit ? 'PUT' : 'POST',
                body: JSON.stringify(payload),
            }
        );
        const saved = data.record;
        if (isEdit) {
            records = records.map((item) => (item.id === saved.id ? saved : item));
            showFeedback('Record updated.');
        } else {
            records.unshift(saved);
            showFeedback('Record added.');
        }

        ensureCategoryOption(categoryFilter, saved.category);
        search.value = '';
        categoryFilter.value = '';
        severityFilter.value = '';
        statusFilter.value = '';
        page = Math.floor(records.findIndex((item) => item.id === saved.id) / pageSize) + 1;
        dialog.close();
        render();
        const savedButton = body.querySelector('[data-record-id="' + saved.id + '"]');
        (savedButton || document.getElementById('add-record')).focus();
    } catch (error) {
        showFormError(error.message);
    } finally {
        saveButton.disabled = false;
    }
});

form.elements.title.addEventListener('input', () => form.elements.title.setCustomValidity(''));
form.elements.description.addEventListener('input', () =>
    form.elements.description.setCustomValidity('')
);

[search, categoryFilter, severityFilter, statusFilter].forEach((control) => {
    control.addEventListener(control === search ? 'input' : 'change', () => {
        page = 1;
        render();
    });
});

document.getElementById('previous-page').addEventListener('click', () => {
    page--;
    render();
});
document.getElementById('next-page').addEventListener('click', () => {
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

loadRecords();
