let assets = [];
let page = 1;
let editingId = null;
let pendingDeleteAsset = null;
const pageSize = 6;

const body = document.getElementById('assets-body');
const search = document.getElementById('assets-search');
const typeFilter = document.getElementById('type-filter');
const environmentFilter = document.getElementById('environment-filter');
const authorizationFilter = document.getElementById('authorization-filter');
const dialog = document.getElementById('asset-dialog');
const viewDialog = document.getElementById('asset-view-dialog');
const deleteDialog = document.getElementById('asset-delete-dialog');
const form = document.getElementById('asset-form');
const formError = document.getElementById('asset-form-error');
const saveButton = document.getElementById('save-asset-button');
const confirmDeleteButton = document.getElementById('confirm-delete-asset');
const feedback = document.getElementById('assets-feedback');
const loadingState = document.getElementById('assets-loading');
const emptyState = document.getElementById('assets-empty');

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

function updateStats(stats) {
    if (!stats) return;
    document.getElementById('stat-total').textContent = stats.total;
    document.getElementById('stat-authorized').textContent = stats.authorized;
    document.getElementById('stat-pending').textContent = stats.pending;
    document.getElementById('stat-environments').textContent = stats.environments;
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

function createPill(text, className) {
    const span = document.createElement('span');
    span.className = className;
    span.textContent = text;
    return span;
}

function render() {
    const query = search.value.trim().toLowerCase();
    const filtered = assets.filter((asset) => {
        const matchesQuery =
            asset.name.toLowerCase().includes(query) ||
            asset.target.toLowerCase().includes(query) ||
            (asset.description || '').toLowerCase().includes(query);
        const matchesType = !typeFilter.value || asset.asset_type === typeFilter.value;
        const matchesEnv = !environmentFilter.value || asset.environment === environmentFilter.value;
        const matchesAuth =
            !authorizationFilter.value ||
            (authorizationFilter.value === 'authorized' && asset.is_authorized) ||
            (authorizationFilter.value === 'unauthorized' && !asset.is_authorized);
        return matchesQuery && matchesType && matchesEnv && matchesAuth;
    });

    const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
    page = Math.min(page, pages);
    body.replaceChildren();

    filtered.slice((page - 1) * pageSize, page * pageSize).forEach((asset) => {
        const row = document.createElement('tr');

        const nameCell = document.createElement('td');
        nameCell.dataset.label = 'Asset';
        nameCell.textContent = asset.name;
        row.append(nameCell);

        const targetCell = document.createElement('td');
        targetCell.dataset.label = 'Target';
        const code = document.createElement('span');
        code.className = 'target-code';
        code.textContent = asset.target;
        targetCell.append(code);
        row.append(targetCell);

        const typeCell = document.createElement('td');
        typeCell.dataset.label = 'Type';
        typeCell.textContent = asset.asset_type;
        row.append(typeCell);

        const envCell = document.createElement('td');
        envCell.dataset.label = 'Env';
        envCell.append(
            createPill(asset.environment, 'env-pill env-' + asset.environment.toLowerCase())
        );
        row.append(envCell);

        const authCell = document.createElement('td');
        authCell.dataset.label = 'Auth';
        authCell.append(
            createPill(
                asset.is_authorized ? 'Authorized' : 'Not Authorized',
                asset.is_authorized ? 'auth-pill auth-pill-authorized' : 'auth-pill auth-pill-pending'
            )
        );
        row.append(authCell);

        const actions = document.createElement('td');
        actions.dataset.label = 'Actions';
        const group = document.createElement('div');
        group.className = 'record-actions';

        const viewBtn = document.createElement('button');
        viewBtn.type = 'button';
        viewBtn.className = 'record-button';
        viewBtn.textContent = 'View';
        viewBtn.setAttribute('aria-label', 'View ' + asset.name);
        viewBtn.addEventListener('click', () => openView(asset.id));
        group.append(viewBtn);

        if (asset.can_edit) {
            const editBtn = document.createElement('button');
            editBtn.type = 'button';
            editBtn.className = 'record-button';
            editBtn.dataset.assetId = asset.id;
            editBtn.textContent = 'Edit';
            editBtn.setAttribute('aria-label', 'Edit ' + asset.name);
            editBtn.addEventListener('click', () => openForm(asset));
            group.append(editBtn);

            const deleteBtn = document.createElement('button');
            deleteBtn.type = 'button';
            deleteBtn.className = 'record-button record-danger';
            deleteBtn.textContent = 'Delete';
            deleteBtn.setAttribute('aria-label', 'Delete ' + asset.name);
            deleteBtn.addEventListener('click', () => openDeleteConfirm(asset));
            group.append(deleteBtn);
        }

        actions.append(group);
        row.append(actions);
        body.append(row);
    });

    loadingState.hidden = true;
    emptyState.hidden = filtered.length > 0;
    document.getElementById('page-summary').textContent =
        'Page ' + page + ' of ' + pages + ' · ' + filtered.length + ' assets';
    document.getElementById('previous-page').disabled = page === 1;
    document.getElementById('next-page').disabled = page === pages;
}

async function loadAssets() {
    loadingState.hidden = false;
    emptyState.hidden = true;
    try {
        const data = await apiRequest('/api/assets');
        assets = data.assets || [];
        updateStats(data.stats);
        render();
    } catch (error) {
        loadingState.hidden = true;
        emptyState.hidden = false;
        showFeedback(error.message, 'error');
    }
}

async function openView(assetId) {
    try {
        const data = await apiRequest('/api/assets/' + assetId);
        const asset = data.asset;
        document.getElementById('asset-view-title').textContent = asset.name;
        document.getElementById('view-asset-target').textContent = asset.target;
        document.getElementById('view-asset-type').textContent = asset.asset_type;
        document.getElementById('view-asset-environment').textContent = asset.environment;
        document.getElementById('view-asset-authorization').textContent = asset.is_authorized
            ? 'Authorized (Eligible for assessments)'
            : 'Not Authorized (Blocked from scanning)';
        document.getElementById('view-asset-owner').textContent = asset.owner;
        document.getElementById('view-asset-created').textContent = asset.created_at;
        document.getElementById('view-asset-description').textContent =
            asset.description || 'No description provided.';
        viewDialog.showModal();
    } catch (error) {
        showFeedback(error.message, 'error');
    }
}

function openForm(asset = null) {
    editingId = asset ? asset.id : null;
    form.reset();
    showFormError('');
    form.elements.name.setCustomValidity('');
    form.elements.target.setCustomValidity('');
    document.getElementById('asset-dialog-title').textContent = asset ? 'Edit asset' : 'Add asset';
    if (asset) {
        form.elements.name.value = asset.name;
        form.elements.target.value = asset.target;
        form.elements.asset_type.value = asset.asset_type;
        form.elements.environment.value = asset.environment;
        form.elements.description.value = asset.description || '';
        form.elements.is_authorized.checked = Boolean(asset.is_authorized);
    } else {
        form.elements.asset_type.value = 'Server';
        form.elements.environment.value = 'Lab';
        form.elements.is_authorized.checked = false;
    }
    dialog.showModal();
}

function openDeleteConfirm(asset) {
    pendingDeleteAsset = asset;
    document.getElementById('delete-asset-name').textContent = asset.name;
    document.getElementById('delete-asset-target').textContent = asset.target;
    deleteDialog.showModal();
}

confirmDeleteButton.addEventListener('click', async () => {
    if (!pendingDeleteAsset) return;
    const targetAsset = pendingDeleteAsset;
    confirmDeleteButton.disabled = true;
    try {
        const data = await apiRequest('/api/assets/' + targetAsset.id, { method: 'DELETE' });
        assets = assets.filter((item) => item.id !== targetAsset.id);
        updateStats(data.stats);
        deleteDialog.close();
        pendingDeleteAsset = null;
        render();
        showFeedback('Asset "' + targetAsset.name + '" deleted.');
    } catch (error) {
        deleteDialog.close();
        showFeedback(error.message, 'error');
    } finally {
        confirmDeleteButton.disabled = false;
    }
});

document.getElementById('add-asset').addEventListener('click', () => openForm());
document.querySelectorAll('[data-close-asset-dialog]').forEach((button) =>
    button.addEventListener('click', () => dialog.close())
);
document.querySelectorAll('[data-close-asset-view]').forEach((button) =>
    button.addEventListener('click', () => viewDialog.close())
);
document.querySelectorAll('[data-close-asset-delete]').forEach((button) =>
    button.addEventListener('click', () => {
        pendingDeleteAsset = null;
        deleteDialog.close();
    })
);

form.addEventListener('submit', async (event) => {
    event.preventDefault();
    showFormError('');

    const name = form.elements.name.value.trim();
    const target = form.elements.target.value.trim();
    if (!name) {
        form.elements.name.setCustomValidity('Enter an asset name.');
        form.elements.name.reportValidity();
        return;
    }
    if (!target) {
        form.elements.target.setCustomValidity('Enter an IP address or hostname.');
        form.elements.target.reportValidity();
        return;
    }

    const payload = {
        name,
        target,
        asset_type: form.elements.asset_type.value,
        environment: form.elements.environment.value,
        description: form.elements.description.value.trim(),
        is_authorized: form.elements.is_authorized.checked,
    };

    saveButton.disabled = true;
    try {
        const isEdit = editingId !== null;
        const data = await apiRequest(
            isEdit ? '/api/assets/' + editingId : '/api/assets',
            {
                method: isEdit ? 'PUT' : 'POST',
                body: JSON.stringify(payload),
            }
        );
        const saved = data.asset;
        if (isEdit) {
            assets = assets.map((item) => (item.id === saved.id ? saved : item));
            showFeedback('Asset "' + saved.name + '" updated.');
        } else {
            assets.unshift(saved);
            showFeedback('Asset "' + saved.name + '" added.');
        }
        updateStats(data.stats);

        search.value = '';
        typeFilter.value = '';
        environmentFilter.value = '';
        authorizationFilter.value = '';
        page = Math.floor(assets.findIndex((item) => item.id === saved.id) / pageSize) + 1;
        dialog.close();
        render();
        const savedButton = body.querySelector('[data-asset-id="' + saved.id + '"]');
        (savedButton || document.getElementById('add-asset')).focus();
    } catch (error) {
        showFormError(error.message);
    } finally {
        saveButton.disabled = false;
    }
});

form.elements.name.addEventListener('input', () => form.elements.name.setCustomValidity(''));
form.elements.target.addEventListener('input', () => form.elements.target.setCustomValidity(''));

[search, typeFilter, environmentFilter, authorizationFilter].forEach((control) => {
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

loadAssets();
