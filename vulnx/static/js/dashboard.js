
const data = JSON.parse(document.getElementById('dashboard-data').textContent);
const shell = document.querySelector('.dashboard-shell');
const menu = document.querySelector('.menu-toggle');
const notificationButton = document.querySelector('.notification-button');
const notifications = document.getElementById('notifications');

function closeMenu() {
    shell.classList.remove('nav-open');
    menu.setAttribute('aria-expanded', 'false');
}
menu.addEventListener('click', () => {
    const open = shell.classList.toggle('nav-open');
    menu.setAttribute('aria-expanded', String(open));
});
document.querySelectorAll('.dash-nav a').forEach((link) => {
    link.addEventListener('click', () => {
        document.querySelectorAll('.dash-nav a').forEach((item) => {
            item.classList.remove('active');
            item.removeAttribute('aria-current');
        });
        link.classList.add('active');
        link.setAttribute('aria-current', 'location');
        closeMenu();
    });
});
notificationButton.addEventListener('click', () => {
    notifications.hidden = !notifications.hidden;
    notificationButton.setAttribute('aria-expanded', String(!notifications.hidden));
});
document.addEventListener('click', (event) => {
    if (!event.target.closest('.notification-wrap')) {
        notifications.hidden = true;
        notificationButton.setAttribute('aria-expanded', 'false');
    }
});
document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
        closeMenu();
        notifications.hidden = true;
        notificationButton.setAttribute('aria-expanded', 'false');
    }
});

const chart = document.getElementById('trend-chart');
const period = document.getElementById('chart-period');
function drawTrend() {
    const series = data[period.value];
    const width = 520, height = 200, left = 30, right = 18, top = 18, bottom = 32;
    const max = Math.max(...series.values, 1);
    const step = (width - left - right) / Math.max(series.values.length - 1, 1);
    const points = series.values.map((value, index) => [
        left + index * step, height - bottom - value / max * (height - top - bottom)
    ]);
    const line = points.map(([x, y]) => x + ',' + y).join(' ');
    const grid = Array.from({length: 5}, (_, index) => {
        const y = top + index * (height - top - bottom) / 4;
        const value = Math.round(max * (1 - index / 4) * 10) / 10;
        return '<line x1="' + left + '" y1="' + y + '" x2="' + (width-right) + '" y2="' + y + '" stroke="#34445d"/>' +
            '<text x="20" y="' + (y+4) + '" text-anchor="end" fill="#a9b8cc" font-size="11">' + value + '</text>';
    }).join('');
    const labels = points.map(([x], index) =>
        '<text x="' + x + '" y="191" text-anchor="middle" fill="#a9b8cc" font-size="11">' + series.labels[index] + '</text>'
    ).join('');
    const dots = points.map(([x,y], index) =>
        '<circle cx="' + x + '" cy="' + y + '" r="4" fill="#67d9ec"><title>' +
        series.labels[index] + ': ' + series.values[index] + '</title></circle>'
    ).join('');
    chart.innerHTML = '<svg viewBox="0 0 520 200" aria-hidden="true">' + grid +
        '<polyline points="' + line + '" fill="none" stroke="#67d9ec" stroke-width="3" stroke-linejoin="round"/>' +
        dots + labels + '</svg><p class="chart-caption">' +
        series.labels.map((label, index) => label + ': ' + series.values[index]).join(' · ') + '</p>';
    chart.setAttribute('aria-label', 'Records created. ' + series.labels.map((label, index) => label + ': ' + series.values[index]).join(', '));
}
period.addEventListener('change', drawTrend);
drawTrend();

const total = data.status.reduce((sum, item) => sum + item.value, 0);
let offset = 0;
const segments = data.status.map((item) => {
    const start = offset;
    offset += total ? item.value / total * 100 : 0;
    return item.color + ' ' + start + '% ' + offset + '%';
});
document.querySelector('.donut').style.background = total ? 'conic-gradient(' + segments.join(',') + ')' : '#34445d';
document.querySelectorAll('.legend-item').forEach((button) => {
    button.addEventListener('click', () => {
        document.querySelectorAll('.legend-item').forEach((item) => item.setAttribute('aria-pressed', 'false'));
        button.setAttribute('aria-pressed', 'true');
        const item = data.status.find((entry) => entry.label === button.dataset.status);
        document.getElementById('status-detail').textContent =
            item.label + ': ' + item.value + ' records (' + (total ? item.value / total * 100 : 0).toFixed(1) + '%)';
    });
});

document.getElementById('dashboard-search').addEventListener('input', (event) => {
    const query = event.target.value.trim().toLowerCase();
    let matches = 0;
    document.querySelectorAll('[data-search-row]').forEach((row) => {
        const visible = row.textContent.toLowerCase().includes(query);
        row.hidden = !visible;
        if (visible) matches++;
    });
    document.getElementById('search-empty').hidden = matches > 0;
});
