/**
 * WebGuard – Dashboard & Live Scanner Controller
 * Enterprise design system: Chart.js, polling, filtering, finding modal.
 */

/* ── Design tokens (mirrored from CSS) ── */
const DS = {
    sevHigh:   '#F08A55',
    sevMedium: '#E5B64F',
    sevLow:    '#579BE8',
    sevInfo:   '#39B88A',
    sevCrit:   '#E05252',
    accent:    '#4D91D8',
    surface:   '#171F2B',
    elevated:  '#202B39',
    border:    '#2E3B4E',
    textPrim:  '#F1F5F9',
    textSec:   '#B0BDCC',
    textMuted: '#8B9AAD',
};

const TOOLTIP_DEFAULTS = {
    backgroundColor: DS.elevated,
    titleColor:      DS.textPrim,
    bodyColor:       DS.textSec,
    borderColor:     DS.border,
    borderWidth:     1,
    padding:         10,
    cornerRadius:    5,
};

/* ── Severity Doughnut Chart ── */
function initSeverityChart(canvasId, high, med, low, info) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return null;

    const total = high + med + low + info;
    const hasData = total > 0;

    return new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: hasData ? ['High', 'Medium', 'Low', 'Info'] : ['No findings'],
            datasets: [{
                data:            hasData ? [high, med, low, info] : [1],
                backgroundColor: hasData
                    ? [DS.sevHigh, DS.sevMedium, DS.sevLow, DS.sevInfo]
                    : [DS.elevated],
                borderColor:     DS.surface,
                borderWidth:     2,
                hoverOffset:     5,
            }]
        },
        options: {
            responsive:          true,
            maintainAspectRatio: false,
            cutout:              '70%',
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color:    DS.textSec,
                        font:     { family: 'Inter', size: 12, weight: '500' },
                        boxWidth: 10,
                        padding:  14,
                        usePointStyle: true,
                        pointStyle:    'circle',
                    }
                },
                tooltip: {
                    ...TOOLTIP_DEFAULTS,
                    callbacks: {
                        label: ctx => {
                            if (!hasData) return ' No findings';
                            const pct = total > 0
                                ? Math.round((ctx.parsed / total) * 100)
                                : 0;
                            return ` ${ctx.label}: ${ctx.parsed} (${pct}%)`;
                        }
                    }
                }
            }
        }
    });
}

/* ── Vulnerability Categories Bar Chart ── */
function initVulnTypesChart(canvasId, labels, data) {
    const ctx = document.getElementById(canvasId);
    if (!ctx) return null;

    const hasData = labels.length > 0 && data.some(v => v > 0);

    /* colour palette cycles through severity colours */
    const palette = [DS.sevHigh, DS.sevMedium, DS.sevLow, DS.sevInfo, DS.accent, DS.sevCrit];
    const bgColors = (hasData ? data : [0]).map((_, i) =>
        palette[i % palette.length] + '28');   /* 28 = ~16% opacity hex */
    const borderColors = (hasData ? data : [0]).map((_, i) =>
        palette[i % palette.length]);

    return new Chart(ctx, {
        type: 'bar',
        data: {
            labels:   hasData ? labels : ['No data'],
            datasets: [{
                label:           'Occurrences',
                data:            hasData ? data : [0],
                backgroundColor: bgColors,
                borderColor:     borderColors,
                borderWidth:     1,
                borderRadius:    3,
            }]
        },
        options: {
            responsive:          true,
            maintainAspectRatio: false,
            indexAxis:           'y',
            scales: {
                x: {
                    grid:  { color: 'rgba(255,255,255,0.04)' },
                    ticks: {
                        color:    DS.textMuted,
                        font:     { family: 'Inter', size: 11 },
                        stepSize: 1,
                        precision: 0,
                    },
                    border: { color: DS.border }
                },
                y: {
                    grid:  { display: false },
                    ticks: {
                        color: DS.textSec,
                        font:  { family: 'Inter', size: 12, weight: '500' },
                    },
                    border: { color: DS.border }
                }
            },
            plugins: {
                legend: { display: false },
                tooltip: {
                    ...TOOLTIP_DEFAULTS,
                    callbacks: {
                        label: ctx => ` ${ctx.parsed.x} occurrence${ctx.parsed.x !== 1 ? 's' : ''}`
                    }
                }
            }
        }
    });
}

/* ── Live Scan Status Polling ── */
function startScanMonitor(scanId) {
    const statusText    = document.getElementById('scan-status-text');
    const pulseDot      = document.getElementById('scan-pulse-dot');
    const pagesCrawled  = document.getElementById('scan-pages-crawled');
    const formsFound    = document.getElementById('scan-forms-found');
    const terminalBody  = document.getElementById('terminal-logs');
    const downloadBtn   = document.getElementById('btn-download-pdf');
    const healthScore   = document.getElementById('scan-health-score');
    const totalFindings = document.getElementById('scan-total-findings');

    let polling = true;

    async function poll() {
        if (!polling) return;
        try {
            const resp = await fetch(`/api/scan/${scanId}/status`);
            if (!resp.ok) { setTimeout(poll, 3000); return; }
            const d = await resp.json();

            if (terminalBody && d.scan_logs) {
                terminalBody.textContent = d.scan_logs;
                terminalBody.scrollTop   = terminalBody.scrollHeight;
            }

            if (pagesCrawled)  pagesCrawled.textContent  = d.pages_crawled;
            if (formsFound)    formsFound.textContent    = d.forms_found;
            if (totalFindings) totalFindings.textContent = d.total_findings;
            if (healthScore)   healthScore.textContent   = `${d.health_score}/100`;
            if (statusText)    statusText.textContent    = d.status;

            if (d.status === 'Completed' || d.status === 'Failed') {
                polling = false;
                if (pulseDot) {
                    pulseDot.className = d.status === 'Completed'
                        ? 'pulse-dot completed'
                        : 'pulse-dot failed';
                }
                if (downloadBtn) {
                    downloadBtn.classList.remove('disabled');
                    downloadBtn.removeAttribute('disabled');
                }
                setTimeout(() => window.location.reload(), 2000);
                return;
            }
        } catch (e) {
            console.error('[WebGuard] Poll error:', e);
        }
        setTimeout(poll, 2000);
    }

    poll();
}

/* ── Findings Table Filter & Search ── */
function setupFindingsTable() {
    const searchInput   = document.getElementById('finding-search');
    const filterBtns    = document.querySelectorAll('.filter-btn');
    const rows          = document.querySelectorAll('.finding-row');

    let currentFilter = 'all';

    function apply() {
        const q = searchInput ? searchInput.value.toLowerCase() : '';
        rows.forEach(row => {
            const sev     = (row.dataset.severity || '').toLowerCase();
            const text    = row.textContent.toLowerCase();
            const sevOk   = currentFilter === 'all' || sev === currentFilter;
            const searchOk = !q || text.includes(q);
            row.style.display = (sevOk && searchOk) ? '' : 'none';
        });
    }

    filterBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            filterBtns.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            currentFilter = btn.dataset.filter.toLowerCase();
            apply();
        });
    });

    if (searchInput) searchInput.addEventListener('input', apply);
}

/* ── Finding Detail Modal ── */
function openFindingModal(btn) {
    const title      = btn.dataset.title;
    const severity   = btn.dataset.severity;
    const confidence = btn.dataset.confidence;
    const url        = btn.dataset.url;
    const param      = btn.dataset.param;
    const owasp      = btn.dataset.owasp;
    const cwe        = btn.dataset.cwe;
    const desc       = btn.dataset.desc;
    const evidence   = btn.dataset.evidence;
    const remed      = btn.dataset.remed;

    document.getElementById('modal-vuln-title').textContent = title;
    document.getElementById('modal-vuln-url').textContent   = url;
    document.getElementById('modal-vuln-param').textContent = param || '—';
    document.getElementById('modal-vuln-owasp').textContent = `${owasp}  ·  ${cwe}`;
    document.getElementById('modal-vuln-desc').textContent  = desc;
    document.getElementById('modal-vuln-remed').textContent = remed;

    const evidenceEl = document.getElementById('modal-vuln-evidence');
    const evidenceCtr = document.getElementById('modal-evidence-container');
    if (evidence && evidence.trim()) {
        evidenceEl.textContent = evidence;
        evidenceCtr.style.display = '';
    } else {
        evidenceCtr.style.display = 'none';
    }

    /* Severity badge */
    const sevEl = document.getElementById('modal-vuln-sev');
    sevEl.textContent = severity.toUpperCase();
    sevEl.className   = `badge-sev badge-${severity.toLowerCase()}`;

    /* Confidence badge */
    const confEl = document.getElementById('modal-vuln-conf');
    confEl.textContent = confidence;
    confEl.className   = confidence === 'Confirmed' ? 'badge-confirmed' : 'badge-suspected';

    new bootstrap.Modal(document.getElementById('findingDetailModal')).show();
}

/* ── Auto-init ── */
document.addEventListener('DOMContentLoaded', setupFindingsTable);
