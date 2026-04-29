const API_BASE = '/api/v1';

const DEMO_EMAIL = `From: "PayPal Security" <security@paypa1-verify.tk>
Reply-To: support@paypal-scam.xyz
To: victim@example.com
Subject: Urgent: Your account will be suspended!

Dear Customer,

Your PayPal account has been limited. Verify immediately!

Click here: http://paypa1-verify.tk/restore

You need to confirm your password and credit card.

This is your FINAL WARNING!

PayPal Team`;

const state = {
    currentPage: 0,
    pageSize: 10,
    selectedBatchFiles: [],
    llmAvailable: false,
    currentLlmConfig: null,
    llmConfigLoaded: false,
    evaluationOverviewData: null,
    evaluationOverviewLoaded: false,
    latestBasicEvaluation: null,
    latestAblationResult: null,
    latestAnalysisResult: null,
    latestBatchResult: null,
    latestImapScanResult: null,
    lastFocusedElement: null
};

const qs = (selector, root = document) => root.querySelector(selector);
const qsa = (selector, root = document) => Array.from(root.querySelectorAll(selector));
const byId = id => document.getElementById(id);

document.addEventListener('DOMContentLoaded', () => {
    initModal();
    initDelegatedActions();
    initTabs();
    initSettingsTabs();
    initInputTabs();
    initFusionControls();
    initLLMConfig();
    initFileUpload();
    initButtons();
    initIMAP();
    initHistory();
    initEvaluation();
    initFormHelpers();
    renderBatchFileList();
    updateTextCounter();
    renderSystemStatus({ status: 'checking', llm_available: false });
});

window.addEventListener('load', () => {
    window.setTimeout(() => {
        checkHealth();
    }, 0);
});

function escapeHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function setHidden(target, hidden) {
    const element = typeof target === 'string' ? byId(target) : target;
    if (!element) return;
    element.hidden = hidden;
}

function announce(message) {
    const liveRegion = byId('appLiveRegion');
    if (!liveRegion) return;
    liveRegion.textContent = '';
    window.requestAnimationFrame(() => {
        liveRegion.textContent = message;
    });
}

function notify(message, type = 'info', title = '状态更新', duration = 3600) {
    const stack = byId('toastStack');
    if (!stack) return;

    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.innerHTML = `
        <strong>${escapeHtml(title)}</strong>
        <p>${escapeHtml(message)}</p>
    `;

    stack.appendChild(toast);
    announce(`${title}: ${message}`);

    window.setTimeout(() => {
        toast.remove();
    }, duration);
}

async function readResponseData(response) {
    const text = await response.text();
    if (!text) return {};

    try {
        return JSON.parse(text);
    } catch (error) {
        return { detail: text };
    }
}

function downloadBlob(content, fileName, type = 'text/plain;charset=utf-8') {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = fileName;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
}

function formatPercent(value) {
    return `${((Number(value) || 0) * 100).toFixed(1)}%`;
}

function formatMs(value) {
    const normalized = typeof value === 'string'
        ? value.trim().replace(/ms$/i, '').trim()
        : value;
    return `${(Number(normalized) || 0).toFixed(1)}ms`;
}

function formatDateTime(value) {
    if (!value) return '未生成';
    try {
        return new Date(value).toLocaleString();
    } catch (error) {
        return String(value);
    }
}

function sanitizeFileName(value) {
    return String(value || 'report').replace(/[\\/:*?"<>|]+/g, '_');
}

function getRiskPresentation(level) {
    const mapping = {
        high: {
            label: '高风险',
            className: 'risk-high',
            response: '建议立即隔离并核验发件源'
        },
        medium: {
            label: '中风险',
            className: 'risk-medium',
            response: '建议人工复核后再决定放行'
        },
        low: {
            label: '低风险',
            className: 'risk-low',
            response: '未见明显攻击信号，但建议保留证据'
        }
    };

    return mapping[level] || mapping.low;
}

function getTypeLabel(type) {
    const labels = {
        credential_theft: '凭证窃取',
        brand_impersonation: '品牌仿冒',
        link_manipulation: '链接欺骗',
        reply_hijack: '回复劫持',
        urgency_scam: '紧急诈骗',
        financial_fraud: '金融欺诈'
    };

    return labels[type] || type || '未知类型';
}

function getAnalysisModeLabel(result) {
    const methodLabels = {
        weighted_average: '规则 + AI（加权平均）',
        conservative: '规则 + AI（保守策略）',
        max_score: '规则 + AI（最大值）',
        llm_only: '仅 AI',
        rules_only: '仅规则'
    };

    return methodLabels[result.analysis_sources?.fusion_method] ||
        (result.analysis_sources?.llm_used ? '规则 + AI 融合' : '仅规则引擎');
}

function formatSender(source) {
    const summary = source?.email_summary || source?.imap_info || source || {};
    const fromName = summary.from_name || '';
    const fromAddress = summary.from_address || '';
    const from = summary.from || '';

    if (from) return from;
    if (fromName && fromAddress) return `${fromName} <${fromAddress}>`;
    return fromAddress || fromName || '未知发件人';
}

function getSourceLabel(result) {
    if (result.imap_info) return 'IMAP 邮箱';
    if (result.source_file) return 'EML 文件';
    if (result.email_summary?.source === 'text' || result.source === 'text') return '文本输入';
    if (result.email_summary?.source === 'eml' || result.source === 'eml') return 'EML 文件';
    if (result.email_summary?.source === 'imap' || result.source === 'imap') return '邮箱扫描';
    return '邮件检测';
}

function getRecordTitle(result) {
    return result.email_summary?.subject || result.imap_info?.subject || result.source_file || result.id || '未命名记录';
}

function getPrimarySummary(result) {
    return (result.reasons || [])[0] || result.llm_result?.analysis || '未提取到风险摘要。';
}

function getReasonGroup(reason = '') {
    const text = String(reason).toLowerCase();
    if (text.includes('链接') || text.includes('url') || text.includes('域名') || text.includes('http')) return '可疑链接';
    if (text.includes('发件') || text.includes('reply-to') || text.includes('邮箱') || text.includes('身份') || text.includes('冒充')) return '身份伪装';
    if (text.includes('密码') || text.includes('账户') || text.includes('验证') || text.includes('登录') || text.includes('敏感')) return '凭证风险';
    if (text.includes('紧急') || text.includes('立即') || text.includes('威胁') || text.includes('警告')) return '施压措辞';
    if (text.includes('附件') || text.includes('表单') || text.includes('docm') || text.includes('html')) return '载荷与附件';
    return '其他迹象';
}

function buildReasonGroups(reasons = []) {
    const groups = new Map();
    reasons.forEach(reason => {
        const key = getReasonGroup(reason);
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(reason);
    });
    return Array.from(groups.entries());
}

function initModal() {
    const modal = byId('modal');
    const closeButton = qs('.modal-close', modal);
    if (!modal || !closeButton) return;

    closeButton.addEventListener('click', closeModal);

    modal.addEventListener('cancel', event => {
        event.preventDefault();
        closeModal();
    });

    modal.addEventListener('click', event => {
        const rect = modal.getBoundingClientRect();
        const inside =
            rect.top <= event.clientY &&
            event.clientY <= rect.top + rect.height &&
            rect.left <= event.clientX &&
            event.clientX <= rect.left + rect.width;

        if (!inside) closeModal();
    });
}

function openModal(title, bodyHtml) {
    const modal = byId('modal');
    const titleEl = byId('detailModalTitle');
    const bodyEl = byId('modalBody');
    if (!modal || !titleEl || !bodyEl) return;

    state.lastFocusedElement = document.activeElement;
    titleEl.textContent = title;
    bodyEl.innerHTML = bodyHtml;

    if (typeof modal.showModal === 'function') {
        modal.showModal();
    } else {
        modal.setAttribute('open', 'open');
    }
}

function closeModal() {
    const modal = byId('modal');
    if (!modal) return;

    if (typeof modal.close === 'function') {
        modal.close();
    } else {
        modal.removeAttribute('open');
    }

    if (state.lastFocusedElement instanceof HTMLElement) {
        state.lastFocusedElement.focus();
    }
}

function initDelegatedActions() {
    document.addEventListener('click', event => {
        const button = event.target.closest('[data-action]');
        if (!button) return;

        const { action, index, id } = button.dataset;

        if (action === 'remove-batch-file') removeBatchFile(Number(index));
        if (action === 'export-analysis-json') exportAnalysisJson();
        if (action === 'export-analysis-html') exportAnalysisHtml();
        if (action === 'export-batch-json') exportBatchJson();
        if (action === 'export-batch-csv') exportBatchCsv();
        if (action === 'open-batch-detail') showBatchItemDetail(Number(index));
        if (action === 'open-history-detail') showDetail(id);
        if (action === 'open-imap-detail') showImapItemDetail(Number(index));
    });
}

function initFormHelpers() {
    byId('emailContent')?.addEventListener('input', updateTextCounter);
}

function updateTextCounter() {
    const textarea = byId('emailContent');
    const counter = byId('textCounter');
    if (!textarea || !counter) return;
    counter.textContent = `${textarea.value.trim().length} 字符`;
}

function initTabs() {
    qsa('.tab-btn').forEach(button => {
        button.addEventListener('click', () => activateMainTab(button.dataset.tab));
    });

    const active = qs('.tab-btn.active');
    if (active) activateMainTab(active.dataset.tab, false);
}

function activateMainTab(tabId, shouldAnnounce = true) {
    qsa('.tab-btn').forEach(button => {
        const active = button.dataset.tab === tabId;
        button.classList.toggle('active', active);
        button.setAttribute('aria-selected', String(active));
    });

    qsa('.tab-content').forEach(panel => {
        const active = panel.id === tabId;
        panel.classList.toggle('active', active);
        setHidden(panel, !active);
    });

    if (tabId === 'settings') activateCurrentSettingsTab();

    if (shouldAnnounce) {
        const label = qsa('.tab-btn').find(button => button.dataset.tab === tabId)?.textContent?.trim() || tabId;
        announce(`已切换到 ${label}`);
    }
}

function initSettingsTabs() {
    qsa('.settings-tab-btn').forEach(button => {
        button.addEventListener('click', () => activateSettingsTab(button.dataset.settingsTab));
    });

    const active = qs('.settings-tab-btn.active');
    if (active) activateSettingsTab(active.dataset.settingsTab, false);
}

function activateCurrentSettingsTab() {
    const active = qs('.settings-tab-btn.active');
    if (active) activateSettingsTab(active.dataset.settingsTab, false);
}

function activateSettingsTab(tabId, shouldAnnounce = true) {
    qsa('.settings-tab-btn').forEach(button => {
        const active = button.dataset.settingsTab === tabId;
        button.classList.toggle('active', active);
        button.setAttribute('aria-selected', String(active));
    });

    qsa('.settings-subtab').forEach(panel => {
        const active = panel.id === tabId;
        panel.classList.toggle('active', active);
        setHidden(panel, !active);
    });

    handleSettingsTabActivated(tabId);

    if (shouldAnnounce) {
        const label = qsa('.settings-tab-btn').find(button => button.dataset.settingsTab === tabId)?.textContent?.trim() || tabId;
        announce(`已切换到 ${label}`);
    }
}

function handleSettingsTabActivated(tabId) {
    if (tabId === 'llm-config' && !state.llmConfigLoaded) loadLLMConfig();
    if (tabId === 'history') loadHistory();
    if (tabId === 'stats') loadStats();
    if (tabId === 'evaluation') {
        if (!state.evaluationOverviewLoaded) {
            loadEvaluationOverview();
        } else {
            renderBasicEvaluationPanel();
            renderAblationPanel();
        }
    }
}

function initInputTabs() {
    qsa('.input-tab-btn').forEach(button => {
        button.addEventListener('click', () => activateInputTab(button.dataset.input));
    });

    const active = qs('.input-tab-btn.active');
    if (active) activateInputTab(active.dataset.input, false);
}

function activateInputTab(inputId, shouldAnnounce = true) {
    qsa('.input-tab-btn').forEach(button => {
        const active = button.dataset.input === inputId;
        button.classList.toggle('active', active);
        button.setAttribute('aria-selected', String(active));
    });

    qsa('.input-content').forEach(panel => {
        const active = panel.id === `${inputId}-input`;
        panel.classList.toggle('active', active);
        setHidden(panel, !active);
    });

    if (shouldAnnounce) {
        const label = qsa('.input-tab-btn').find(button => button.dataset.input === inputId)?.textContent?.trim() || inputId;
        announce(`已切换到 ${label}`);
    }
}

async function checkHealth() {
    try {
        const response = await fetch(`${API_BASE}/health`);
        const data = await readResponseData(response);

        if (!response.ok) throw new Error(data.detail || '健康检查失败');

        state.llmAvailable = !!data.llm_available;
        updateLLMUI(data);
    } catch (error) {
        console.error('health check failed:', error);
        state.llmAvailable = false;
        updateLLMUI({
            llm_available: false,
            llm_error: error.message || '健康检查失败'
        });
        notify(error.message || '健康检查失败', 'warning', '服务状态');
    }
}

function getDisplayedModelName(healthData = {}) {
    return healthData.llm_model || state.currentLlmConfig?.model || 'AI';
}

function getFusionMethodSelects() {
    return ['fusionMethod', 'imapFusionMethod']
        .map(id => byId(id))
        .filter(Boolean);
}

function updateLlmToggleCard(checkboxId, hintId, healthData) {
    const checkbox = byId(checkboxId);
    const hint = byId(hintId);
    const card = checkbox?.closest('.toggle-card');
    if (!checkbox || !hint || !card) return;

    const modelName = getDisplayedModelName(healthData);

    if (!healthData.llm_available) {
        checkbox.checked = false;
        checkbox.disabled = true;
        card.classList.add('is-disabled');
        hint.textContent = healthData.llm_error ? `当前不可用：${healthData.llm_error}` : '当前未配置可用模型。';
    } else {
        checkbox.disabled = false;
        card.classList.remove('is-disabled');
        hint.textContent = `当前使用 ${modelName} 参与语义分析。`;
    }
}

function renderSystemStatus(healthData) {
    const healthLabel = byId('serviceHealthLabel');
    const modelLabel = byId('serviceModelLabel');
    const note = byId('serviceStatusText');
    if (!healthLabel || !modelLabel || !note) return;

    healthLabel.textContent = healthData.status === 'healthy' ? '运行中' : '待检查';

    if (healthData.llm_available) {
        modelLabel.textContent = `${healthData.llm_provider || 'AI'} / ${healthData.llm_model || 'unknown'}`;
        note.textContent = 'AI 链路可用，检测、IMAP 扫描与评估实验都能使用模型辅助。';
    } else if (healthData.llm_error) {
        modelLabel.textContent = 'AI 不可用';
        note.textContent = `当前已回退到仅规则模式：${healthData.llm_error}`;
    } else {
        modelLabel.textContent = '未配置';
        note.textContent = '当前仅规则引擎可用，配置模型后可启用语义分析。';
    }
}

function updateLLMUI(healthData) {
    state.llmAvailable = !!healthData.llm_available;
    updateLlmToggleCard('useLlm', 'analyzeLlmHint', healthData);
    updateLlmToggleCard('imapUseLlm', 'imapLlmHint', healthData);

    getFusionMethodSelects().forEach(select => {
        const option = qs('option[value="llm_only"]', select);
        if (!option) return;
        option.disabled = !state.llmAvailable;
        option.textContent = state.llmAvailable ? '仅 AI' : '仅 AI（不可用）';
        if (!state.llmAvailable && select.value === 'llm_only') select.value = 'weighted_average';
    });

    renderSystemStatus(healthData);

    if (state.currentLlmConfig) {
        renderLLMConfigStatus({
            ...state.currentLlmConfig,
            llm_available: healthData.llm_available,
            llm_error: healthData.llm_error,
            model: healthData.llm_model || state.currentLlmConfig.model
        });
    }
}

function initFusionControls() {
    bindFusionControl('useLlm', 'fusionMethod');
    bindFusionControl('imapUseLlm', 'imapFusionMethod');
}

function bindFusionControl(checkboxId, selectId) {
    const checkbox = byId(checkboxId);
    const select = byId(selectId);
    if (!checkbox || !select) return;

    select.addEventListener('change', () => {
        if (select.value !== 'llm_only') return;
        if (!state.llmAvailable) {
            notify('AI 当前不可用，已自动恢复为加权平均策略。', 'warning', '融合策略');
            select.value = 'weighted_average';
            return;
        }
        checkbox.checked = true;
    });

    checkbox.addEventListener('change', () => {
        if (!checkbox.checked && select.value === 'llm_only') {
            select.value = 'weighted_average';
        }
    });
}

function initLLMConfig() {
    byId('saveLlmConfigBtn')?.addEventListener('click', saveLLMConfig);
    byId('reloadLlmConfigBtn')?.addEventListener('click', loadLLMConfig);
    byId('llmProvider')?.addEventListener('change', updateLLMPlaceholders);
}

