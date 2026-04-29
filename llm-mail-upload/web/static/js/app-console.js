function initHistory() {
    byId('refreshHistory')?.addEventListener('click', loadHistory);
    byId('clearHistory')?.addEventListener('click', clearHistoryRecords);
    byId('historyFilter')?.addEventListener('change', () => {
        state.currentPage = 0;
        loadHistory();
    });
    byId('prevPage')?.addEventListener('click', () => {
        if (state.currentPage > 0) {
            state.currentPage -= 1;
            loadHistory();
        }
    });
    byId('nextPage')?.addEventListener('click', () => {
        state.currentPage += 1;
        loadHistory();
    });
}

async function clearHistoryRecords() {
    if (!window.confirm('确定清空所有历史记录？此操作不可恢复。')) return;

    try {
        const response = await fetch(`${API_BASE}/history`, { method: 'DELETE' });
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '清空历史失败');

        state.currentPage = 0;
        notify(`已删除 ${Number(data.deleted_count) || 0} 条记录。`, 'success', '历史记录');
        loadHistory();
        loadStats();
    } catch (error) {
        notify(error.message || '清空历史失败', 'error', '历史记录');
    }
}

function historySourceLabel(source) {
    if (source === 'text') return '文本检测';
    if (source === 'eml') return 'EML 文件';
    if (source === 'imap') return '邮箱扫描';
    return source || '未知来源';
}

async function loadHistory() {
    const list = byId('historyList');
    const filter = byId('historyFilter')?.value;
    if (!list) return;

    list.innerHTML = '<p class="loading-text">加载中...</p>';

    let url = `${API_BASE}/history?limit=${state.pageSize}&offset=${state.currentPage * state.pageSize}`;
    if (filter) url += `&risk_level=${filter}`;

    try {
        const response = await fetch(url);
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || `HTTP ${response.status}`);

        const records = Array.isArray(data.records) ? data.records : [];
        const prevButton = byId('prevPage');
        const nextButton = byId('nextPage');
        const pageInfo = byId('pageInfo');

        if (!records.length) {
            if (state.currentPage > 0) {
                state.currentPage -= 1;
                loadHistory();
                return;
            }
            list.innerHTML = '<div class="empty-state-note">暂无历史记录。</div>';
            if (prevButton) prevButton.disabled = true;
            if (nextButton) nextButton.disabled = true;
            if (pageInfo) pageInfo.textContent = '第 1 页';
            return;
        }

        list.innerHTML = records.map(record => {
            const risk = getRiskPresentation(record.risk_level);
            const id = record.analysis_id || record.id || '';
            return `
                <article class="history-card">
                    <div class="history-main">
                        <div class="history-subject">${escapeHtml(record.subject || '(无主题)')}</div>
                        <div class="history-meta">
                            <span>${escapeHtml(formatSender(record))}</span>
                            <span>${escapeHtml(historySourceLabel(record.source))}</span>
                            <span>${escapeHtml(formatDateTime(record.timestamp))}</span>
                        </div>
                        <p class="history-summary">${escapeHtml(record.summary || '未生成摘要。')}</p>
                    </div>
                    <div class="history-side">
                        <span class="risk-chip ${risk.className}">${escapeHtml(risk.label)}</span>
                        <strong>${Number(record.risk_score) || 0} 分</strong>
                        <button class="btn-tertiary" type="button" data-action="open-history-detail" data-id="${escapeHtml(id)}">查看详情</button>
                    </div>
                </article>
            `;
        }).join('');

        if (pageInfo) {
            const totalPages = Math.max(1, Math.ceil((Number(data.total) || 0) / state.pageSize));
            pageInfo.textContent = `第 ${state.currentPage + 1} 页 / 共 ${totalPages} 页`;
        }
        if (prevButton) prevButton.disabled = state.currentPage === 0;
        if (nextButton) nextButton.disabled = (state.currentPage + 1) * state.pageSize >= (Number(data.total) || 0);
    } catch (error) {
        console.error('loadHistory failed:', error);
        list.innerHTML = `<div class="empty-state-note">加载失败：${escapeHtml(error.message || '未知错误')}</div>`;
    }
}

async function showDetail(id) {
    if (!id) return;

    try {
        const response = await fetch(`${API_BASE}/history/${id}`);
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '加载详情失败');
        state.latestAnalysisResult = data;
        openModal(getRecordTitle(data), buildAnalysisBody(data));
    } catch (error) {
        notify(error.message || '加载详情失败', 'error', '历史记录');
    }
}

async function loadStats() {
    const container = byId('statsContent');
    if (!container) return;
    container.innerHTML = '<p class="loading-text">加载中...</p>';

    try {
        const response = await fetch(`${API_BASE}/statistics`);
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '加载统计失败');

        const total = Number(data.total_analyses) || 0;
        const high = Number(data.risk_distribution?.high) || 0;
        const medium = Number(data.risk_distribution?.medium) || 0;
        const low = Number(data.risk_distribution?.low) || 0;
        const avg = Number(data.average_score || 0).toFixed(1);
        const usage = Number(data.llm_usage_rate || 0).toFixed(1);
        const safeTotal = Math.max(total, 1);

        container.innerHTML = `
            <div class="stats-grid">
                <article class="stat-card"><span class="stat-label">总分析数</span><span class="stat-value">${total}</span></article>
                <article class="stat-card"><span class="stat-label">平均分</span><span class="stat-value">${avg}</span></article>
                <article class="stat-card"><span class="stat-label">AI 使用率</span><span class="stat-value">${usage}%</span></article>
            </div>
            <div class="stats-breakdown">
                <article class="distribution-card">
                    <div class="distribution-head"><span>高风险邮件</span><strong>${high}</strong></div>
                    <div class="distribution-track"><span class="distribution-fill risk-high" style="width:${(high / safeTotal) * 100}%"></span></div>
                </article>
                <article class="distribution-card">
                    <div class="distribution-head"><span>中风险邮件</span><strong>${medium}</strong></div>
                    <div class="distribution-track"><span class="distribution-fill risk-medium" style="width:${(medium / safeTotal) * 100}%"></span></div>
                </article>
                <article class="distribution-card">
                    <div class="distribution-head"><span>低风险邮件</span><strong>${low}</strong></div>
                    <div class="distribution-track"><span class="distribution-fill risk-low" style="width:${(low / safeTotal) * 100}%"></span></div>
                </article>
            </div>
        `;
    } catch (error) {
        console.error('loadStats failed:', error);
        container.innerHTML = `<div class="empty-state-note">加载失败：${escapeHtml(error.message || '未知错误')}</div>`;
    }
}

function maybeRefreshConsoleData() {
    const active = qs('.settings-tab-btn.active')?.dataset.settingsTab;
    if (active === 'history') loadHistory();
    if (active === 'stats') loadStats();
}

function initEvaluation() {
    byId('runRulesEvalBtn')?.addEventListener('click', () => runBasicEvaluation(false));
    byId('runLlmEvalBtn')?.addEventListener('click', () => runBasicEvaluation(true));
    byId('runAblationBtn')?.addEventListener('click', runAblationExperiment);
}

async function loadEvaluationOverview() {
    const overview = byId('evaluationOverview');
    if (!overview) return;
    overview.innerHTML = '<p class="loading-text">正在读取评估环境...</p>';

    try {
        const response = await fetch(`${API_BASE}/evaluation/overview`);
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '加载评估概览失败');

        state.evaluationOverviewData = data;
        state.evaluationOverviewLoaded = true;
        renderEvaluationOverview(data);
        if (!state.latestBasicEvaluation) renderBasicEvaluationPanel();
        if (!state.latestAblationResult) renderAblationPanel();
    } catch (error) {
        console.error('loadEvaluationOverview failed:', error);
        state.evaluationOverviewLoaded = false;
        overview.innerHTML = `<div class="empty-state-note">加载失败：${escapeHtml(error.message || '未知错误')}</div>`;
        setEvaluationStatus(`评估概览加载失败：${error.message || '未知错误'}`, 'error');
    }
}

function renderEvaluationOverview(data) {
    const overview = byId('evaluationOverview');
    if (!overview) return;

    const datasets = data.datasets || {};
    const runtime = data.llm_runtime || {};
    const total = (datasets.phishing_samples || 0) + (datasets.legitimate_samples || 0);
    const runtimeLabel = runtime.available
        ? `可用 · ${runtime.provider || 'AI'} / ${runtime.model || 'unknown'}`
        : `不可用 · ${runtime.error || '未配置'}`;

    overview.innerHTML = `
        <article class="evaluation-kpi-card">
            <span class="evaluation-kpi-label">钓鱼样本</span>
            <strong>${datasets.phishing_samples || 0}</strong>
            <small>基础评估数据集</small>
        </article>
        <article class="evaluation-kpi-card">
            <span class="evaluation-kpi-label">正常样本</span>
            <strong>${datasets.legitimate_samples || 0}</strong>
            <small>基础评估数据集</small>
        </article>
        <article class="evaluation-kpi-card">
            <span class="evaluation-kpi-label">总样本数</span>
            <strong>${total}</strong>
            <small>用于基础评估与消融实验</small>
        </article>
        <article class="evaluation-kpi-card ${runtime.available ? 'good' : 'warn'}">
            <span class="evaluation-kpi-label">AI 评估状态</span>
            <strong>${runtime.available ? '已就绪' : '已回退'}</strong>
            <small>${runtimeLabel}</small>
        </article>
    `;

    setEvaluationStatus(
        runtime.available
            ? `AI 评估链路可用：${runtime.provider || 'AI'} / ${runtime.model || 'unknown'}`
            : `AI 评估当前不可用，但仍可执行仅规则评估。原因：${runtime.error || '未配置'}`,
        runtime.available ? 'success' : 'warning'
    );
}

function setEvaluationStatus(message, type = 'info') {
    const status = byId('evaluationStatus');
    if (!status) return;
    status.className = `status-banner ${type}`;
    status.textContent = message;
}

function setEvaluationLoading(loading, text = '正在执行评估，请稍候...') {
    const loadingEl = byId('evaluationRunner');
    const textEl = byId('evaluationRunnerText');
    const buttons = ['runRulesEvalBtn', 'runLlmEvalBtn', 'runAblationBtn']
        .map(id => byId(id))
        .filter(Boolean);

    if (textEl) textEl.textContent = text;
    setHidden(loadingEl, !loading);
    buttons.forEach(button => {
        button.disabled = loading;
    });
}

async function runBasicEvaluation(useLlm) {
    setEvaluationLoading(true, useLlm ? '正在执行 AI 基础评估...' : '正在执行仅规则基础评估...');

    try {
        const response = await fetch(`${API_BASE}/evaluation/run`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ use_llm: useLlm })
        });
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '运行基础评估失败');

        state.latestBasicEvaluation = data;
        renderBasicEvaluationPanel();
        await loadEvaluationOverview();
        setEvaluationStatus(`基础评估完成：${data.mode}。`, 'success');
        byId('basicEvalContent')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        notify('基础评估执行完成。', 'success', '评估实验', 2400);
    } catch (error) {
        console.error('runBasicEvaluation failed:', error);
        setEvaluationStatus(`基础评估失败：${error.message || '未知错误'}`, 'error');
        notify(error.message || '基础评估失败', 'error', '评估实验');
    } finally {
        setEvaluationLoading(false);
    }
}

async function runAblationExperiment() {
    setEvaluationLoading(true, '正在执行消融实验，含 AI 配置时可能需要数分钟...');

    try {
        const response = await fetch(`${API_BASE}/evaluation/ablation`, { method: 'POST' });
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '运行消融实验失败');

        state.latestAblationResult = data;
        renderAblationPanel();
        await loadEvaluationOverview();
        setEvaluationStatus(`消融实验完成：共评估 ${data.config_count} 个配置。`, 'success');
        byId('ablationContent')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        notify('消融实验执行完成。', 'success', '评估实验', 2400);
    } catch (error) {
        console.error('runAblationExperiment failed:', error);
        setEvaluationStatus(`消融实验失败：${error.message || '未知错误'}`, 'error');
        notify(error.message || '消融实验失败', 'error', '评估实验');
    } finally {
        setEvaluationLoading(false);
    }
}

function buildEvaluationMetricCards(metrics) {
    const cards = [
        { label: '准确率', value: formatPercent(metrics.accuracy), hint: '二分类整体命中率' },
        { label: '精确率', value: formatPercent(metrics.precision), hint: '命中钓鱼的纯度' },
        { label: '召回率', value: formatPercent(metrics.recall), hint: '钓鱼邮件召回能力' },
        { label: 'F1', value: (metrics.f1_score || 0).toFixed(4), hint: '精确率与召回率平衡' },
        { label: '等级准确率', value: formatPercent(metrics.level_accuracy), hint: '风险等级命中率' },
        { label: '平均耗时', value: formatMs(metrics.avg_processing_time_ms), hint: '单样本平均处理时长' }
    ];

    return cards.map(card => `
        <article class="evaluation-metric-card">
            <span class="evaluation-metric-label">${card.label}</span>
            <strong>${card.value}</strong>
            <small>${card.hint}</small>
        </article>
    `).join('');
}

function buildErrorPreviewList(title, items) {
    if (!items?.length) return '<div class="evaluation-subtle">没有需要额外关注的样本。</div>';

    return `
        <div class="evaluation-error-preview">
            <span class="evaluation-subtitle">${title}</span>
            <ul class="evaluation-list compact">
                ${items.map(item => `<li>${item['样本ID'] || 'unknown'} · 分数 ${item['风险评分'] ?? '--'}</li>`).join('')}
            </ul>
        </div>
    `;
}

function buildErrorSummaryCard(errors) {
    const falsePositives = errors?.['误报_正常邮件判为钓鱼'] || [];
    const falseNegatives = errors?.['漏报_钓鱼邮件判为正常'] || [];
    const levelMismatches = errors?.['等级误差_风险等级与期望不符'] || [];

    return `
        <div class="evaluation-info-card">
            <h5>误差摘要</h5>
            <ul class="evaluation-list">
                <li>误报: ${falsePositives.length} 条</li>
                <li>漏报: ${falseNegatives.length} 条</li>
                <li>等级偏差: ${levelMismatches.length} 条</li>
            </ul>
            ${buildErrorPreviewList('样本预览', [...falseNegatives, ...levelMismatches].slice(0, 4))}
        </div>
    `;
}

function buildRuntimeInfoCard(runtime, report) {
    return `
        <div class="evaluation-info-card runtime-info-card">
            <h5>运行环境</h5>
            <ul class="evaluation-list">
                <li>AI 状态: ${runtime?.available ? '可用' : '不可用'}</li>
                <li>Provider: ${runtime?.provider || '未配置'}</li>
                <li>Model: ${runtime?.model || '未知'}</li>
                <li>报告路径: ${report?.path || '未生成'}</li>
            </ul>
        </div>
    `;
}

function buildStoredBasicReportTable(reports) {
    return `
        <table class="evaluation-table">
            <thead>
                <tr>
                    <th>版本</th>
                    <th>准确率</th>
                    <th>召回率</th>
                    <th>等级准确率</th>
                    <th>平均耗时</th>
                    <th>误差摘要</th>
                    <th>更新时间</th>
                </tr>
            </thead>
            <tbody>
                ${reports.map(item => {
                    const report = item.data || {};
                    const metrics = report.metrics || {};
                    const errors = report.error_counts || {};
                    return `
                        <tr>
                            <td class="evaluation-table-title">${item.label}</td>
                            <td>${formatPercent(metrics.accuracy)}</td>
                            <td>${formatPercent(metrics.recall)}</td>
                            <td>${formatPercent(metrics.level_accuracy)}</td>
                            <td>${formatMs(metrics.avg_processing_time_ms)}</td>
                            <td class="evaluation-table-note">误报 ${errors.false_positives || 0} / 漏报 ${errors.false_negatives || 0} / 等级偏差 ${errors.level_mismatches || 0}</td>
                            <td>${formatDateTime(report.updated_at)}</td>
                        </tr>
                    `;
                }).join('')}
            </tbody>
        </table>
    `;
}

function buildAblationSummaryCards(summary) {
    const cards = [
        { label: '最佳准确率', config: summary.best_accuracy?.config_name, value: formatPercent(summary.best_accuracy?.value) },
        { label: '最佳等级准确率', config: summary.best_level_accuracy?.config_name, value: formatPercent(summary.best_level_accuracy?.value) },
        { label: '最佳 F1', config: summary.best_f1?.config_name, value: (summary.best_f1?.value || 0).toFixed(4) },
        { label: '最快速度', config: summary.best_speed?.config_name, value: formatMs(summary.best_speed?.value) }
    ];

    return cards.map(card => `
        <article class="evaluation-metric-card">
            <span class="evaluation-metric-label">${card.label}</span>
            <strong>${card.value}</strong>
            <small>${card.config || '暂无'}</small>
        </article>
    `).join('');
}

function buildAblationTable(results) {
    return `
        <table class="evaluation-table">
            <thead>
                <tr>
                    <th>配置</th>
                    <th>准确率</th>
                    <th>等级准确率</th>
                    <th>精确率</th>
                    <th>召回率</th>
                    <th>F1</th>
                    <th>平均耗时</th>
                </tr>
            </thead>
            <tbody>
                ${results.map(item => `
                    <tr>
                        <td>${item.config_name}</td>
                        <td>${formatPercent(item.metrics?.accuracy)}</td>
                        <td>${formatPercent(item.metrics?.level_accuracy)}</td>
                        <td>${formatPercent(item.metrics?.precision)}</td>
                        <td>${formatPercent(item.metrics?.recall)}</td>
                        <td>${(item.metrics?.f1_score || 0).toFixed(4)}</td>
                        <td>${formatMs(item.metrics?.avg_processing_time_ms)}</td>
                    </tr>
                `).join('')}
            </tbody>
        </table>
    `;
}

function buildStoredAblationTable(results) {
    return `
        <table class="evaluation-table">
            <thead>
                <tr>
                    <th>配置</th>
                    <th>准确率</th>
                    <th>等级准确率</th>
                    <th>精确率</th>
                    <th>召回率</th>
                    <th>F1</th>
                    <th>平均耗时</th>
                </tr>
            </thead>
            <tbody>
                ${results.map(item => `
                    <tr>
                        <td>${item.config_name}</td>
                        <td>${formatPercent(item.accuracy)}</td>
                        <td>${formatPercent(item.level_accuracy)}</td>
                        <td>${formatPercent(item.precision)}</td>
                        <td>${formatPercent(item.recall)}</td>
                        <td>${(item.f1_score || 0).toFixed(4)}</td>
                        <td>${formatMs(item.avg_processing_time_ms)}</td>
                    </tr>
                `).join('')}
            </tbody>
        </table>
    `;
}

function buildVerticalMetricChart(items) {
    const width = 560;
    const height = 220;
    const padding = { top: 24, right: 18, bottom: 52, left: 18 };
    const innerWidth = width - padding.left - padding.right;
    const innerHeight = height - padding.top - padding.bottom;
    const step = innerWidth / Math.max(items.length, 1);
    const barWidth = Math.min(44, step * 0.55);

    return `
        <svg class="evaluation-chart" viewBox="0 0 ${width} ${height}" role="img" aria-label="评估指标图表">
            <line x1="${padding.left}" y1="${padding.top + innerHeight}" x2="${width - padding.right}" y2="${padding.top + innerHeight}" stroke="rgba(214, 199, 174, 0.18)"></line>
            ${items.map((item, index) => {
                const value = Math.max(0, Math.min(1, Number(item.value) || 0));
                const barHeight = value * innerHeight;
                const x = padding.left + index * step + (step - barWidth) / 2;
                const y = padding.top + innerHeight - barHeight;
                return `
                    <g>
                        <rect x="${x}" y="${y}" width="${barWidth}" height="${barHeight}" rx="4" fill="${item.color}" opacity="0.92"></rect>
                        <text x="${x + barWidth / 2}" y="${y - 8}" text-anchor="middle" fill="#edf0ea" font-size="11">${formatPercent(value)}</text>
                        <text x="${x + barWidth / 2}" y="${height - 16}" text-anchor="middle" fill="#848b83" font-size="11">${item.label}</text>
                    </g>
                `;
            }).join('')}
        </svg>
    `;
}

function buildDualHorizontalChart(rows, firstLabel, secondLabel, firstColor, secondColor, maxValue = 1) {
    const width = 760;
    const rowHeight = 58;
    const labelWidth = 220;
    const chartWidth = width - labelWidth - 90;
    const height = 36 + rows.length * rowHeight;

    return `
        <div class="evaluation-chart-legend">
            <span><i style="background:${firstColor}"></i>${firstLabel}</span>
            <span><i style="background:${secondColor}"></i>${secondLabel}</span>
        </div>
        <svg class="evaluation-chart tall" viewBox="0 0 ${width} ${height}" role="img" aria-label="消融实验对比图">
            ${rows.map((row, index) => {
                const baseY = 24 + index * rowHeight;
                const firstWidth = (Math.max(0, Math.min(maxValue, row.primary || 0)) / maxValue) * chartWidth;
                const secondWidth = (Math.max(0, Math.min(maxValue, row.secondary || 0)) / maxValue) * chartWidth;
                return `
                    <g>
                        <text x="0" y="${baseY + 18}" fill="#edf0ea" font-size="11">${row.label}</text>
                        <rect x="${labelWidth}" y="${baseY}" width="${chartWidth}" height="10" rx="4" fill="rgba(214, 199, 174, 0.1)"></rect>
                        <rect x="${labelWidth}" y="${baseY}" width="${firstWidth}" height="10" rx="4" fill="${firstColor}"></rect>
                        <text x="${width - 8}" y="${baseY + 9}" text-anchor="end" fill="#edf0ea" font-size="11">${(row.primary || 0).toFixed(4)}</text>
                        <rect x="${labelWidth}" y="${baseY + 18}" width="${chartWidth}" height="10" rx="4" fill="rgba(214, 199, 174, 0.1)"></rect>
                        <rect x="${labelWidth}" y="${baseY + 18}" width="${secondWidth}" height="10" rx="4" fill="${secondColor}"></rect>
                        <text x="${width - 8}" y="${baseY + 27}" text-anchor="end" fill="#edf0ea" font-size="11">${formatPercent(row.secondary)}</text>
                    </g>
                `;
            }).join('')}
        </svg>
    `;
}

function buildSingleHorizontalChart(rows, color) {
    const width = 760;
    const rowHeight = 36;
    const labelWidth = 220;
    const chartWidth = width - labelWidth - 90;
    const height = 20 + rows.length * rowHeight;
    const maxValue = Math.max(...rows.map(row => row.value || 0), 1);

    return `
        <svg class="evaluation-chart tall" viewBox="0 0 ${width} ${height}" role="img" aria-label="平均耗时图表">
            ${rows.map((row, index) => {
                const y = 12 + index * rowHeight;
                const widthValue = ((row.value || 0) / maxValue) * chartWidth;
                return `
                    <g>
                        <text x="0" y="${y + 13}" fill="#edf0ea" font-size="11">${row.label}</text>
                        <rect x="${labelWidth}" y="${y}" width="${chartWidth}" height="12" rx="4" fill="rgba(214, 199, 174, 0.1)"></rect>
                        <rect x="${labelWidth}" y="${y}" width="${widthValue}" height="12" rx="4" fill="${color}"></rect>
                        <text x="${width - 8}" y="${y + 11}" text-anchor="end" fill="#edf0ea" font-size="11">${formatMs(row.value)}</text>
                    </g>
                `;
            }).join('')}
        </svg>
    `;
}

function buildAblationMetricChart(results) {
    const rows = results.map(item => ({
        label: item.config_name,
        primary: item.metrics?.f1_score ?? item.f1_score ?? 0,
        secondary: item.metrics?.level_accuracy ?? item.level_accuracy ?? 0
    }));
    return buildDualHorizontalChart(rows, 'F1', '等级准确率', '#aa5f56', '#6f746d', 1);
}

function buildAblationSpeedChart(results) {
    const rows = results.map(item => ({
        label: item.config_name,
        value: Number(item.metrics?.avg_processing_time_ms ?? item.avg_processing_time_ms ?? 0)
    }));
    return buildSingleHorizontalChart(rows, '#60785d');
}

function renderBasicEvaluationPanel() {
    const container = byId('basicEvalContent');
    if (!container) return;

    if (state.latestBasicEvaluation) {
        const data = state.latestBasicEvaluation;
        const metrics = data.metrics || {};
        const chart = buildVerticalMetricChart([
            { label: '准确率', value: metrics.accuracy || 0, color: '#72826f' },
            { label: '精确率', value: metrics.precision || 0, color: '#98aa9a' },
            { label: '召回率', value: metrics.recall || 0, color: '#6f746d' },
            { label: 'F1', value: metrics.f1_score || 0, color: '#aa5f56' },
            { label: '等级准确率', value: metrics.level_accuracy || 0, color: '#60785d' }
        ]);

        container.innerHTML = `
            <div class="evaluation-summary">
                <div class="evaluation-summary-head">
                    <div>
                        <h4>${escapeHtml(data.mode)}</h4>
                        <p>请求模式：${data.requested_use_llm ? '启用 AI' : '仅规则'} | 报告时间：${formatDateTime(data.report?.updated_at)}</p>
                    </div>
                    <span class="evaluation-badge ${data.llm_runtime?.available ? 'good' : 'warn'}">
                        ${data.llm_runtime?.available ? 'AI 可用' : 'AI 回退'}
                    </span>
                </div>
                <div class="evaluation-metric-grid">
                    ${buildEvaluationMetricCards(metrics)}
                </div>
                <div class="evaluation-chart-card">
                    <h5>核心指标图表</h5>
                    ${chart}
                </div>
                <div class="evaluation-detail-grid">
                    ${buildErrorSummaryCard(data.errors)}
                    ${buildRuntimeInfoCard(data.llm_runtime, data.report)}
                </div>
            </div>
        `;
        return;
    }

    const reports = state.evaluationOverviewData?.reports || {};
    const availableReports = [
        { key: 'rules', label: '仅规则评估', data: reports.rules },
        { key: 'llm', label: 'AI 评估', data: reports.llm }
    ].filter(item => item.data?.exists && item.data?.metrics);

    if (!availableReports.length) {
        container.innerHTML = '<div class="empty-state-note">暂无基础评估报告，点击上方按钮开始运行。</div>';
        return;
    }

    const chart = buildVerticalMetricChart(
        availableReports.map((item, index) => ({
            label: item.label,
            value: item.data.metrics.accuracy || 0,
            color: index === 0 ? '#72826f' : '#60785d'
        }))
    );

    container.innerHTML = `
        <div class="evaluation-summary">
            <div class="evaluation-summary-head">
                <div>
                    <h4>最近基础评估报告</h4>
                    <p>页面优先展示已保存的规则版和 AI 版报告摘要。</p>
                </div>
            </div>
            <div class="evaluation-table-wrap">
                ${buildStoredBasicReportTable(availableReports)}
            </div>
            <div class="evaluation-chart-card">
                <h5>最近报告准确率对比</h5>
                ${chart}
            </div>
        </div>
    `;
}

function renderAblationPanel() {
    const container = byId('ablationContent');
    if (!container) return;

    if (state.latestAblationResult) {
        const data = state.latestAblationResult;
        const results = data.results || [];

        container.innerHTML = `
            <div class="evaluation-summary">
                <div class="evaluation-summary-head">
                    <div>
                        <h4>消融实验结果</h4>
                        <p>共运行 ${data.config_count || 0} 个配置 | 报告时间：${formatDateTime(data.report?.updated_at)}</p>
                    </div>
                    <span class="evaluation-badge ${data.llm_runtime?.available ? 'good' : 'warn'}">
                        ${data.llm_runtime?.available ? '含 AI 配置' : '仅规则配置'}
                    </span>
                </div>
                <div class="evaluation-metric-grid">
                    ${buildAblationSummaryCards(data.summary || {})}
                </div>
                <div class="evaluation-chart-card">
                    <h5>F1 与等级准确率对比</h5>
                    ${buildAblationMetricChart(results)}
                </div>
                <div class="evaluation-chart-card">
                    <h5>平均耗时对比</h5>
                    ${buildAblationSpeedChart(results)}
                </div>
                <div class="evaluation-table-wrap">
                    ${buildAblationTable(results)}
                </div>
            </div>
        `;
        return;
    }

    const stored = state.evaluationOverviewData?.reports?.ablation;
    if (!stored?.exists || !stored.results?.length) {
        container.innerHTML = '<div class="empty-state-note">暂无消融实验报告，点击“运行消融实验”开始。</div>';
        return;
    }

    container.innerHTML = `
        <div class="evaluation-summary">
            <div class="evaluation-summary-head">
                <div>
                    <h4>最近消融实验报告</h4>
                    <p>报告时间：${formatDateTime(stored.updated_at)}</p>
                </div>
            </div>
            <div class="evaluation-chart-card">
                <h5>配置指标概览</h5>
                ${buildAblationMetricChart((stored.results || []).map(item => ({
                    config_name: item.config_name,
                    metrics: {
                        f1_score: item.f1_score || 0,
                        level_accuracy: item.level_accuracy || 0
                    }
                })))}
            </div>
            <div class="evaluation-table-wrap">
                ${buildStoredAblationTable(stored.results || [])}
            </div>
        </div>
    `;
}
