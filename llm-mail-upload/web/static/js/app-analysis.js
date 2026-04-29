function initFileUpload() {
    const uploadArea = byId('uploadArea');
    const fileInput = byId('fileInput');
    if (!uploadArea || !fileInput) return;

    uploadArea.addEventListener('dragover', event => {
        event.preventDefault();
        uploadArea.classList.add('is-dragover');
    });

    uploadArea.addEventListener('dragleave', () => {
        uploadArea.classList.remove('is-dragover');
    });

    uploadArea.addEventListener('drop', event => {
        event.preventDefault();
        uploadArea.classList.remove('is-dragover');
        appendBatchFiles(Array.from(event.dataTransfer?.files || []));
    });

    uploadArea.addEventListener('keydown', event => {
        if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            fileInput.click();
        }
    });

    fileInput.addEventListener('change', event => {
        appendBatchFiles(Array.from(event.target.files || []));
        fileInput.value = '';
    });

    byId('clearBatchFiles')?.addEventListener('click', () => {
        state.selectedBatchFiles = [];
        renderBatchFileList();
        notify('文件队列已清空。', 'info', '文件队列');
    });
}

function appendBatchFiles(files) {
    const emlFiles = files.filter(file => file.name?.toLowerCase().endsWith('.eml'));
    const existingKeys = new Set(
        state.selectedBatchFiles.map(file => `${file.name}_${file.size}_${file.lastModified}`)
    );

    emlFiles.forEach(file => {
        const key = `${file.name}_${file.size}_${file.lastModified}`;
        if (!existingKeys.has(key)) {
            existingKeys.add(key);
            state.selectedBatchFiles.push(file);
        }
    });

    if (files.length && emlFiles.length !== files.length) {
        notify('已自动忽略非 .eml 文件。', 'warning', '文件队列');
    }

    if (emlFiles.length) {
        notify(`已加入 ${emlFiles.length} 个邮件文件。`, 'success', '文件队列', 2200);
    }

    renderBatchFileList();
}

function renderBatchFileList() {
    const panel = byId('batchFileInfo');
    const list = byId('batchFileList');
    const summary = byId('selectedFileSummary');
    const button = byId('analyzeUploadBtn');
    if (!panel || !list || !summary || !button) return;

    if (!state.selectedBatchFiles.length) {
        setHidden(panel, true);
        list.innerHTML = '';
        summary.textContent = '待分析文件';
        button.disabled = true;
        button.textContent = '开始文件检测';
        return;
    }

    setHidden(panel, false);
    summary.textContent = `已选择 ${state.selectedBatchFiles.length} 个文件`;
    button.disabled = false;
    button.textContent = state.selectedBatchFiles.length > 1
        ? `开始批量筛查 (${state.selectedBatchFiles.length})`
        : '开始文件检测';

    list.innerHTML = state.selectedBatchFiles.map((file, index) => `
        <article class="queue-item">
            <div>
                <strong>${escapeHtml(file.name)}</strong>
                <div class="queue-meta">${(file.size / 1024).toFixed(1)} KB</div>
            </div>
            <button class="btn-tertiary" type="button" data-action="remove-batch-file" data-index="${index}">移除</button>
        </article>
    `).join('');
}

function removeBatchFile(index) {
    if (Number.isNaN(index) || index < 0) return;
    state.selectedBatchFiles.splice(index, 1);
    renderBatchFileList();
}

function initButtons() {
    byId('analyzeBtn')?.addEventListener('click', analyzeText);
    byId('analyzeUploadBtn')?.addEventListener('click', analyzeUploadedFiles);
    byId('clearBtn')?.addEventListener('click', () => {
        const textarea = byId('emailContent');
        if (!textarea) return;
        textarea.value = '';
        updateTextCounter();
        setHidden('result', true);
    });
    byId('demoBtn')?.addEventListener('click', () => {
        const textarea = byId('emailContent');
        if (!textarea) return;
        textarea.value = DEMO_EMAIL;
        updateTextCounter();
        notify('已加载演示邮件。', 'info', '邮件检测', 2200);
    });
}

function ensureLlmReady(useLlm) {
    if (useLlm && !state.llmAvailable) {
        notify('AI 当前不可用，请先配置模型或取消勾选 AI。', 'warning', 'AI 分析');
        return false;
    }
    return true;
}

function showLoading(show) {
    const button = byId('analyzeBtn');
    setHidden('loading', !show);
    if (!button) return;
    button.disabled = show;
    button.textContent = show ? '检测中...' : '开始检测';
}

function showUploadLoading(show, fileCount = state.selectedBatchFiles.length) {
    const button = byId('analyzeUploadBtn');
    const loadingText = byId('uploadLoadingText');
    setHidden('batchLoading', !show);

    if (loadingText) {
        loadingText.textContent = fileCount > 1
            ? '系统正在逐个解析邮件文件并生成优先级列表。'
            : '系统正在解析邮件文件并整理详细报告。';
    }

    if (!button) return;
    button.disabled = show || !state.selectedBatchFiles.length;
    button.textContent = show
        ? (fileCount > 1 ? '批量筛查中...' : '分析中...')
        : (state.selectedBatchFiles.length > 1 ? `开始批量筛查 (${state.selectedBatchFiles.length})` : '开始文件检测');
}

async function analyzeText() {
    const content = byId('emailContent')?.value.trim();
    if (!content) {
        notify('请先输入邮件内容。', 'warning', '邮件检测');
        return;
    }

    const useLlm = !!byId('useLlm')?.checked;
    if (!ensureLlmReady(useLlm)) return;

    showLoading(true);
    setHidden('batchResult', true);

    try {
        const response = await fetch(`${API_BASE}/analyze`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                email_content: content,
                use_llm: useLlm,
                fusion_method: byId('fusionMethod')?.value,
                save_history: !!byId('saveHistory')?.checked
            })
        });
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '邮件分析失败');

        showResult(data);
        maybeRefreshConsoleData();
        notify('邮件分析完成。', 'success', '邮件检测', 2200);
    } catch (error) {
        console.error('analyzeText failed:', error);
        notify(error.message || '邮件分析失败', 'error', '邮件检测');
    } finally {
        showLoading(false);
    }
}

async function analyzeUploadedFiles() {
    if (!state.selectedBatchFiles.length) {
        notify('请先选择至少一个 .eml 文件。', 'warning', '文件检测');
        return;
    }

    const useLlm = !!byId('useLlm')?.checked;
    if (!ensureLlmReady(useLlm)) return;

    const isBatch = state.selectedBatchFiles.length > 1;
    setHidden('result', true);
    setHidden('batchResult', true);
    showUploadLoading(true, state.selectedBatchFiles.length);

    try {
        const url = isBatch
            ? `${API_BASE}/analyze/batch?use_llm=${useLlm}&fusion_method=${byId('fusionMethod')?.value}&save_history=${!!byId('saveHistory')?.checked}`
            : `${API_BASE}/analyze/file?use_llm=${useLlm}&fusion_method=${byId('fusionMethod')?.value}&save_history=${!!byId('saveHistory')?.checked}`;

        const formData = new FormData();
        if (isBatch) {
            state.selectedBatchFiles.forEach(file => formData.append('files', file));
        } else {
            formData.append('file', state.selectedBatchFiles[0]);
        }

        const response = await fetch(url, { method: 'POST', body: formData });
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '文件分析失败');

        if (isBatch) {
            showBatchResult(data);
        } else {
            showResult(data);
        }

        maybeRefreshConsoleData();
        notify(isBatch ? '批量筛查完成。' : '文件分析完成。', 'success', '文件检测', 2200);
    } catch (error) {
        console.error('analyzeUploadedFiles failed:', error);
        notify(error.message || '文件分析失败', 'error', '文件检测');
    } finally {
        showUploadLoading(false, state.selectedBatchFiles.length);
    }
}

function renderTagList(items, formatter = item => item) {
    if (!items?.length) return '<div class="empty-state-note">未提取到标签信息。</div>';
    return `
        <div class="case-tags">
            ${items.map(item => `<span class="case-tag">${escapeHtml(formatter(item))}</span>`).join('')}
        </div>
    `;
}

function renderSimpleList(items, emptyText) {
    if (!items?.length) return `<div class="empty-state-note">${escapeHtml(emptyText)}</div>`;
    return `
        <div class="bullet-list">
            ${items.map(item => `<div class="bullet-item">${escapeHtml(item)}</div>`).join('')}
        </div>
    `;
}

function renderScoreBreakdown(result) {
    const rules = result.rule_results?.details || [];
    const triggeredRules = rules.filter(item => item.triggered);
    const ruleScore = Math.min(100, triggeredRules.reduce((sum, item) => sum + (item.score_contribution || 0), 0));
    const llmScore = result.llm_result && !result.llm_result.error ? result.llm_result.risk_score || 0 : 0;

    const cards = [
        { label: '最终结论', value: Number(result.risk_score) || 0, note: getAnalysisModeLabel(result) },
        { label: '规则引擎', value: ruleScore, note: `${triggeredRules.length} 条规则命中` },
        {
            label: 'AI 判断',
            value: llmScore,
            note: result.llm_result && !result.llm_result.error
                ? `${result.llm_result.provider || 'AI'} / ${result.llm_result.model || 'unknown'}`
                : '未启用或不可用'
        }
    ];

    return `
        <div class="score-breakdown">
            ${cards.map(card => `
                <article class="score-card">
                    <span class="meta-panel-label">${escapeHtml(card.label)}</span>
                    <strong>${card.value}</strong>
                    <p>${escapeHtml(card.note)}</p>
                    <div class="meter"><span style="width:${Math.max(6, Math.min(100, Number(card.value) || 0))}%"></span></div>
                </article>
            `).join('')}
        </div>
    `;
}

function renderReasonInsights(result) {
    const groups = buildReasonGroups(result.reasons || []);
    if (!groups.length) return '<div class="empty-state-note">当前没有可展示的风险解释。</div>';

    return `
        <div class="analysis-sheet">
            ${groups.map(([group, items]) => `
                <article class="analysis-group">
                    <div class="analysis-group-head">
                        <h5 class="analysis-group-title">${escapeHtml(group)}</h5>
                        <span class="analysis-group-count">${items.length} 项</span>
                    </div>
                    <div class="analysis-items">
                        ${items.map((item, index) => `
                            <div class="analysis-item">
                                <span class="analysis-item-index">${String(index + 1).padStart(2, '0')}</span>
                                <div class="analysis-item-body">
                                    <div class="analysis-item-text">${escapeHtml(item)}</div>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </article>
            `).join('')}
        </div>
    `;
}

function renderSuspiciousLinks(result) {
    const links = result.suspicious_links || [];
    if (!links.length) return '<div class="empty-state-note">未发现需要重点核验的链接。</div>';

    return `
        <div class="analysis-items">
            ${links.map((link, index) => `
                <div class="analysis-item">
                    <span class="analysis-item-index">${String(index + 1).padStart(2, '0')}</span>
                    <div class="analysis-item-body">
                        <div class="analysis-item-title">${escapeHtml(link.display_text || '未命名链接')}</div>
                        <div class="analysis-item-text">
                            ${escapeHtml((link.risk_factors || []).join('；') || '该链接触发了可疑信号，建议结合上下文进一步核验。')}
                        </div>
                        <div class="case-tags">
                            <span class="case-tag">风险分 ${Number(link.risk_score) || 0}</span>
                            ${(link.position ? `<span class="case-tag">${escapeHtml(link.position)}</span>` : '')}
                            ${(link.source ? `<span class="case-tag">${escapeHtml(link.source)}</span>` : '')}
                            ${(link.label ? `<span class="case-tag">${escapeHtml(link.label)}</span>` : '')}
                            ${(link.risk_factors || []).map(item => `<span class="case-tag">${escapeHtml(item)}</span>`).join('')}
                        </div>
                    </div>
                </div>
            `).join('')}
        </div>
    `;
}

function renderSegments(result) {
    const segments = result.suspicious_segments || [];
    if (!segments.length) return '<div class="empty-state-note">未提取到需要重点复核的可疑片段。</div>';

    return `
        <div class="analysis-items">
            ${segments.map((segment, index) => {
                const hasStart = Number.isFinite(Number(segment.start));
                const hasEnd = Number.isFinite(Number(segment.end));
                return `
                <div class="analysis-item">
                    <span class="analysis-item-index">${String(index + 1).padStart(2, '0')}</span>
                    <div class="analysis-item-body">
                        <div class="analysis-item-title">${escapeHtml(segment.type || '文本片段')}</div>
                        <div class="analysis-item-text">${escapeHtml(segment.text || '未返回片段内容')}</div>
                        <div class="case-tags">
                            ${(hasStart && hasEnd) ? `<span class="case-tag">位置 ${Number(segment.start)} - ${Number(segment.end)}</span>` : ''}
                            ${(segment.label ? `<span class="case-tag">${escapeHtml(segment.label)}</span>` : '')}
                        </div>
                    </div>
                </div>
            `;
            }).join('')}
        </div>
    `;
}

function renderTriggeredRules(result) {
    const rules = (result.rule_results?.details || []).filter(item => item.triggered);
    const errors = result.rule_errors || [];
    if (!rules.length && !errors.length) return '<div class="empty-state-note">本次没有规则命中。</div>';

    return `
        <div class="analysis-items">
            ${rules.map((rule, index) => `
                <div class="analysis-item">
                    <span class="analysis-item-index">${String(index + 1).padStart(2, '0')}</span>
                    <div class="analysis-item-body">
                        <div class="analysis-item-title">${escapeHtml(rule.rule_name || '命中规则')}</div>
                        <div class="analysis-item-text">${escapeHtml(rule.description || '该规则已命中，但未返回额外描述。')}</div>
                        <div class="case-tags">
                            <span class="case-tag">${escapeHtml(rule.severity || 'low')}</span>
                            <span class="case-tag">+${Number(rule.score_contribution) || 0} 分</span>
                            ${(rule.rule_id ? `<span class="case-tag">${escapeHtml(rule.rule_id)}</span>` : '')}
                        </div>
                        ${(rule.evidence || []).length ? `
                            <div class="analysis-subitems">
                                ${(rule.evidence || []).map(item => `<div class="analysis-subitem">${escapeHtml(item)}</div>`).join('')}
                            </div>
                        ` : ''}
                    </div>
                </div>
            `).join('')}
            ${errors.map((error, index) => `
                <div class="analysis-item">
                    <span class="analysis-item-index">E${index + 1}</span>
                    <div class="analysis-item-body">
                        <div class="analysis-item-title">${escapeHtml(error.rule_name || error.rule_id || '规则错误')}</div>
                        <div class="analysis-item-text">${escapeHtml(error.error || '未知错误')}</div>
                    </div>
                </div>
            `).join('')}
        </div>
    `;
}

function renderLlmPanel(result) {
    const llm = result.llm_result;
    if (!llm) return '<div class="empty-state-note">当前结果未启用 AI。</div>';
    if (llm.error) return `<div class="empty-state-note">AI 分析未生效：${escapeHtml(llm.error)}</div>`;

    return `
        <div class="analysis-sheet">
            <article class="analysis-group">
                <div class="analysis-group-head">
                    <h5 class="analysis-group-title">模型摘要</h5>
                    <span class="analysis-group-count">${escapeHtml(llm.provider || 'AI')}</span>
                </div>
                <div class="analysis-metrics">
                    <div class="analysis-metric">
                        <span class="analysis-metric-label">模型</span>
                        <strong class="analysis-metric-value">${escapeHtml(llm.model || 'unknown')}</strong>
                    </div>
                    <div class="analysis-metric">
                        <span class="analysis-metric-label">风险分</span>
                        <strong class="analysis-metric-value">${Number(llm.risk_score) || 0}</strong>
                    </div>
                    <div class="analysis-metric">
                        <span class="analysis-metric-label">置信度</span>
                        <strong class="analysis-metric-value">${Math.round((Number(llm.confidence) || 0) * 100)}%</strong>
                    </div>
                    <div class="analysis-metric">
                        <span class="analysis-metric-label">耗时</span>
                        <strong class="analysis-metric-value">${formatMs(llm.latency_ms)}</strong>
                    </div>
                    <div class="analysis-metric">
                        <span class="analysis-metric-label">Tokens</span>
                        <strong class="analysis-metric-value">${Number(llm.tokens_used) || 0}</strong>
                    </div>
                </div>
            </article>
            <article class="analysis-group">
                <div class="analysis-group-head">
                    <h5 class="analysis-group-title">分析结论</h5>
                    <span class="analysis-group-count">${llm.analysis ? '已生成' : '无结论'}</span>
                </div>
                ${llm.analysis
                    ? `
                        <div class="analysis-items">
                            <div class="analysis-item">
                                <span class="analysis-item-index">01</span>
                                <div class="analysis-item-body">
                                    <div class="analysis-item-text">${escapeHtml(llm.analysis)}</div>
                                </div>
                            </div>
                        </div>
                    `
                    : '<div class="empty-state-note">模型未返回分析结论。</div>'}
            </article>
            <article class="analysis-group">
                <div class="analysis-group-head">
                    <h5 class="analysis-group-title">研判依据</h5>
                    <span class="analysis-group-count">${(llm.reasons || []).length} 条</span>
                </div>
                ${(llm.reasons || []).length ? `
                    <div class="analysis-items">
                        ${(llm.reasons || []).map((reason, index) => `
                            <div class="analysis-item">
                                <span class="analysis-item-index">${String(index + 1).padStart(2, '0')}</span>
                                <div class="analysis-item-body">
                                    <div class="analysis-item-text">${escapeHtml(reason)}</div>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                ` : '<div class="empty-state-note">模型未返回额外的研判依据。</div>'}
            </article>
        </div>
    `;
}

function buildMetaPanels(result) {
    const risk = getRiskPresentation(result.risk_level);
    const items = [
        { label: '案件标题', value: getRecordTitle(result) },
        { label: '发件人', value: formatSender(result) },
        { label: '来源入口', value: getSourceLabel(result) },
        { label: '分析时间', value: formatDateTime(result.timestamp) },
        { label: '判定方式', value: getAnalysisModeLabel(result) },
        { label: '风险响应', value: risk.response },
        { label: '处理耗时', value: formatMs(result.processing_time_ms) },
        { label: '记录 ID', value: result.id || '-' }
    ];

    return `
        <div class="record-meta-grid">
            ${items.map(item => `
                <article class="meta-panel">
                    <span class="meta-panel-label">${escapeHtml(item.label)}</span>
                    <span class="meta-panel-value">${escapeHtml(item.value)}</span>
                </article>
            `).join('')}
        </div>
    `;
}

function buildAnalysisBody(result, includeActions = true) {
    const risk = getRiskPresentation(result.risk_level);
    const score = Number(result.risk_score) || 0;
    const confidence = Math.round((Number(result.confidence) || 0) * 100);
    const suspiciousLinks = result.suspicious_links || [];
    const suspiciousSegments = result.suspicious_segments || [];
    const triggeredRules = (result.rule_results?.details || []).filter(item => item.triggered);
    const ruleErrors = result.rule_errors || [];

    return `
        <div class="report-frame">
            <section class="report-hero">
                <div class="report-copy">
                    <p class="eyebrow">案件结论</p>
                    <h3>${escapeHtml(risk.label)} · ${escapeHtml(getRecordTitle(result))}</h3>
                    <p>${escapeHtml(getPrimarySummary(result))}</p>
                </div>
                <div class="report-scoreboard">
                    <span class="risk-chip ${risk.className}">${risk.label}</span>
                    <div class="key-stat">
                        <span>综合风险分</span>
                        <strong>${score}</strong>
                    </div>
                    <div class="key-stat">
                        <span>置信度</span>
                        <strong>${confidence}%</strong>
                    </div>
                    <div class="key-stat">
                        <span>处理耗时</span>
                        <strong>${formatMs(result.processing_time_ms)}</strong>
                    </div>
                </div>
            </section>

            ${buildMetaPanels(result)}

            ${includeActions ? `
                <div class="result-actions">
                    <button class="btn-secondary" type="button" data-action="export-analysis-json">导出 JSON 报告</button>
                    <button class="btn-secondary" type="button" data-action="export-analysis-html">导出 HTML 报告</button>
                </div>
            ` : ''}

            ${renderScoreBreakdown(result)}

            ${(result.phishing_types || []).length ? `
                <section class="report-section">
                    <div class="section-heading">
                        <h4>钓鱼类型标签</h4>
                        <p>帮助快速识别当前邮件更偏向哪类攻击。</p>
                    </div>
                    ${renderTagList(result.phishing_types, getTypeLabel)}
                </section>
            ` : ''}

            <section class="report-section">
                <div class="section-heading">
                    <h4>结论与建议</h4>
                    <p>先看依据，再看建议。</p>
                </div>
                <div class="decision-grid">
                    <article class="evidence-card">
                        <div class="evidence-card-title">判定依据</div>
                        ${renderSimpleList(result.reasons || [], '本次未返回明确的风险原因。')}
                    </article>
                    <article class="evidence-card">
                        <div class="evidence-card-title">处置建议</div>
                        ${renderSimpleList(result.recommendations || [], '本次未返回处置建议。')}
                    </article>
                </div>
            </section>

            <section class="report-section">
                <div class="section-heading">
                    <h4>风险解释视图</h4>
                    <p>按风险主题拆分，方便顺着证据线逐项阅读。</p>
                </div>
                ${renderReasonInsights(result)}
            </section>

            <section class="report-section">
                <div class="section-heading">
                    <h4>证据矩阵</h4>
                    <p>把链接、片段、规则命中拆开核验，不再混在同一张卡里。</p>
                </div>
                <div class="analysis-sheet">
                    <article class="analysis-group">
                        <div class="analysis-group-head">
                            <h5 class="analysis-group-title">可疑链接</h5>
                            <span class="analysis-group-count">${suspiciousLinks.length} 条</span>
                        </div>
                        ${renderSuspiciousLinks(result)}
                    </article>
                    <article class="analysis-group">
                        <div class="analysis-group-head">
                            <h5 class="analysis-group-title">可疑片段</h5>
                            <span class="analysis-group-count">${suspiciousSegments.length} 条</span>
                        </div>
                        ${renderSegments(result)}
                    </article>
                    <article class="analysis-group">
                        <div class="analysis-group-head">
                            <h5 class="analysis-group-title">规则命中</h5>
                            <span class="analysis-group-count">${triggeredRules.length + ruleErrors.length} 项</span>
                        </div>
                        ${renderTriggeredRules(result)}
                    </article>
                </div>
            </section>

            <section class="report-section">
                <div class="section-heading">
                    <h4>AI 研判</h4>
                    <p>单独呈现模型摘要、分析结论和研判依据。</p>
                </div>
                ${renderLlmPanel(result)}
            </section>
        </div>
    `;
}

function buildAnalysisReportHtml(result) {
    const risk = getRiskPresentation(result.risk_level);
    const title = getRecordTitle(result);
    const reasons = (result.reasons || []).map(item => `<li>${escapeHtml(item)}</li>`).join('');
    const recommendations = (result.recommendations || []).map(item => `<li>${escapeHtml(item)}</li>`).join('');
    const types = (result.phishing_types || []).map(item => `<span class="tag">${escapeHtml(getTypeLabel(item))}</span>`).join('');

    return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>分析报告 - ${escapeHtml(title)}</title>
    <style>
        body { margin: 32px; font-family: "Microsoft YaHei", sans-serif; background: #eef1ec; color: #1c211e; }
        h1, h2 { color: #161b18; }
        .card { margin-bottom: 20px; padding: 18px 20px; border-radius: 14px; border: 1px solid #cbd3cb; background: #fafcf8; }
        .meta { display: grid; gap: 8px; }
        .tag { display: inline-block; margin: 4px 8px 0 0; padding: 4px 10px; border-radius: 999px; background: #dfe7db; color: #4c5f49; }
        ul { margin: 0; padding-left: 20px; }
    </style>
</head>
<body>
    <h1>${escapeHtml(risk.label)} · ${escapeHtml(title)} · ${Number(result.risk_score) || 0} 分</h1>
    <div class="card meta">
        <div><strong>发件人：</strong>${escapeHtml(formatSender(result))}</div>
        <div><strong>来源：</strong>${escapeHtml(getSourceLabel(result))}</div>
        <div><strong>分析方式：</strong>${escapeHtml(getAnalysisModeLabel(result))}</div>
        <div><strong>分析时间：</strong>${escapeHtml(formatDateTime(result.timestamp))}</div>
        <div><strong>处理耗时：</strong>${escapeHtml(formatMs(result.processing_time_ms))}</div>
    </div>
    <div class="card">
        <h2>风险原因</h2>
        <ul>${reasons || '<li>无</li>'}</ul>
    </div>
    <div class="card">
        <h2>处置建议</h2>
        <ul>${recommendations || '<li>无</li>'}</ul>
    </div>
    <div class="card">
        <h2>钓鱼类型</h2>
        ${types || '无'}
    </div>
</body>
</html>`;
}

function exportAnalysisJson() {
    if (!state.latestAnalysisResult) return;
    const fileName = sanitizeFileName(getRecordTitle(state.latestAnalysisResult) || 'analysis');
    downloadBlob(JSON.stringify(state.latestAnalysisResult, null, 2), `${fileName}_report.json`, 'application/json;charset=utf-8');
}

function exportAnalysisHtml() {
    if (!state.latestAnalysisResult) return;
    const fileName = sanitizeFileName(getRecordTitle(state.latestAnalysisResult) || 'analysis');
    downloadBlob(buildAnalysisReportHtml(state.latestAnalysisResult), `${fileName}_report.html`, 'text/html;charset=utf-8');
}

function updateLatestSnapshot({ title, summary, tags = [], meta = '' }) {
    const snapshot = byId('latestSnapshot');
    if (!snapshot) return;

    snapshot.classList.remove('empty');
    snapshot.innerHTML = `
        <strong>${escapeHtml(title)}</strong>
        <p>${escapeHtml(summary)}</p>
        ${meta ? `<div class="snapshot-meta">${escapeHtml(meta)}</div>` : ''}
        ${tags.length ? `
            <div class="snapshot-tags">
                ${tags.map(tag => `<span class="case-tag">${escapeHtml(tag)}</span>`).join('')}
            </div>
        ` : ''}
    `;
}

function showResult(result) {
    state.latestAnalysisResult = result;
    state.latestBatchResult = null;
    state.latestImapScanResult = null;

    byId('resultContent').innerHTML = buildAnalysisBody(result);
    byId('singleResultCaption').textContent = `${getAnalysisModeLabel(result)} | ${getRiskPresentation(result.risk_level).label} ${Number(result.risk_score) || 0} 分`;
    setHidden('result', false);
    setHidden('batchResult', true);
    byId('result')?.scrollIntoView({ behavior: 'smooth', block: 'start' });

    updateLatestSnapshot({
        title: getRecordTitle(result),
        summary: getPrimarySummary(result),
        tags: [
            getRiskPresentation(result.risk_level).label,
            `${Number(result.risk_score) || 0} 分`,
            getAnalysisModeLabel(result)
        ],
        meta: `${formatSender(result)} | ${formatDateTime(result.timestamp)}`
    });
}

function buildBatchCsv(batchData) {
    const rows = [['file_name', 'risk_level', 'risk_score', 'analysis_mode', 'subject', 'from_address', 'top_reason']];
    (batchData.results || []).forEach(item => {
        rows.push([
            item.source_file || '',
            item.risk_level || '',
            item.risk_score ?? '',
            getAnalysisModeLabel(item),
            item.email_summary?.subject || '',
            item.email_summary?.from_address || '',
            (item.reasons || [])[0] || ''
        ]);
    });

    return rows.map(row => row.map(value => `"${String(value ?? '').replace(/"/g, '""')}"`).join(',')).join('\n');
}

function exportBatchJson() {
    if (!state.latestBatchResult) return;
    downloadBlob(JSON.stringify(state.latestBatchResult, null, 2), `batch_analysis_${Date.now()}.json`, 'application/json;charset=utf-8');
}

function exportBatchCsv() {
    if (!state.latestBatchResult) return;
    downloadBlob(buildBatchCsv(state.latestBatchResult), `batch_analysis_${Date.now()}.csv`, 'text/csv;charset=utf-8');
}

function buildBatchSummaryBar(summary) {
    const total = Number(summary.processed_files || 0) || 1;
    const high = Math.round(((summary.risk_distribution?.high || 0) / total) * 100);
    const medium = Math.round(((summary.risk_distribution?.medium || 0) / total) * 100);
    const low = Math.round(((summary.risk_distribution?.low || 0) / total) * 100);

    return `
        <div class="report-grid-4">
            <article class="distribution-card">
                <div class="distribution-head"><span>高风险占比</span><strong>${high}%</strong></div>
                <div class="distribution-track"><span class="distribution-fill risk-high" style="width:${high}%"></span></div>
            </article>
            <article class="distribution-card">
                <div class="distribution-head"><span>中风险占比</span><strong>${medium}%</strong></div>
                <div class="distribution-track"><span class="distribution-fill risk-medium" style="width:${medium}%"></span></div>
            </article>
            <article class="distribution-card">
                <div class="distribution-head"><span>低风险占比</span><strong>${low}%</strong></div>
                <div class="distribution-track"><span class="distribution-fill risk-low" style="width:${low}%"></span></div>
            </article>
        </div>
    `;
}

function showBatchItemDetail(index) {
    const item = state.latestBatchResult?.results?.[index];
    if (!item) return;
    state.latestAnalysisResult = item;
    openModal(getRecordTitle(item), buildAnalysisBody(item));
}

function showBatchResult(batchData) {
    state.latestBatchResult = batchData;
    state.latestAnalysisResult = null;
    state.latestImapScanResult = null;

    const summary = batchData.summary || {};
    const failures = batchData.failed_items || [];
    const sortedResults = [...(batchData.results || [])].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));

    byId('batchResultContent').innerHTML = `
        <div class="batch-toolbar">
            <button class="btn-secondary" type="button" data-action="export-batch-json">导出批量 JSON</button>
            <button class="btn-secondary" type="button" data-action="export-batch-csv">导出批量 CSV</button>
        </div>

        <div class="batch-summary-grid">
            <article class="batch-summary-card"><span class="meta-panel-label">总文件数</span><strong>${Number(summary.total_files) || 0}</strong></article>
            <article class="batch-summary-card"><span class="meta-panel-label">成功分析</span><strong>${Number(summary.processed_files) || 0}</strong></article>
            <article class="batch-summary-card"><span class="meta-panel-label">平均分</span><strong>${Number(summary.average_score || 0).toFixed(1)}</strong></article>
            <article class="batch-summary-card"><span class="meta-panel-label">高风险</span><strong>${Number(summary.risk_distribution?.high) || 0}</strong></article>
            <article class="batch-summary-card"><span class="meta-panel-label">中风险</span><strong>${Number(summary.risk_distribution?.medium) || 0}</strong></article>
            <article class="batch-summary-card"><span class="meta-panel-label">低风险</span><strong>${Number(summary.risk_distribution?.low) || 0}</strong></article>
        </div>

        ${buildBatchSummaryBar(summary)}

        <section class="report-section">
            <div class="section-heading">
                <h4>批量审查板</h4>
                <p>已按风险分从高到低排序。</p>
            </div>
            <div class="batch-board">
                ${sortedResults.length ? sortedResults.map(item => {
                    const originalIndex = (batchData.results || []).indexOf(item);
                    const risk = getRiskPresentation(item.risk_level);
                    return `
                        <article class="batch-case">
                            <div class="batch-case-header">
                                <div class="batch-case-secondary">
                                    <h4 class="batch-case-title">${escapeHtml(getRecordTitle(item))}</h4>
                                    <div class="batch-case-meta">
                                        <span class="case-tag">${escapeHtml(risk.label)}</span>
                                        <span class="case-tag">${Number(item.risk_score) || 0} 分</span>
                                        <span class="case-tag">${escapeHtml(getAnalysisModeLabel(item))}</span>
                                    </div>
                                </div>
                                <div class="batch-case-actions">
                                    <button class="btn-tertiary" type="button" data-action="open-batch-detail" data-index="${originalIndex}">查看详情</button>
                                </div>
                            </div>
                            <p class="batch-case-excerpt">${escapeHtml(getPrimarySummary(item))}</p>
                            <div class="batch-bar">
                                <span class="batch-bar-fill ${risk.className}" style="width:${Math.max(6, Math.min(100, Number(item.risk_score) || 0))}%"></span>
                            </div>
                        </article>
                    `;
                }).join('') : '<div class="empty-state-note">当前没有可展示的批量结果。</div>'}
            </div>
        </section>

        ${failures.length ? `
            <section class="report-section">
                <div class="section-heading">
                    <h4>未成功处理的文件</h4>
                    <p>以下文件未进入最终结果，请单独复核。</p>
                </div>
                <div class="batch-failure-list">
                    ${failures.map(item => `
                        <div class="batch-failure-item">
                            <strong>${escapeHtml(item.file_name || 'unknown')}</strong>
                            <div>${escapeHtml(item.error || '未知错误')}</div>
                        </div>
                    `).join('')}
                </div>
            </section>
        ` : ''}
    `;

    setHidden('batchResult', false);
    byId('batchResult')?.scrollIntoView({ behavior: 'smooth', block: 'start' });

    updateLatestSnapshot({
        title: `批量筛查 · ${Number(summary.processed_files) || 0} 份样本`,
        summary: `平均分 ${Number(summary.average_score || 0).toFixed(1)}，高风险 ${Number(summary.risk_distribution?.high) || 0} 份。`,
        tags: [
            `总数 ${Number(summary.total_files) || 0}`,
            `高风险 ${Number(summary.risk_distribution?.high) || 0}`,
            `中风险 ${Number(summary.risk_distribution?.medium) || 0}`,
            `低风险 ${Number(summary.risk_distribution?.low) || 0}`
        ],
        meta: `生成时间 ${formatDateTime(summary.generated_at)}`
    });
}

