function buildImapFormData(includeScanFields = false) {
    const formData = new FormData();
    formData.append('host', byId('imapHost')?.value || '');
    formData.append('port', byId('imapPort')?.value || '993');
    formData.append('username', byId('imapUsername')?.value || '');
    formData.append('password', byId('imapPassword')?.value || '');

    if (includeScanFields) {
        formData.append('folder', byId('imapFolder')?.value || 'INBOX');
        formData.append('limit', byId('imapLimit')?.value || '10');
        formData.append('use_llm', String(!!byId('imapUseLlm')?.checked));
        formData.append('fusion_method', byId('imapFusionMethod')?.value || 'weighted_average');
        formData.append('save_history', String(!!byId('imapSaveHistory')?.checked));
    }

    return formData;
}

function validateImapCredentials() {
    if (!byId('imapUsername')?.value || !byId('imapPassword')?.value) {
        notify('请填写邮箱地址和密码或授权码。', 'warning', 'IMAP');
        return false;
    }
    return true;
}

function initIMAP() {
    byId('imapTestBtn')?.addEventListener('click', testIMAP);
    byId('imapScanBtn')?.addEventListener('click', scanIMAP);

    byId('imapUsername')?.addEventListener('blur', event => {
        const email = event.target.value;
        if (!email.includes('@')) return;
        const domain = email.split('@')[1];
        const servers = {
            'gmail.com': 'imap.gmail.com',
            'qq.com': 'imap.qq.com',
            '163.com': 'imap.163.com',
            '126.com': 'imap.126.com',
            'outlook.com': 'outlook.office365.com',
            'hotmail.com': 'outlook.office365.com',
            'sina.com': 'imap.sina.com',
            'yahoo.com': 'imap.mail.yahoo.com'
        };
        if (servers[domain] && byId('imapHost')) byId('imapHost').value = servers[domain];
    });
}

async function testIMAP() {
    if (!validateImapCredentials()) return;

    const button = byId('imapTestBtn');
    if (!button) return;
    button.disabled = true;
    button.textContent = '连接中...';

    try {
        const response = await fetch(`${API_BASE}/imap/connect`, {
            method: 'POST',
            body: buildImapFormData(false)
        });
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '连接失败');

        byId('imapConnectionSummary').innerHTML = `
            <strong>连接正常</strong>
            <p>收件箱共 ${Number(data.inbox_count) || 0} 封邮件，前几个文件夹：${escapeHtml((data.folders || []).slice(0, 5).join('、') || '无')}。</p>
        `;
        notify('IMAP 连接成功。', 'success', 'IMAP');
    } catch (error) {
        console.error('testIMAP failed:', error);
        byId('imapConnectionSummary').innerHTML = `
            <strong>连接失败</strong>
            <p>${escapeHtml(error.message || '无法连接到指定邮箱。')}</p>
        `;
        notify(error.message || '连接失败', 'error', 'IMAP');
    } finally {
        button.disabled = false;
        button.textContent = '测试连接';
    }
}

async function scanIMAP() {
    if (!validateImapCredentials()) return;

    const useLlm = !!byId('imapUseLlm')?.checked;
    if (!ensureLlmReady(useLlm)) return;

    const button = byId('imapScanBtn');
    if (button) {
        button.disabled = true;
        button.textContent = '扫描中...';
    }

    setHidden('imapLoading', false);
    setHidden('imapResult', true);

    try {
        const response = await fetch(`${API_BASE}/imap/scan`, {
            method: 'POST',
            body: buildImapFormData(true)
        });
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '邮箱扫描失败');

        showImapResult(data);
        if (byId('imapSaveHistory')?.checked) maybeRefreshConsoleData();
        notify('邮箱扫描完成。', 'success', 'IMAP', 2200);
    } catch (error) {
        console.error('scanIMAP failed:', error);
        notify(error.message || '邮箱扫描失败', 'error', 'IMAP');
    } finally {
        setHidden('imapLoading', true);
        if (button) {
            button.disabled = false;
            button.textContent = '开始扫描';
        }
    }
}

function showImapItemDetail(index) {
    const item = state.latestImapScanResult?.results?.[index];
    if (!item) return;
    state.latestAnalysisResult = item;
    openModal(getRecordTitle(item), buildAnalysisBody(item));
}

function showImapResult(data) {
    state.latestImapScanResult = data;
    state.latestAnalysisResult = null;
    state.latestBatchResult = null;

    const results = [...(data.results || [])].sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));
    const summary = data.summary || {};

    byId('imapResultContent').innerHTML = `
        <div class="batch-summary-grid scan-summary-grid">
            <article class="batch-summary-card"><span class="meta-panel-label">已扫描邮件</span><strong>${Number(data.total_scanned) || 0}</strong></article>
            <article class="batch-summary-card"><span class="meta-panel-label">高风险</span><strong>${Number(summary.high_risk) || 0}</strong></article>
            <article class="batch-summary-card"><span class="meta-panel-label">中风险</span><strong>${Number(summary.medium_risk) || 0}</strong></article>
            <article class="batch-summary-card"><span class="meta-panel-label">低风险</span><strong>${Number(summary.low_risk) || 0}</strong></article>
        </div>

        <section class="report-section">
            <div class="section-heading">
                <h4>巡检结果列表</h4>
                <p>默认已按风险分从高到低排序。</p>
            </div>
            <div class="scan-list">
                ${results.length ? results.map(item => {
                    const originalIndex = (data.results || []).indexOf(item);
                    const risk = getRiskPresentation(item.risk_level);
                    return `
                        <article class="scan-item">
                            <div class="scan-item-main">
                                <h4>${escapeHtml(item.imap_info?.subject || '(无主题)')}</h4>
                                <div class="scan-item-meta">
                                    <span class="case-tag">${escapeHtml(risk.label)}</span>
                                    <span class="case-tag">${Number(item.risk_score) || 0} 分</span>
                                    <span class="case-tag">${escapeHtml(formatSender(item))}</span>
                                </div>
                                <p class="history-summary">${escapeHtml(getPrimarySummary(item))}</p>
                            </div>
                            <div class="history-side">
                                <strong>${Number(item.risk_score) || 0} 分</strong>
                                <button class="btn-tertiary" type="button" data-action="open-imap-detail" data-index="${originalIndex}">查看详情</button>
                            </div>
                        </article>
                    `;
                }).join('') : '<div class="empty-state-note">当前没有返回可展示的扫描结果。</div>'}
            </div>
        </section>
    `;

    byId('imapConnectionSummary').innerHTML = `
        <strong>最近一次扫描已完成</strong>
        <p>共检查 ${Number(data.total_scanned) || 0} 封邮件，其中高风险 ${Number(summary.high_risk) || 0} 封。</p>
    `;

    setHidden('imapResult', false);
    byId('imapResult')?.scrollIntoView({ behavior: 'smooth', block: 'start' });

    updateLatestSnapshot({
        title: `邮箱巡检 · ${Number(data.total_scanned) || 0} 封邮件`,
        summary: `高风险 ${Number(summary.high_risk) || 0} 封，中风险 ${Number(summary.medium_risk) || 0} 封。`,
        tags: [
            `高风险 ${Number(summary.high_risk) || 0}`,
            `中风险 ${Number(summary.medium_risk) || 0}`,
            `低风险 ${Number(summary.low_risk) || 0}`
        ],
        meta: `扫描时间 ${new Date().toLocaleString()}`
    });
}

