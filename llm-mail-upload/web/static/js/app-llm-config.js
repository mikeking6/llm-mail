async function loadLLMConfig() {
    try {
        const response = await fetch(`${API_BASE}/llm/config`);
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '加载模型配置失败');

        state.currentLlmConfig = data;
        state.llmConfigLoaded = true;
        populateLLMConfigForm(data);
        renderLLMConfigStatus(data);
        setLLMFeedback('', '');
    } catch (error) {
        console.error('loadLLMConfig failed:', error);
        state.llmConfigLoaded = false;
        setLLMFeedback(error.message || '加载模型配置失败', 'error');
    }
}

function populateLLMConfigForm(config) {
    const providerSelect = byId('llmProvider');
    const modelInput = byId('llmModel');
    const baseUrlInput = byId('llmBaseUrl');
    const apiKeyInput = byId('llmApiKey');
    const keyHint = byId('llmKeyHint');
    if (!providerSelect || !modelInput || !baseUrlInput || !apiKeyInput || !keyHint) return;

    providerSelect.innerHTML = (config.supported_providers || [])
        .map(item => `<option value="${escapeHtml(item.value)}">${escapeHtml(item.label)}</option>`)
        .join('');

    providerSelect.value = config.provider || '';
    modelInput.value = config.model || '';
    baseUrlInput.value = config.base_url || '';
    apiKeyInput.value = '';

    if (config.api_key_configured) {
        keyHint.textContent = `已保存 Key：${config.api_key_hint}，留空则继续使用当前 Key`;
    } else {
        keyHint.textContent = '当前未保存 API Key，请先填写可用 Key';
    }

    updateLLMPlaceholders();
}

function renderLLMConfigStatus(config) {
    const provider = byId('llmCurrentProvider');
    const model = byId('llmCurrentModel');
    const health = byId('llmCurrentHealth');
    if (!provider || !model || !health) return;

    provider.textContent = config.provider_label || config.provider || '未配置';
    model.textContent = config.model
        ? `当前模型：${config.model}`
        : '尚未配置模型名称';

    if (config.llm_available) {
        health.textContent = '状态正常：当前模型连接可用';
    } else if (config.llm_error) {
        health.textContent = `当前状态：${config.llm_error}`;
    } else {
        health.textContent = '当前状态：等待配置或待验证';
    }
}

function updateLLMPlaceholders() {
    const provider = byId('llmProvider')?.value;
    const baseUrlInput = byId('llmBaseUrl');
    const modelInput = byId('llmModel');
    if (!provider || !baseUrlInput || !modelInput) return;

    if (provider === 'claude') {
        baseUrlInput.placeholder = 'Claude 官方接口可留空，若使用代理可填写 URL';
        modelInput.placeholder = '例如：claude-3-5-haiku-latest';
    } else {
        baseUrlInput.placeholder = '例如：https://api.openai.com/v1';
        modelInput.placeholder = '例如：gpt-4o-mini、deepseek-chat、o3-mini';
    }
}

async function saveLLMConfig() {
    const button = byId('saveLlmConfigBtn');
    if (!button) return;

    const payload = {
        provider: byId('llmProvider')?.value,
        model: byId('llmModel')?.value.trim(),
        base_url: byId('llmBaseUrl')?.value.trim(),
        api_key: byId('llmApiKey')?.value.trim()
    };

    if (!payload.model) {
        setLLMFeedback('请先填写模型名称。', 'error');
        return;
    }

    button.disabled = true;
    button.textContent = '保存中...';

    try {
        const response = await fetch(`${API_BASE}/llm/config`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await readResponseData(response);
        if (!response.ok) throw new Error(data.detail || '保存模型配置失败');

        state.currentLlmConfig = data;
        populateLLMConfigForm(data);
        renderLLMConfigStatus(data);
        setLLMFeedback(
            data.llm_available
                ? '模型配置已保存并生效。'
                : `模型配置已保存，但当前未通过验证：${data.llm_error || '未知原因'}`,
            data.llm_available ? 'success' : 'error'
        );
        notify(
            data.llm_available ? '模型配置已生效。' : '模型配置已保存，但当前未通过验证。',
            data.llm_available ? 'success' : 'warning',
            '模型配置'
        );
        await checkHealth();
        if (state.evaluationOverviewLoaded) await loadEvaluationOverview();
    } catch (error) {
        console.error('saveLLMConfig failed:', error);
        setLLMFeedback(error.message || '保存模型配置失败', 'error');
        notify(error.message || '保存模型配置失败', 'error', '模型配置');
    } finally {
        button.disabled = false;
        button.textContent = '保存并应用';
    }
}

function setLLMFeedback(message, type) {
    const feedback = byId('llmConfigFeedback');
    if (!feedback) return;

    if (!message) {
        feedback.hidden = true;
        feedback.className = 'feedback-box';
        feedback.textContent = '';
        return;
    }

    feedback.hidden = false;
    feedback.className = `feedback-box ${type}`;
    feedback.textContent = message;
}

