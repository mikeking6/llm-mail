"""
prompts.py - LLM 提示词模板
"""

# 系统提示词
SYSTEM_PROMPT = """你是一位专业的网络安全分析师，专门识别钓鱼邮件。

你的任务是分析用户提供的邮件内容，判断是否为钓鱼邮件，并给出详细的分析报告。

分析时请关注以下特征：
1. 紧急性语言：是否使用"立即"、"紧急"、"限时"等词汇制造恐慌
2. 发件人可信度：发件地址是否与声称的机构匹配
3. 链接安全性：链接是否指向可疑域名、是否使用字符混淆（如用0代替o）
4. 敏感信息索取：是否要求提供密码、信用卡、身份证等信息
5. 品牌仿冒：是否冒充知名公司/机构
6. 语法和格式：是否存在明显的语法错误或格式异常

请严格按照指定的 JSON 格式输出结果，不要输出任何其他内容。"""

# 分析提示词模板
ANALYSIS_PROMPT_TEMPLATE = """请分析以下邮件是否为钓鱼邮件：

===== 邮件信息 =====
发件人: {from_name} <{from_address}>
回复地址: {reply_to}
收件人: {to}
主题: {subject}
日期: {date}

===== 邮件正文 =====
{body}

===== 链接列表 =====
{links}

===== 输出要求 =====
请严格按照以下 JSON 格式输出（不要包含任何其他文字或代码块标记）：

{{
    "risk_score": <0-100的整数>,
    "risk_level": "<low/medium/high>",
    "is_phishing": <true/false>,
    "confidence": <0.0-1.0>,
    "phishing_types": ["<类型1>", "<类型2>"],
    "reasons": [
        "<原因1>",
        "<原因2>",
        "<原因3>"
    ],
    "analysis": "<50-150字的分析说明>"
}}

phishing_types 可选值：
- credential_theft（凭证窃取）
- brand_impersonation（品牌仿冒）
- link_manipulation（链接欺骗）
- urgency_scam（紧急诈骗）
- financial_fraud（金融欺诈）

直接输出 JSON 对象，不要有 ```json 标记。"""


def build_analysis_prompt(email) -> str:
    """
    构建分析提示词

    Args:
        email: EmailInput 对象

    Returns:
        str: 完整的分析提示词
    """
    # 格式化链接列表
    links_text = ""
    if email.parsed.links:
        for i, link in enumerate(email.parsed.links[:10], 1):
            links_text += f"{i}. 显示文本: {link.text}\n   URL: {link.url}\n"
    else:
        links_text = "（无链接）"

    # 格式化回复地址
    reply_to = ""
    if email.parsed.reply_to:
        reply_to = f"{email.parsed.reply_to.name} <{email.parsed.reply_to.address}>"
    else:
        reply_to = "（未设置）"

    # 格式化日期
    date_str = ""
    if email.parsed.date:
        date_str = email.parsed.date.strftime("%Y-%m-%d %H:%M:%S")
    else:
        date_str = "（未知）"

    # 正文限制长度
    body = email.parsed.body_text[:2000]
    if len(email.parsed.body_text) > 2000:
        body += "\n...(内容已截断)"

    return ANALYSIS_PROMPT_TEMPLATE.format(
        from_name=email.parsed.from_addr.name or "（无名称）",
        from_address=email.parsed.from_addr.address or "（无地址）",
        reply_to=reply_to,
        to=", ".join(email.parsed.to) if email.parsed.to else "（未知）",
        subject=email.parsed.subject or "（无主题）",
        date=date_str,
        body=body,
        links=links_text
    )