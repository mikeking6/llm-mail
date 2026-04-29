# 基于规则引擎与大语言模型融合的钓鱼邮件检测系统

这是一个面向本地部署和演示场景的钓鱼邮件检测系统。系统支持邮件文本检测、`.eml` 文件检测和 IMAP 邮箱扫描，并将规则引擎与大语言模型语义分析结果进行融合，输出风险分数、风险等级、钓鱼类型、可疑证据和处置建议。

## 功能特性

- 邮件文本、`.eml` 文件和 IMAP 邮箱扫描三种输入方式
- 规则检测：紧急诱导、可疑链接、品牌仿冒、敏感信息索取、认证失败、高风险附件、HTML 表单等
- LLM 语义分析：支持 OpenAI-compatible 接口和 Claude/Anthropic 接口配置
- 多种融合策略：仅规则、仅 LLM、加权平均、最大分数、保守策略
- Web 控制台：检测结果、历史记录、统计概览、模型配置和评估实验
- 本地 SQLite 历史记录存储
- 内置评估与消融实验脚本

## 项目结构

```text
llm-mail/
├── src/                         # 核心后端源码
│   ├── api/                     # FastAPI 应用、路由和请求/响应模型
│   ├── connectors/              # IMAP 邮箱连接器
│   ├── fusion/                  # 规则结果与 LLM 结果融合策略
│   ├── llm/                     # 大语言模型配置、提示词和 Provider
│   ├── parsers/                 # 文本邮件和 .eml 文件解析
│   ├── rules/                   # 内置钓鱼邮件检测规则
│   ├── storage/                 # SQLite 历史记录存储
│   ├── detector.py              # 主检测流程
│   ├── models.py                # 核心数据模型
│   └── scorer.py                # 风险评分逻辑
├── web/                         # 前端模板、CSS 和 JavaScript
├── evaluation/                  # 评估脚本、评估数据集和报告
├── run_server.py                # 启动 Web/API 服务
├── run_evaluation.py            # 运行基础评估和消融实验
├── build.py                     # 打包脚本
├── app_launcher.py              # 打包程序启动入口
├── requirements.txt             # Python 依赖
└── .env.example                 # 环境变量示例
```

## 快速开始

建议使用 Python 3.11 或 3.12。

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
python run_server.py
```

启动后访问：

- Web 控制台：http://127.0.0.1:8000
- API 文档：http://127.0.0.1:8000/docs

开发时可以启用自动重载：

```powershell
python run_server.py --reload
```

## LLM 配置

复制 `.env.example` 为 `.env` 后，按需配置模型服务。`.env` 中可能包含 API Key，请不要提交到 GitHub。

示例：

```dotenv
LLM_PROVIDER=qwen
DASHSCOPE_API_KEY=sk-xxxxxxxxxxxxx
QWEN_MODEL=qwen-plus
QWEN_BASE_URL=https://dashscope.aliyuncs.com/compatible-mode/v1
USE_LLM=false
```

项目也支持 OpenAI-compatible 模型层和 Claude/Anthropic 接口，具体字段可参考 `src/llm/config.py` 与 `.env.example`。

## 运行评估

仅规则模式评估：

```powershell
python run_evaluation.py
```

启用 LLM 的基础评估：

```powershell
python run_evaluation.py --llm
```

消融实验：

```powershell
python run_evaluation.py --ablation
```

评估报告会输出到 `evaluation/reports/`。

## 当前评估结果

基于项目内 240 封邮件评估集：

| 模式 | 准确率 | 召回率 | F1 |
| --- | --- | --- | --- |
| 仅规则模式 | 79.58% | 63.33% | 0.7562 |
| 规则 + LLM 加权融合 | 97.92% | 99.17% | 0.9794 |

这些结果来自 `evaluation/reports/evaluation_rules.json` 和 `evaluation/reports/evaluation_llm.json`。

## 许可证

如需开源发布，建议在上传前补充 `LICENSE` 文件。
