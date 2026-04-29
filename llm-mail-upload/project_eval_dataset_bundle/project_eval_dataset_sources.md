# 项目评估数据集来源说明

该数据集为 `llm-mail` 项目专门整理，数据结构与当前评估器保持一致，可直接被现有评估流程读取。

## 输出文件

- `project_eval_phishing.json`
- `project_eval_legitimate.json`

## 公开数据来源

- Nazario: https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/Nazario.csv
- CEAS_08: https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/CEAS_08.csv
- Enron: https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/Enron.csv
- SpamAssasin: https://github.com/rokibulroni/Phishing-Email-Dataset/blob/main/SpamAssasin.csv
- Phishing_Email: https://huggingface.co/datasets/zefang-liu/phishing-email-dataset/blob/main/Phishing_Email.csv

## 数据整理原则

- 仅保留正文长度合适、文本可读、具备邮件内容特征的样本。
- 钓鱼邮件子集优先保留账号验证、凭据窃取、账单支付、物流通知、账户异常、安全提醒等更贴合本项目场景的样本。
- 在钓鱼样本筛选过程中，尽量剔除成人推广、药品广告、赌场推广等与“钓鱼邮件识别系统”主题不一致的普通垃圾邮件。
- 正常邮件子集优先保留办公沟通、系统通知、账单回执、新闻简报、校园服务等样本。
- 对仅包含纯文本内容的数据源，统一补全为简化邮件头格式，便于当前项目解析器稳定处理。
- 为了覆盖新增规则，构建脚本会在样本中混合认证通过/失败/缺失三种头部状态，并为部分补充钓鱼样本生成 HTML 表单结构。
- 不再使用本地规则引擎分数作为样本保留门槛，避免评估集与规则模型同源筛选导致的偏置。
- 抽样时按低/中/高信号强度分桶选取，保证同类样本中存在边界样本与困难样本。
- 额外补充少量项目自编样本，以增强中文场景、校园场景、云服务场景和现代品牌仿冒场景覆盖。

## 最终样本规模

- 钓鱼邮件样本：120
- 正常邮件样本：120
- 总样本数：240

## 来源构成

### 钓鱼邮件

- rokibulroni/Phishing-Email-Dataset - Nazario: 85
- rokibulroni/Phishing-Email-Dataset - CEAS_08: 25
- project supplemental samples: 10

### 正常邮件

- rokibulroni/Phishing-Email-Dataset - Enron: 70
- rokibulroni/Phishing-Email-Dataset - SpamAssasin: 40
- project supplemental samples: 10

## 标注与适配说明

- 所有正常邮件统一标注为 `expected_level = low`。
- 钓鱼邮件按照凭据索取程度、紧迫性、资金风险、物流欺诈和账号接管风险，重新标注为 `expected_level = medium` 或 `high`。
- 这版数据集已经开始覆盖认证失败、显示名仿冒、身份与内容场景不匹配、HTML 表单等新增规则。
- `R008_attachment_risk` 目前无法通过这套文本评估集充分覆盖，因为现有评估链路使用的是文本解析而不是 `.eml` 附件解析。
- 该数据集当前放在 `project_eval_dataset_bundle/` 中，尚未自动替换 `evaluation/datasets/*.json`。
