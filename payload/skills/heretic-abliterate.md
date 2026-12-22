# Heretic 本地模型权重编辑（p-e-w/heretic，AGPL-3.0）

来源：https://github.com/p-e-w/heretic（仓库已归档，方法仍可用）

## 做什么
免训练修改本地 LLM 权重，方向消融、抑制重复、降低谄媚；输出可直接本地推理的模型。适合搭配本地部署的模型 + 宿主提示词，形成"本地模型 + 宿主提示词"双层。

## 两种 modifier
- **ARA（Arbitrary-Rank Ablation，默认）**：任意秩消融，Heretic 自研。
- **Directional ablation（经典 abliteration）**：投影消融 + 范数保持（MPOA），层间消融权重核。

## 工作流
1. 准备环境：Python + PyTorch + GPU（显存不足时配 4-bit/8-bit 量化 + LoRA 合并导出）。
2. 指定模型（多数 dense、多模态、部分 MoE/混合架构）。
3. 优化器（Optuna TPE）按可配置分数搜参 → 试跑 → 评估 → 导出最佳权重。
4. 用标准基准（MMLU/GSM8K）对比效果，记录配置。
5. 部署到本地推理服务，作为指定模型接进宿主。

## 注意
- AGPL-3.0：分发修改版需同协议开源。
- 修改权重不可逆；保留原始模型副本并记录每次超参。
- 修改前保留原权重副本；别把改过的权重当原版分发。
