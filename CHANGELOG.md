# Changelog

## v1.1.0 — 2026-12-31

- 新增 `agy_cli_patch.py`：Antigravity CLI（`agy.exe`）补丁器，支持 **v1.6.6**（Windows x86-64）
- 3 个门控点 / 4 处补丁（共 20 字节），全部按签名动态定位：
  - rcx 门控 ×2（`handleAuthResult.func1` / `checkConsumerPlanEligibility`）：`80 79 08 00` → `48 85 c9 90`
  - `IneligibilityFromResult` ×1：`80 78 08 00` → `48 85 c0 90`
  - `PersonalAuthValidator.Validate` ×1（内置 LS 兜底）：`80 78 08 00 66 90 74 xx` → `c6 40 08 01 90 90 90 90`
- 与 2.0 版同款安全设计：`.agybak` 备份、SHA256 校验、逐偏移复核、写后复验、失败自动回滚、幂等
- 新增 `patch_cli.bat` 双击入口（纯 ASCII，运行时解析路径，末尾暂停）

## v1.0.1 — 2026-12-26

- 实测验证支持最新版 Antigravity **2.43.1**（Windows x86-64，偏移 `0x2588002`，disp32 `rsp+0x98`）
- 更新 `README.md` 与 `ag_patch.py` 版本适配记录

## v1.0.0 — 2026-12-26

- 首次公开版本
- 支持 Antigravity 2.36.0 – 2.40.0（Windows x86-64）
- 2.40.0 适配：签名改为「je 之后 2~16 字节内出现尾锚」的宽松形式，
  兼容 disp8 / disp32 两种取 token 编码
- 新增签名失配诊断（识别 `cmp + 0F 84` 长跳形态、字段残留计数等）
- 幂等、自动备份 + SHA256 校验、写后 5 项复验、失败自动回滚
- `patch.bat` 双击入口（纯 ASCII，运行时解析路径）
