# Antigravity 2.0 Patcher — `hasValidAuth`

> 非官方工具 / Unofficial · 与 Google 无任何关联 · 不隶属于 Antigravity 官方

给 Antigravity 2.0 的 Manager 组件（`language_server`）打一个 **6 字节补丁**，把
`hasValidAuth` 恒置为 `true`，用于绕过 "User location is not supported" 地区检查。

独立实现，基于 [AvenCores-open-antigravity-patcher](https://github.com/trustybird/AvenCores-open-antigravity-patcher)
v1.3.8 的补丁定义改写，并扩展到上游尚未支持的 **Antigravity 2.40.0 – 2.43.1**。

---

## 状态 / Status

| Antigravity | 文件大小 | 补丁偏移 | je 位移 | 取 token 编码 | 状态 |
|---|---|---|---|---|---|
| 2.36.0 | 214,456,320 | `0x32261CA` | `0x3b` | disp8 | 已验证 |
| 2.37.0 | 215,160,320 | `0x324F4AA` | `0x3b` | disp8 | 已验证 |
| 2.38.0 | 219,926,168 | `0x33865F4` | `0x3e` | disp8 | 已验证 |
| 2.40.0 | 230,495,896 | `0x23BE580` | `0x47` | **disp32** | 已验证 |
| 2.43.1 | 256,059,616 | `0x2588002` | `0x47` | **disp32** | 已验证 |

只覆盖 **Windows x86-64** 的 Antigravity 2.0 Manager。其它组件（IDE / CLI / VS Code 扩展）**不在范围内**。

## 原理

`hasValidAuth` 字段位于结构体 `+8` 偏移。原始机器码（x86-64）：

```
80 78 08 00     cmp byte ptr [rax+8], 0     ; 读 hasValidAuth
74 3b           je  <skip>                  ; 为 0 则跳过正常分支
48 8b 54 24 70  mov rdx, [rsp+0x70]         ; 取 token
48 89 50 60     mov [rax+0x60], rdx         ; 写回结构体（尾锚）
```

补丁把前 6 个字节替换为：

```
c6 40 08 01     mov byte ptr [rax+8], 1     ; 直接赋 true
90 90           nop ; nop                    ; 恒不跳转
```

文件大小不变，PE 结构不动。

**版本适配要点**：2.40.0 起栈帧变大，编译器把 `mov rdx,[rsp+XX]` 从
disp8 编码（`48 8b 54 24 70`）改成了 disp32 编码（2.40.0 为 `48 8b 94 24 90 00 00 00`，
2.43.1 为 `48 8b 94 24 98 00 00 00`）。
旧签名写死了 `48 8b . 24 .` 因此失配。本脚本使用「je 之后 2~16 字节内出现尾锚」
的宽松签名，同时兼容两种编码，并强制要求**唯一命中**。

## 环境要求

- Windows 10 / 11，x86-64（脚本另含 macOS / Linux 的路径布局，但未做实测）
- Python 3.8+（零第三方依赖）
- 已安装 Antigravity 2.0

## 用法

```bash
# 打补丁（默认，幂等：已打补丁会直接退出，不改文件）
python ag_patch.py

# 只检查状态，不修改任何文件
python ag_patch.py --check

# 从 .agybak 备份回滚到原始文件
python ag_patch.py --restore

# 若 Antigravity 正在运行，自动结束它再打
python ag_patch.py --force

# 手动指定安装目录
python ag_patch.py --path "D:\somewhere\antigravity"
```

Windows 下可直接双击 `patch.bat`（自动暂停，方便看结果）。

每次 Antigravity 自动更新会覆盖 `language_server.exe`，**补丁失效，重跑一次即可**。
注意：更新也会把旧的 `language_server.exe.agybak` 一起清掉，脚本会自动重新生成备份。

## 安全设计

- 签名必须**唯一命中**才动手 —— 0 处或 ≥2 处一律拒绝，不猜
- 写前必须先备份（`language_server.exe.agybak`）并做 SHA256 一致性校验
- 只 `seek` 到偏移写 6 字节，不做全量重写
- 写后独立复验：大小 / 原始签名残留 0 / 补丁签名 1 / PE 头 / 哈希变化
- 任一项不通过 → **自动从备份回滚**
- 已打补丁则直接返回（幂等）
- 签名失配时输出诊断信息（是否出现 `cmp + 0F 84` 长跳形态、字段是否还在等）

## 解决不了的问题

以下问题**不是**这个补丁能解决的：

| 错误 | 原因 |
|---|---|
| HTTP 403 `SUBSCRIPTION_REQUIRED` | 账号 / 订阅问题，需要 Google AI 订阅或换账号 |
| HTTP 429 `RESOURCE_EXHAUSTED` | 配额耗尽，需重置数据目录（`%APPDATA%\Antigravity`）后再登录 |
| HTTP 500 | 服务端问题 |

补丁只解决 `HTTP 400 User location is not supported` 这一类。

## 免责声明

- 本工具仅供**学习、研究和互操作性用途**，不承诺任何功能或可用性。
- 修改客户端代码可能违反服务条款，存在账号风险，**使用后果由使用者自行承担**。
- 本工具**不包含**也不分发任何 Google / Antigravity 的二进制文件或商标素材。
- 使用前请确认你所在地区与服务条款；分发行为可能受当地法律及平台规则约束。

## 参考与致谢

- [trustybird/AvenCores-open-antigravity-patcher](https://github.com/trustybird/AvenCores-open-antigravity-patcher) —— 最初的补丁定义与 v1.3.8 基线
- 感谢上游作者及原项目贡献者

## License

GPL-3.0，见 [LICENSE](LICENSE)。上游版权声明同样受 GPL-3.0 保护。
