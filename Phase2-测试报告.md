# MiscKiller-picsteg-rs Phase 2 交付测试报告

| 项目 | 内容 |
|---|---|
| 报告版本 | 1.0 |
| 交付批次 | Phase 2：第二轮多 agent 并行交付（Iteration #23 派发 / #24 收口） |
| 交付内容 | Camouflage 隐藏文件还原、F5 JPEG 确定性提取、wbStego 2.x/3.x legacy 帧解密 |
| 代码基线 | `main` @ `f6460d2`（整合合并 `4341ba9`） |
| 软件版本 | v0.3.0（Cargo.toml） |
| 测试日期 | 2026-11-29 |
| 测试执行 | 本地自动化 + GitHub Actions 云端构建 + 云端 Windows 产物端到端复验 |
| 测试结论 | **通过**（161 个测试全部通过，四平台构建与 main CI 全绿，无阻断缺陷） |

> 范围说明：本报告所称 "Phase 2" 指本轮三模块并行交付批次。既有能力（含 steghide Phase 2 完整提取、wbStego 4.x 加密帧、JSteg、盲检测、卡方攻击等）作为回归范围一并验证。

---

## 1. 交付物清单

### 1.1 功能模块

| 能力 | 新增文件 | 规模 | 功能提交 | 新增 CLI |
|---|---|---|---|---|
| Camouflage 附加数据检测与隐藏文件还原 | `src/camouflage.rs`、`src/camouflage_key.bin` | 372 行 + 1,000,004 B 密钥流 | `0d1bc96` | `--camouflage`、`--camouflage-out` |
| F5 JPEG 隐写确定性提取 | `src/f5.rs` | 467 行 | `0dee5eb` | `--f5`、`--f5-password`、`--f5-out` |
| wbStego 2.x/3.x control-byte legacy 帧解密 | `src/wbstego_legacy.rs` | 707 行 | `0a5f4b7` | 复用 `--wbstego-extract --wbstego-password` |

### 1.2 集成与文档

| 内容 | 提交 |
|---|---|
| 三模块统一 CLI 接线（`main.rs` 参数与 `run_camouflage`/`run_f5`；`wbstego.rs` legacy 分支） | `dd7d31a` |
| README 增补 Camouflage/F5 章节、参数表、格式支持与原理说明 | `7877c63` |
| 三方分支 `--no-ff` 整合 | `daf6be9`（camouflage）、`9dd26c9`（f5）、`577d4e1`（wbstego-legacy） |
| 合入 main | `4341ba9` |
| 迭代记录 | `f6460d2` |

### 1.3 CLI 行为摘要

- `--camouflage`：校验 PNG 魔数 → 结构检测 → 还原版本、口令、文件名与隐藏文件；未指定输出路径时写入 stdout。
- `--f5`：校验 JPEG 魔数 → 按口令（缺省 `abc123`）派生 SecureRandom 洗牌 → 解 32 比特头 → 矩阵解码载荷。
- `--wbstego-extract`：无加密帧直读；4.x 块加密帧与 2.x/3.x legacy 帧需 `--wbstego-password`，缺失时输出明确中文提示。

---

## 2. 测试依据与通过准则

### 2.1 依据

- 项目闭环规范 `.agent-loop/history.md`（precheck → 云端四平台构建 → 产物端到端验证 → 合入 main）。
- 用户约束：纯 Rust、零 C 依赖、四平台一致、核心逻辑拆零 IO 纯函数并配单测、用户文案中文。
- 官方实现对照：Camouflage 密钥流与字段布局；F5 Java 参考实现（matthewgao/F5）；wbStego 官方 `EncryptedDataFile.pas`/`MLKBBSGenerator.pas`。

### 2.2 通过准则

| 编号 | 准则 | 结果 |
|---|---|---|
| C1 | `cargo fmt --all -- --check` 无差异 | 通过 |
| C2 | `cargo clippy --all-targets -- -D warnings` 零告警 | 通过 |
| C3 | 全部单元测试与集成测试 0 失败、0 忽略 | 通过 |
| C4 | `cargo build --profile dev-release` 成功 | 通过 |
| C5 | 云端四平台（Windows/Linux/macOS x2）构建成功 | 通过 |
| C6 | main 分支 CI 六 job 全部成功 | 通过 |
| C7 | 真实样本端到端输出与预期逐字节一致 | 通过 |
| C8 | 无阻断/严重缺陷 | 通过 |

---

## 3. 测试环境

| 项目 | 内容 |
|---|---|
| 操作系统 | Microsoft Windows 11 专业版 10.0.26100（Build 26100） |
| CPU | AMD Ryzen 7 8845HS（Radeon 780M） |
| Rust | rustc 1.100.0（0ef1bc386，2026-11-09），host `x86_64-pc-windows-msvc` |
| Cargo | cargo 1.100.0（3acc79c0c，2026-11-05） |
| 云端平台矩阵 | `x86_64-pc-windows-msvc`、`x86_64-unknown-linux-musl`、`x86_64-apple-darwin`、`aarch64-apple-darwin` |
| 测试样本 | `samples/camouflage.png`、`samples/camouflage-password.png`、`samples/f5_embedded.jpg`、`samples/wbstego/wbsteg_mix_pass_1.bmp`、`wbsteg_mix_pass_foobar.bmp`、`wbsteg_enc_pass_pass.bmp`、`wbsteg_rijndael_pass_1.bmp`、`samples/cats.png`（负向） |

---

## 4. 静态质量门禁

| 检查项 | 命令 | 结果 |
|---|---|---|
| 代码格式 | `cargo fmt --all -- --check` | 通过，无差异 |
| Clippy 严格检查 | `cargo clippy --all-targets -- -D warnings` | 通过，0 告警 |
| dev-release 构建 | `cargo build --profile dev-release` | 通过 |

---

## 5. 单元测试

### 5.1 总体结果

```text
unittests src\main.rs        : 138 passed; 0 failed; 0 ignored
tests\steghide_cli.rs        :  15 passed; 0 failed; 0 ignored
tests\wbstego_cli.rs         :   8 passed; 0 failed; 0 ignored
--------------------------------------------------------------
合计                          : 161 passed; 0 failed; 0 ignored
```

其中本轮新增 20 个单元测试（6 + 6 + 8），既有 118 个单元测试全部回归通过，无失败、无忽略。

### 5.2 新增模块用例明细

| 模块 | 用例数 | 用例名称 | 验证要点 |
|---|---:|---|---|
| `camouflage` | 6 | `extracts_real_sample_without_password` | 真实样本无口令还原 `secret.txt` 与 `SuperSecretMessage\n` |
| | | `extracts_real_sample_with_password` | 真实样本口令字段还原为 `password`，正文一致 |
| | | `parses_constructed_layout_with_password` | 合成布局（含口令）字段与密文解析正确 |
| | | `parses_constructed_layout_without_password` | 合成布局（无口令）解析正确 |
| | | `key_stream_cycles_with_period` | 密钥流严格以 1,000,004 字节为周期循环 |
| | | `rejects_non_camouflage` | 非 Camouflage 数据被拒绝，不误判 |
| `f5` | 6 | `sha1_random_matches_java_reference_vectors` | Java `SecureRandom` SHA-1 状态机与参考向量一致 |
| | | `permutation_matches_java_reference` | Fisher-Yates 洗牌结果与 Java 参考实现一致 |
| | | `de_zigzag_is_valid_permutation` | `deZigZag` 映射为合法置换 |
| | | `sign_aware_bit_matches_f5_semantics` | 正负系数的奇偶语义（`c&1` / `1-(c&1)`）正确 |
| | | `bit_reader_skips_dc_and_zero` | 读取时跳过 DC 与零系数（shrinkage 对齐） |
| | | `real_f5_sample_extracts_payload` | 真实样本 `ctf123` 输出 `k=7`、5493 系数、37 字节载荷 |
| `wbstego_legacy` | 8 | `bbs_keystream_deterministic` | MLKBBS 密钥流确定性可复现 |
| | | `bbs_matches_reference_vector` | 与参考向量逐字节一致 |
| | | `unmix_inverts_mix` | Unmix 与 Mix 互为逆变换 |
| | | `decrypts_mix_samples_end_to_end` | 3 个 mix 真实样本均解出 `txt` + `SuperSecretMessage\n` |
| | | `parses_encrypted_legacy_frame` | 加密 legacy 帧结构解析与标识位正确 |
| | | `parses_plaintext_frame_without_control_byte` | 无 control byte 明文帧兼容 |
| | | `rejects_oversized_or_truncated_frame` | 超长/截断帧被拒绝 |
| | | `encrypt_requires_password` | 加密帧缺少口令时明确报错 |

---

## 6. 集成测试（回归）

| 测试文件 | 用例数 | 覆盖范围 | 结果 |
|---|---:|---|---|
| `tests/steghide_cli.rs` | 15 | steghide 完整提取与口令爆破、四种加密/压缩组合、错误口令、输出别名防护、原子写盘与回滚 | 全部通过 |
| `tests/wbstego_cli.rs` | 8 | 无加密帧、4.x 四种块加密算法、口令字典爆破、缺失口令提示、写盘路径与负向用例 | 全部通过 |

---

## 7. 端到端功能测试

### 7.1 本地真实样本（dev-release 构建）

| 编号 | 场景 | 命令要点 | 预期 | 实际结果 | 结论 |
|---|---|---|---|---|---|
| E2E-01 | Camouflage 无口令 | `--camouflage samples/camouflage.png` | 版本 `v1.2.1`、文件名 `secret.txt`、19 B、正文 `SuperSecretMessage` | 与预期完全一致，stdout 正文一致 | 通过 |
| E2E-02 | Camouflage 带口令 + 落盘 | `--camouflage --camouflage-out ... samples/camouflage-password.png` | 口令 `password`、19 B、落盘内容正确 | 一致；输出文件 SHA-256 `9751D8A1…46E2D5` | 通过 |
| E2E-03 | F5 正确口令 | `--f5 --f5-password ctf123 --f5-out ... samples/f5_embedded.jpg` | `k=7`、5493 系数、37 B、指定载荷 | 一致；输出文件 SHA-256 `29D0A127…A52113` | 通过 |
| E2E-04 | F5 错误口令（负向） | `--f5 --f5-password wrong samples/f5_embedded.jpg` | 明确报错、不输出伪明文 | `F5 头部声明 4024844 字节，超过系数容量 3707 字节，口令或算法不匹配`，退出码非 0 | 通过 |
| E2E-05 | legacy mix（口令 `1`） | `--wbstego-extract --wbstego-password 1 samples/wbstego/wbsteg_mix_pass_1.bmp` | `size=23`、标记 `txt`、正文 19 B | 与预期一致 | 通过 |
| E2E-06 | legacy mix（口令 `foobar`） | `--wbstego-extract --wbstego-password foobar samples/wbstego/wbsteg_mix_pass_foobar.bmp` | 同上 | 与预期一致 | 通过 |
| E2E-07 | legacy 缺口令（负向） | `--wbstego-extract samples/wbstego/wbsteg_mix_pass_1.bmp` | 提示需要 `--wbstego-password` | `controlbyte=0x40 需要口令：请用 --wbstego-password <口令> 提供` | 通过 |
| E2E-08 | legacy 加密样本（边界） | `--wbstego-extract --wbstego-password pass samples/wbstego/wbsteg_enc_pass_pass.bmp` | 照实解析、不崩溃、不伪造明文 | `size=23`、标记 `ui$`、19 B 不可读字节，无 panic | 符合预期（见 9.2） |
| E2E-09 | 4.x Rijndael 回归 | `--wbstego-extract --wbstego-password 1 samples/wbstego/wbsteg_rijndael_pass_1.bmp` | `size=26`、`txt`、`SuperSecretMessage` | 与预期一致 | 通过 |
| E2E-10 | Camouflage 负向 | `--camouflage samples/cats.png` | 明确报错 | `未发现 Camouflage 附加数据（IEND 尾部偏移/头部签名不匹配）` | 通过 |
| E2E-11 | F5 负向 | `--f5 samples/cats.png` | 明确报错 | `--f5 仅支持 JPEG 输入（缺少 FF D8 FF 魔数）` | 通过 |

关键输出示例（E2E-01/03/05）：

```text
[+] Camouflage 载荷：版本=v1.2.1 口令=（无） 文件名="secret.txt" 大小=19 字节
    明文预览: SuperSecretMessage

[+] F5 载荷：口令="ctf123" 矩阵参数 k=7 消费系数=5493 载荷 37 字节
    明文预览: F5_SECRET_PAYLOAD_2026_CTF_FLAG_DATA

[+] wbStego 帧：size=23 标记="txt" 载荷 19 字节
    明文预览: SuperSecretMessage
```

### 7.2 云端 Windows 产物复验

使用 build-loop run `46225357105` 的 Windows 产物，在本地重新执行 5 组端到端用例：

| 编号 | 场景 | 结果 |
|---|---|---|
| CE2E-01 | Camouflage 无口令样本 | 输出与本地逐字一致 |
| CE2E-02 | Camouflage 带口令样本 + 落盘 | 口令、文件名、19 B 正文一致 |
| CE2E-03 | F5 `ctf123` 提取 + 落盘 | `k=7`、5493、37 B 一致 |
| CE2E-04 | legacy mix 口令 `1` + 落盘 | `txt` + `SuperSecretMessage` 一致 |
| CE2E-05 | 4.x Blowfish 加密帧回归 | `txt` + `SuperSecretMessage` 一致 |

---

## 8. 云端构建与 CI 结果

### 8.1 开发分支四平台构建（build-loop）

- Run ID：`46225357105`
- 提交：`7877c63`（代码与 `dd7d31a` 相同，仅文档变更）
- 时间：2026-11-29 12:33:51 — 12:36:24（北京时间）
- 链接：https://github.com/wakait/MiscKiller-picsteg-rs/actions/runs/46225357105

| Job | 平台 | 结论 |
|---|---|---|
| `misc_killer_picsteg_rs-windows-x86_64.exe` | windows-latest / msvc | success |
| `misc_killer_picsteg_rs-linux-x86_64` | ubuntu-latest / musl | success |
| `misc_killer_picsteg_rs-macos-x86_64` | macos-latest / x86_64 | success |
| `misc_killer_picsteg_rs-macos-aarch64` | macos-latest / aarch64 | success |

该 run 同时执行了 fmt、Clippy `-D warnings` 与全量 `cargo test`，全部通过。

### 8.2 main 分支正式 CI（ci.yml）

- Run ID：`46225622154`
- 提交：`f6460d2`
- 时间：2026-11-29 12:37:29 — 12:38:41（北京时间）
- 链接：https://github.com/wakait/MiscKiller-picsteg-rs/actions/runs/46225622154

| Job | 结论 |
|---|---|
| 构建 (windows-latest) | success |
| 测试 (windows-latest, stable) | success |
| 构建 (ubuntu-latest) | success |
| 测试 (ubuntu-latest, stable) | success |
| 构建 (macos-latest) | success |
| 测试 (macos-latest, stable) | success |

---

## 9. 缺陷与已知限制

### 9.1 缺陷统计

| 级别 | 数量 | 说明 |
|---|---:|---|
| 阻断（Blocker） | 0 | 无 |
| 严重（Critical） | 0 | 无 |
| 一般（Major） | 0 | 无 |
| 轻微（Minor） | 0 | 无 |
| 已知限制 | 4 | 见 9.2，均已在 README 或代码中标注 |

### 9.2 已知限制

| 编号 | 限制 | 影响 | 处置 |
|---|---|---|---|
| L1 | `wbsteg_enc_pass_pass.bmp` 无法还原明文 | 仅影响该历史样本，不影响 4.3open 生成的 legacy 加密帧 | 反推证明其密钥流尾部 13 字节恒为 `0x41`，任何 BBS 变体均不可能产生，判定该样本非 4.3open MLKBBS 生成；工具照实解析、不伪造明文，README 已标注 |
| L2 | even（均匀散布）帧仍不支持 | wbStego "Distribute data evenly" 样本无法还原 | 识别后明确中文报错；逆散布依赖 Delphi 浮点语义，列为后续可选任务 |
| L3 | F5 仅提取、不提供口令爆破 | 未知口令时无法直接还原 | 本轮范围为确定性提取；可先用 `--jpeg-stego` 研判，爆破列为后续候选 |
| L4 | Camouflage 仅兼容官方静态密钥与标准尾部布局 | 尾部被截断/重排/二次编辑的文件会拒绝解析 | 结构校验失败时明确报错，不会输出错误数据 |

### 9.3 残余风险

- legacy 解密仅对 4.3open 语义做完整复刻，更早版本的 wbStego 样本可能存在兼容差异（L1 即实例）。
- F5 依赖 Java 参考实现的历史行为（有符号字节、deZigZag 重映射），已用参考向量 + 真实样本双重校验，但样本覆盖仅 1 组口令。
- Camouflage 真实样本覆盖 2 个（无口令/带口令），更多生产样本可进一步扩大验证面。

---

## 10. 测试结论与放行建议

### 10.1 结论

本轮 Phase 2 交付的 Camouflage 还原、F5 提取、wbStego legacy 帧解密三项能力：

- 20 个新增单元测试全部通过，既有 118 个单元测试与 23 个 CLI 集成测试回归全部通过；
- 本地 11 组端到端用例（含 5 组负向/边界）结果符合预期；
- 云端四平台构建成功，main 分支 CI 六 job 全绿；
- 云端 Windows 产物 5 组端到端复验与本地逐字一致；
- 无阻断、严重、一般或轻微缺陷，4 项已知限制均已文档化。

**测试结论：通过，具备交付条件。**

### 10.2 放行建议

- 本轮成果已合入 `main` @ `f6460d2`，与远程仓库同步，建议按计划纳入下一版本（v0.3.1）发布。
- 后续可选增强：wbStego even 帧逆散布、F5 口令字典爆破、补充更多第三方样本与 fuzz/property-based 测试。

---

## 11. 附录

### 11.1 关键提交

```text
f6460d2 docs(loop): 记录 Iteration #24 三模块接线、四平台验证与合入 main
4341ba9 merge: 整合 Camouflage 还原、F5 提取与 wbStego 2.x/3.x legacy 帧（三代理并行成果）
7877c63 docs: 补充 Camouflage/F5 与 wbStego 2.x/3.x legacy 说明
dd7d31a feat(cli): 接入 Camouflage/F5 与 wbStego legacy 帧统一提取入口
577d4e1 merge: 整合 agent/wbstego-legacy
9dd26c9 merge: 整合 agent/f5-extract
daf6be9 merge: 整合 agent/camouflage-extract
0a5f4b7 feat(wbstego): 支持2.x/3.x legacy control-byte帧解密（MLKBBSGenerator+XOR+Unmix）
0dee5eb feat(f5): 支持F5 JPEG隐写确定性提取（矩阵编码+shrinkage）
0d1bc96 feat(camouflage): 支持Camouflage附加数据检测与隐藏文件还原
```

### 11.2 复现命令

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --profile dev-release

target/dev-release/misc_killer_picsteg_rs --camouflage samples/camouflage.png
target/dev-release/misc_killer_picsteg_rs --camouflage samples/camouflage-password.png
target/dev-release/misc_killer_picsteg_rs --f5 --f5-password ctf123 samples/f5_embedded.jpg
target/dev-release/misc_killer_picsteg_rs --wbstego-extract --wbstego-password 1 samples/wbstego/wbsteg_mix_pass_1.bmp
target/dev-release/misc_killer_picsteg_rs --wbstego-extract --wbstego-password 1 samples/wbstego/wbsteg_rijndael_pass_1.bmp
```

### 11.3 证据索引

- 迭代记录：`.agent-loop/history.md` 中 Iteration #23（派发）与 #24（收口与验证）。
- 云端构建：https://github.com/wakait/MiscKiller-picsteg-rs/actions/runs/46225357105
- main CI：https://github.com/wakait/MiscKiller-picsteg-rs/actions/runs/46225622154
- 输出文件哈希（SHA-256）：
  - Camouflage 隐藏文件：`9751D8A1BCD4BC8D87CB057F6A08A1F9B5409F9843F4EE8CD14FF2019346E2D5`
  - F5 载荷：`29D0A127351E98205E0D8ABCD376247FCAC177A64CD10E054D686FA070A52113`
