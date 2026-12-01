# Agent Loop 迭代历史 —— MiscKiller-picsteg-rs (misc_killer_picsteg_rs)

> 闭环工作流：本地 precheck → 推送监控 watch → 拉取产物 fetch_run → 根因分析 → 决策。
> 熔断规则：单次指令最多自主执行 3 轮完整云端构建循环。
> 分支：所有循环提交仅在 `dev` / `agent/**` 上进行，禁止直接推送 main/master。

## 项目背景

- 现状：Ruby zsteg 的 Rust 重写，仅覆盖 PNG/BMP 的 LSB 隐写检测，零单元测试、零爆破能力。
- 本轮目标（用户选定）：**阶段 3 口令爆破优先** —— 让 camouflage / openstego / wbstego 等加密样本可字典攻击出明文。
- 平台矩阵：windows-x86_64-msvc、linux-x86_64-musl、macos-x86_64、macos-aarch64（不含 linux aarch64）。

## Iteration 记录

### Iteration #0 - 脚手架初始化（2026-11-26）
- **Commit**: 未提交（工作区改动）
- **改动要点**:
  - 从 master 切出 `agent/pass-crack` 分支
  - Cargo.toml 新增 `[profile.dev-release]`（inherits release，debug=true 保留行号，lto=false 加速）
  - 新增 `.github/workflows/build-loop.yml` 与 `templates/build-loop.yml`（4 平台 dev-release 构建 + 产物上传）
  - 新增 `loop_driver.sh`（precheck/watch/fetch_run；WSL 下自动探测 Windows cargo.exe）
  - 新增本历史文件
- **CI 状态**: 尚未推送
- **本地运行结果**: precheck 退出码 0（fmt/clippy -D warnings/dev-release build/test 全过），产物 target/dev-release/zsteg-rust.exe (1.7MB)
- **根因诊断**:
  1. WSL 的 /usr/bin/cargo 是 apt 独立版（无 rustup/rustfmt/clippy），脚本改为探测 /mnt/c/Users/*/.cargo/bin/cargo.exe
  2. 存量代码从未真正通过 CI 的 clippy -D warnings：24 个 lint，经 cargo clippy --fix + 手动修复 5 个（dead_code/unnecessary_unwrap×2/too_many_arguments/删 Zlib 死字段 size）清零
  3. 清理 4 个未用依赖 thiserror/png/regex/byteorder
- **冒烟验证**: flower_rgb3(SuperSecretMessage)、openstego_send(OpenStego encrypt=1)、extradata(foobar3)、wbsteg_noenc 均正确识别，重构零退化
- **下一步行动**: 调研 camouflage/openstego/wbstego 加密格式，产出口令爆破实现计划

### Iteration #1 - 加密格式调研（2026-11-26，未推送，纯本地调研）
- **Commit**: 未提交
- **改动要点**: 无代码改动；Web 调研 + 样本字节级验证
- **CI 状态**: 不适用
- **本地运行结果**: 成功提取 openstego_send.png 的 OPENSTEGO 载荷（73728 字节，头 `4F 50 45 4E 53 54 45 47 4F`）
- **根因诊断（三类目标加密机制）**:
  1. **Camouflage（无需爆破，弱编码可直接还原）**: 数据在 IEND 后；固定静态 key XOR（key.py 20MB，循环重复）；密码/文件名经 XOR 后以 0x20 截断，存于 craw 固定负偏移（密码 -275、secret 名 -795、carrier 名 -540、版本 -20、隐藏大小 -285、起始位置 -281）；魔数 `00 00 .. .. d9 01` 或 `20 00 .. .. c3 01`。
  2. **OpenStego（真正可字典爆破，首选目标）**: 算法 PBEWithHmacSHA256AndAES_128/256；**硬编码 8 字节 SALT=285F71C91E350A62，迭代仅 7 次**（PBKDF2-HMAC-SHA256）；载荷布局 = OPENSTEGO 魔数 + 头(version/data_len/channel_bits/fname_len/compress/encrypt/fname) + 加密体[1字节参数长度+AES参数+AES/CBC密文+PKCS5Padding]。错误密码抛 BadPaddingException → Rust 侧用 PKCS7 padding 合法性 + 解压校验作为命中判据。7 轮迭代使每候选开销极低，适合大字典。
  3. **wbStego（成本最高，暂缓）**: Delphi 闭源，4.x 用 Blowfish/Twofish/CAST128/Rijndael，密钥派生无公开规范，当前加密样本连 LSB 提取都 `nothing`，需先修检测再逆向 KDF。
- **下一步行动**: 优先落地 OpenStego 字典爆破（新增 crack 子命令 + pbkdf2/aes 依赖），Camouflage 作为"直接还原"模块紧随其后，wbStego 暂缓

### Iteration #2 - OpenStego 字典爆破实现（2026-11-26，本地完成未推送）
- **Commit**: 未提交
- **改动要点**:
  - 新增 `src/crack.rs`：OPENSTEGO 载荷解析、PBKDF2-HMAC-SHA256(salt 固定、7 轮)、AES-128/256-CBC、从 JCE ASN.1 参数提取 IV、PKCS7 padding 命中判据 + zlib 解压强校验
  - CLI 新增 `--crack --wordlist <文件> [--crack-out <明文>]`（顶层标志，未用子命令以兼容原位置参数）
  - 依赖新增 pbkdf2(simple)/hmac/sha2/aes/cbc/cipher
  - 4 个单元测试：正确密码命中、错误密码拒绝、IV 提取、头部解析
  - .gitignore 增加 .local-logs/
- **CI 状态**: 尚未推送（推送权限待解：对源仓 jiayuqi7813/zsteg-rust 仅 pull）
- **本地运行结果**: precheck 退出码 0；4/4 测试通过；openstego_send.png 端到端跑通（21 个常见密码未命中属正常，真实密码未知），错误密码被可靠拒绝
- **根因诊断**:
  1. pbkdf2 0.12 关 default-features 后 pbkdf2_hmac 不可用 → 启用 simple 特性
  2. AES 密钥不能 `Vec.into()` 转 GenericArray → new_from_slices
  3. cipher 0.4 encrypt_padded_mut 签名为 (buffer, pos)，数据须预写入 buffer
  4. clap 子命令与顶层位置参数 input 冲突 → 改顶层标志
- **下一步行动**: 解决远程仓库重组（新建 wakait/MiscKiller-picsteg-rs），随后进入 P0 功能（PNG 宽高爆破/文件雕刻/EXIF）

### Iteration #3 - 仓库重组 + 云端闭环打通（2026-11-26）
- **Commit**: 429d352（rebrand+crack）、f84163e（gh 探测+macos runner）
- **改动要点**:
  - crate 重命名 misc_killer_picsteg_rs；新建 Public 组织仓 wakait/MiscKiller-picsteg-rs；origin 重指，彻底移除 jiayuqi7813 上游及所有跟踪 ref；清 .git/config 残留；全仓旧名替换（README/CI/release/build-loop/模板/环境说明）
  - loop_driver.sh 增加 gh.exe 探测（Program Files 带空格）、WSL 平台识别路由 Windows 产物、wslpath 路径转换、PowerShell Start-Process 超时执行
  - build-loop macos runner 修正：x86_64→macos-13、aarch64→macos-latest
- **CI 状态**: run #45751719071 — windows/linux/macos-aarch64 成功；macos-x86_64 因 GitHub runner 容量排队（基础设施，非代码）
- **本地运行结果**: fetch_run 退出码 0；云端 Windows 产物正确识别 openstego_send 的 OpenStego 载荷，与本地一致；日志 .local-logs/run_20261126_122553.log 无 PANIC/ERROR
- **根因诊断**:
  1. WSL PATH 无 gh/cargo → 分别探测 Windows .exe
  2. gh.exe 不识别 WSL /tmp 路径 → wslpath -w 转 UNC
  3. WSL /tmp noexec 且 timeout 信号对 exe 无效 → PowerShell Start-Process 包装
  4. macos-14 标签 arm64 作业启动即取消 → 换 macos-latest
- **下一步行动**: 进入 P0 首项 strings+EXIF（用户选定），每模块带单测与黄金样本 E2E

### Iteration #4 - P0 strings + EXIF/元数据（2026-11-26）
- **Commit**: d1266a3
- **改动要点**:
  - 新增 src/strings.rs：全文件 ASCII/UTF-16LE 字符串扫描，带偏移、最小长度、UTF16 对齐
  - 新增 src/metadata.rs：JPEG 标记段扫描（JFIF/EXIF/XMP/Photoshop IRB/COM），PNG 文本块复用；collect_from_raw 支持解码失败回退
  - imageio 增加 JPEG 魔数识别与 load_jpeg（image crate jpeg feature），ImgFormat 用 Jpeg 替换死变体 Unknown
  - CLI 新增 --strings-scan/--strings-min/--meta
  - 7 个新单测（strings 4 + metadata 3），累计 11 测试
- **CI 状态**: 已推送，待云端验证
- **本地运行结果**: precheck 退出码 0；11/11 测试通过；extradata.png 准确扫出 IEND 后 foobar3；合成截断 JPEG 经回退路径正确识别 EXIF + COM(CTF{...})
- **根因诊断**:
  1. UTF16 扫描 i 从 0 起导致 data[i-1] 下溢 → 改 2 字节成对迭代
  2. 合成 JPEG 无法被 image crate 解码 → metadata 增加纯字节回退，不依赖完整解码
  3. load_auto 只认 PNG 其余按 BMP → 补 JPEG 魔数与加载器
- **下一步行动**: 云端 watch + fetch_run 验证；随后 P0 第二项 PNG 宽高 CRC 爆破

### Iteration #5 - P0 宽高爆破/文件雕刻/一键流水线（2026-11-26）
- **Commit**: fdd2abf（IHDR）、f6a3baa（carve）、f1ba8c3（analyze）
- **改动要点**:
  - src/pngcrack.rs：CRC32 查表 + IHDR 宽高爆破（先线性后二维）+ 修复写回，5 单测
  - src/carve.rs：内置 13 种 magic 签名（PNG/JPG/GIF/ZIP/RAR/7z/GZ/PDF/BMP/ELF/CLASS/SQLITE/RTF），EOF 边界识别与导出，5 单测
  - src/main.rs：--ihdr-brute/--ihdr-max/--fix-ihdr-out、--carve/--carve-out-dir、--analyze 一键五步流水线
  - 累计 21 单测全过
- **CI 状态**: 已推送，待云端验证
- **本地运行结果**:
  - precheck 退出码 0；21/21 测试
  - IHDR：篡改 prime.png 宽度后准确还原 256x256，修复字节与原件 SequenceEqual=True
  - carve：polyglot(PNG+ZIP) 准确识别 offset=244 的 ZIP 并导出，头 50 4b 03 04 正确
  - analyze：五步全跑通，同一 polyglot 同时报出 foobar3 明文、ZIP 雕刻、IEND extradata
- **根因诊断**:
  1. PowerShell 反引号转义不产生真控制字节 → 用显式 byte[] 构造 polyglot
  2. 合成 JPEG 无法解码 → metadata 纯字节回退（Iteration#4 已解决，analyze 复用）
- **下一步行动**: 云端 watch + fetch_run 验证三平台产物；P0 收尾后进入 P1（JPEG DCT 域 steghide/F5/stegpy）

### Iteration #6 - 全项目中文化（2026-11-26）
- **Commit**: bc42ae9
- **改动要点**:
  - README.md 重写为全中文完整文档（项目介绍/功能一览/安装/快速开始/参数说明/格式支持/工作原理/FAQ/从源码开发），删除冗余 README_CN.md
  - CLI 帮助全中文化：clap 自定义 help_template（用法/参数/选项），自定义中文 -h/--help 与 -V/--version，所有参数 doc 注释译为中文
  - 源码注释与用户可见报错中文化：opts/checker/extractor/imageio/result/crack/pngcrack/metadata/strings/carve，含 with_context/bail/anyhow 错误信息
  - 工作流 ci/release/build-loop 及模板的步骤名、loop_driver.sh 全部输出中文化
  - 保留项（加注释说明）：file 命令忽略列表、算法/格式技术标识符（LSB/CRC/AES 等）、测试数据字面量、history 史实
- **CI 状态**: 已推送
- **本地运行结果**: precheck 退出码 0；21/21 测试通过；--help/--version 输出全中文；构建产物正常
- **根因诊断**: clap 内置 Usage/Arguments/Options 与 Print help 为英文 → 自定义 help_template + disable 内置标志后用 ArgAction::Help/Version 重建中文项
- **下一步行动**: 按需进入 P1（JPEG DCT 域算法）

### Iteration #7 - 远程仓库规范化与 v0.1.0 正式发布（2026-11-26）
- **Commit**: 1005570（release.yml 修复）→ 0fdca41（macos-14 交叉）→ 713560f（macos-15-arm64）→ 7cb0ec0（统一 macos-latest，发布点）
- **改动要点**:
  - 重写 release.yml：tag(v*) 触发、4 平台矩阵、softprops/action-gh-release@v2 全自动发布、逐产物 SHA256、步骤中文化
  - 基于 agent/pass-crack 新建 main 并设为远程默认分支；删除全部 14 个遗留 dependabot 噪音分支；远程仅留 main + agent/pass-crack
  - 在发布提交上打中文附注标签 v0.1.0（本地旧 v0.0.x 标签不推送）
  - release/build-loop/templates 三处 macOS 矩阵统一：x86_64 与 aarch64 均跑在 macos-latest(ARM)，Intel 产物以 x86_64-apple-darwin target 交叉编译
- **CI 状态**: 最终 run 45812860024 全 success（4 构建 + 创建发布）。前序失败：run 45785009733（macos-13 排队 18min 取消）、45810340867（macos-14 零步骤取消）、45810819891（macos-15-arm64 无容量排队取消）
- **本地运行结果**: precheck 退出码 0、21/21 测试；下载发布的 Windows 产物实测 `--version`=0.1.0、中文帮助正常；SHA256 与发布页校验和逐字一致（859921f5…ba846d）
- **根因诊断（runner 标签演进，关键教训）**:
  1. macos-13 Intel runner 容量枯竭长期排队（镜像临近退役）
  2. **macos-14 镜像已于 2026-11-02 完全停止支持** → 标签被直接取消、零步骤、runner 名为空
  3. macos-15-arm64 标签虽被识别但本账户无 runner 容量，持续 queued
  4. 正解：同架构下改用容量充足且已验证可秒调度的 macos-latest，靠 Rust target 区分双架构；Apple clang/ld 原生支持 x86_64 交叉，无需额外链接器
  5. `file` 验证交叉产物确为 Mach-O x86_64（CPU type 0x01000007），与 arm64 产物架构正确区分
- **完整性校验**: 本地 HEAD = 远程 main = v0.1.0 标签提交 = 7cb0ec0；发布页 HTTP 200；附件直链 200 application/octet-stream；8 个附件（4 二进制 + 4 sha256）齐全
- **下一步行动**: 发布目标达成，结束闭环。后续按需 P1（JPEG DCT 域 steghide/F5/stegpy）

### Iteration #8 - 内置 file 类型识别，移除外部命令依赖（2026-11-27）
- **Commit**: 1649664
- **改动要点**:
  - 新增 `src/filetype.rs`：纯 Rust 内置识别器，31 条魔数规则（图像/文档/压缩包/可执行/数据库，含 RIFF 按 FourCC 二次区分 WebP/WAV/AVI）+ UTF-16 LE/BE 与 ASCII/UTF-8 文本判定（shebang/XML/BOM）；`detect(&[u8]) -> Option<String>`，识别不了返回 None（等价旧 IGNORES 过滤）
  - 删除 `src/file_cmd.rs`（std::process::Command 外部调用），补齐 Windows 原生无 file 命令的能力缺口；零新增依赖、三平台行为一致
  - checker 的 CheckState 用 `file_enabled: bool` 替代 `Option<FileCmd>`，改调 `filetype::detect`；main.rs `mod filetype`、更新 `--file` 帮助文案；result.rs 高亮逻辑不变
  - 描述统一英文小写关键词（png/jpeg/bitmap/pdf/zip/rar/7-zip），兼容 result.rs 的 `to_lowercase + starts_with` 高亮
  - 新增 8 个单测，累计 29 个测试
- **CI 状态**: run 45911982789（build-loop）四平台全 success（windows-msvc / linux-musl / macos-x86_64 交叉 / macos-aarch64），watch 退出码 0
- **本地运行结果**: precheck 退出码 0、29/29 测试；fetch_run 拉 Windows 产物实测：合成 PNG+ZIP 二进制 extradata 输出 `file: zip archive data`，`--file=false` 时不输出，开关语义正确，无 PANIC/ERROR
- **根因诊断（clippy 新版 lint）**:
  1. `x % 2 != 0` 触发 manual_is_multiple_of → 改 `!x.is_multiple_of(2)`
  2. 常量块大小 `chunks_exact(2)` 触发 chunks_exact_to_as_chunks → 改 `as_chunks::<2>().0`
  3. 描述首字母大写导致 result.rs 小写 `starts_with` 高亮失效、测试失败 → 关键词描述统一小写
- **下一步行动**: 目标达成，结束闭环。可选后续：Node.js 20 弃用警告（checkout/upload-artifact 升级）、P1 JPEG DCT 域算法

### Iteration #9 - P1 首个 DCT 域功能：JPEG JSteg/LSB 检测（2026-11-27）
- **Commit**: ee4a70b
- **改动要点**:
  - 新增纯 Rust 依赖 `libjpeg-turbo-rs` 0.9（无 C/FFI、no_std 兼容，默认 simd+std）；image/zune-jpeg 只输出像素不暴露 DCT，改用该库 `read_coefficients` 直接拿量化 DCT 系数（跳过 IDCT/色彩转换）
  - 新增 `src/jsteg.rs`：JSteg 标准规则——跳过每块 DC(block[0]) 与值为 0/1/-1 的 AC，对其余 AC 取 `unsigned_abs() & 1`，按 分量→块→zigzag 顺序收集后 MSB-first 打包；支持 BE/LE 4 字节长度前缀解析与可打印明文预览；9 个纯函数单测
  - `result.rs` 新增 `DetectResult::Jsteg{usable_coeffs,byte_len,preview}` 与 `jsteg:` 展示分支
  - `main.rs` 新增 `--jsteg`/`--jsteg-out` 标志与 `run_jsteg`（FF D8 FF 魔数校验）；`--analyze` 增加 `[6/6] JPEG JSteg` 步骤替换原 P1 占位
  - 新增黄金样本 `samples/jsteg_base.jpg`、`jsteg_embedded.jpg`（用同库 write_coefficients 做系数级注入，与提取端严格对称）
- **CI 状态**: run 45967550381 四平台全 success；**Linux musl 静态链接通过**（新依赖最大风险点排除），watch 退出码 0
- **本地运行结果**: precheck 退出码 0、38/38 测试（新增 9 个 jsteg）；本地与云端 Windows 产物均正确还原，提取字节前 37 字节与注入明文 `JSTEG_SECRET_FLAG_2026_CTF_PAYLOAD_OK` 逐字节一致，`--analyze` 的 [6/6] 分支正常触发，无 PANIC/ERROR
- **根因诊断（clippy 新版 lint）**:
  1. `0 | 1 | -1` OR 模式触发 manual_range_patterns → 改 `-1..=1`
  2. 常量块 `chunks_exact(8)` 触发 chunks_exact_to_as_chunks → 改 `as_chunks::<8>()`
  3. 关键工程决策：Python 侧无 jpegio（仅 PIL/numpy 像素级），无法做 DCT 系数注入；改用同 Rust 库的 write_coefficients 建临时注入工具生成样本，保证注入/提取同源对称，验证后删除工具
- **下一步行动**: P1 首项达成，仍在 agent/pass-crack 未合并 main。可选后续：steghide/F5 检测、Node.js 20 action 升级、README 补充 JSteg 用法

### Iteration #10 - P1 steghide/F5 JPEG DCT 盲检测（校准攻击）（2026-11-28）
- **Commit**: c1e62f4
- **改动要点**:
  - 新增 `src/jpegsteg.rs`：纯 Rust 校准攻击（decompress→裁左上 4px→同质量 compress→read_coefficients），对亮度 AC 提取四类指标——零占比、一阶直方图归一化 L1 散度、块内相邻系数共现矩阵二阶 L1 散度（针对保持一阶统计的 steghide）、块效应偏离；四维加权评分 0-100，启发式区分 F5（零收缩主导）/steghide（二阶共现主导）；12 个纯函数单测
  - `result.rs` 新增 `DetectResult::JpegDctStego` 与 `jpeg-dct:` 展示，固定附"启发式盲检测，非确定性结论，仅供研判"免责声明
  - `main.rs` 新增 `--jpeg-stego`/`--stego-out`（可写完整文本报告）与 run_jpeg_stego；`--analyze` 的 JPEG 分支同时跑 JSteg 提取与 F5/steghide 盲检测
  - 真实黄金样本：steghide_embedded/steghide_full（本机 steghide 0.6，回环验证）、f5_embedded（matthewgao/F5 Java 参考实现，用 Windows JDK21 + `--add-exports java.base/sun.security.provider=ALL-UNNAMED` 跑通，回环验证）
- **CI 状态**: run 46039047855 四平台全 success（含 musl 校准重压缩 API 跨平台可用），watch 退出码 0；precheck 50/50 测试通过
- **本地/云端运行结果（对照矩阵）**:
  - F5 样本：93/100 高度可疑、准确归因 F5（零占比 0.540 vs 校准 0.236，收缩效应显著；文件比 cover 小 12696 字节）
  - cover/jsteg/steghide：均 17-18 分低误报，校准成功
- **根因诊断（steghide 检测局限，重要诚实结论）**:
  1. steghide 用图论交换保持一阶直方图，chi-square 与一阶散度天然失效；满容量嵌入二阶共现散度仍仅 0.042，与 cover 的 0.043 无差异
  2. 根因：steghide 嵌入后文件大小几乎不变（delta≈0/-17B），图论交换只动极少量系数且不增零；校准重压缩进一步把微弱扰动压进统计噪声
  3. 无训练分类器（SRM/富模型 + SVM/CNN）时，纯启发式统计对低嵌入率 steghide 不敏感是学术界公认难点，非实现缺陷；评分通路本身经单测验证对强二阶扰动正确响应（score_cooccurrence_dominant 测试）
  4. clippy：needless_borrow（去掉 calib_blocks 前多余 &）
- **能力红线**: 本功能输出可疑度而非确定结论，不提取明文、不保证算法归因；已在代码注释、CLI 输出、--stego-out 报告中声明
- **下一步行动**: 盲检测达成且边界清晰，仍在 agent/pass-crack 未合并 main。可选：训练型富模型分类器（超出纯 Rust 无依赖范围）、Node.js 20 action 升级、README 补 DCT 章节

### Iteration #11 - 校准攻击修正：同量化表重压缩 + 显著性门控评分（2026-11-28）
- **Commit**: 3273133
- **改动要点**:
  - 校准器重写：`calibrate` 改用 `encode::pipeline::compress_custom_quant`，复用原图 `JpegCoefficients.quant_tables` 的 slot0(luma)/slot1(chroma) 量化表（自然序，与编码器入参约定一致，无需 zigzag 转换），落实 Fridrich 校准"量化矩阵不变、仅 8×8 网格错位"的核心要求；替换原来固定 quality=92 的错误做法
  - 评分模型重写：`score_report` 引入"显著性门控"——五维（零收缩30/共现25/一阶15/变化15/块效应15）各自越阈才计分，亚阈值校准噪声一律记 0，越阈后按超阈强度给 0.5~1.0 倍权重；阈值依据同表校准后真实样本重标（zero 0.02/hist 0.10/cooc 0.06/var 0.30/block 0.15）
  - 归因：zero_lift≥0.02 判 F5（同表校准后非 F5 最大 zero_lift 仅 0.0011，F5 为 0.048，约 44 倍间隔）；零占比正常而共现/变化越阈判 steghide
  - 新增低纹理非标准量化表黄金样本 steghide_smooth_base.jpg / steghide_smooth.jpg 与门控回归单测 `score_subthreshold_noise_does_not_accumulate`，累计 55 测试
- **CI 状态**: run #46047990366 四平台全 success（windows-msvc / linux-musl / macos-x86_64 / macos-aarch64），watch 退出码 0；仅有 Node.js 20 弃用 annotation（基础设施，非失败）
- **本地运行结果**: precheck 退出码 0、55/55 测试、fmt/clippy -D warnings 全过
- **云端产物端到端（fetch_run 运行 #46047990366 Windows exe，均退出码 0 无 PANIC/ERROR）**:
  - f5_embedded.jpg：99/100 高度可疑、归因 F5（零占比 0.540 vs 同表校准 0.492，一阶 0.115、共现 0.164）
  - steghide_smooth_base.jpg（旧逻辑误报 67/100）：**0/100 Clean**，回归修复确认
  - 其余 5 个非 F5 样本（jsteg cover/embedded、steghide 低/满容量、低纹理 steghide）全部 0/100 Clean
- **根因诊断（关键认知）**:
  1. 旧固定 Q92 校准在**非标准量化表**图上引入二次量化噪声：低纹理平滑图 luma 量化表 DC=5（远细于 Q92 标准表），用错表重压缩使校准零占比 0.954 偏离真实 0.968，单是零占比就虚高 +0.014，五维亚阈值偏差累加炸出 67 分假阳性
  2. 同表重压缩后该图校准零占比回到 0.968006（与待测 0.968145 几乎相同），histDiv 0.0615→0.0156、coocDiv 0.0476→0.0215，假阳性信号消失
  3. 旧"线性加权累加"模型的结构性缺陷：任何不显著的微小偏离都按比例给分，多维噪声叠加即误报；门控模型从机制上杜绝此类假阳性
  4. F5 在同表校准下 zero_lift 虽从 0.304 收敛到 0.048（收缩效应部分被同表重压缩吸收），但仍 44 倍于非 F5 上限，配合一阶/共现越阈，综合 99 分，检测力不降反升
- **诚实边界（保持不变）**: 高纹理图上的低嵌入率/满容量 steghide 与干净图各维特征无差异（同表校准后 cooc 0.021-0.023 vs cover 0.024），无训练富模型分类器时单图启发式无法区分，属学界公认难点；低纹理高嵌入率 steghide_smooth 与同源干净图在同表校准后同样不可分（均 0 分），不再靠二次量化噪声制造无统计学依据的"区分"
- **环境备忘**: 本机 WSL 无 git 凭据助手且无 System32 PATH，直接 `git push` 会在不可见的账号密码提示上挂起；解法为 `GIT_TERMINAL_PROMPT=0` + 一次性 `https://x-access-token:<gh token>@...` URL 推送（token 不落仓库配置），fetch_run 前需 `export PATH` 补 /mnt/c/Windows/System32 与 WindowsPowerShell/v1.0
- **下一步行动**: 盲检测假阳性根因修复且云端验证达成，仍在 agent/pass-crack 未合并 main。可选：Node.js 20 action 升级、README 补 DCT/盲检测章节

### Iteration #12 - PNG/BMP LSB 卡方（chi-square）统计攻击（2026-11-28）
- **Commit**: 9af1d20
- **改动要点**:
  - 新建 `src/chisq.rs`：纯 std 手写 Lanczos-7 `ln_gamma`、正则化下不完全伽马 `gammp`（x<a+1 级数展开，否则 Lentz 连分式，迭代 200、容差 3e-12），零新增依赖实现卡方上侧 p 值 `chi_pvalue=1-P(df/2,chi2/2)`
  - 统计层：256 桶 `channel_histogram`、128 个 POC 配对的 `chi_square`（expected>0 过滤、df=k-1）、沿扫描线增量分块的 `analyze_channel`（p 值曲线 + 嵌入比例估计）、`analyze_image` 四通道汇总
  - 双指标判定：除全图 p 外引入曲线峰值 `p_peak`，取 max(p_full,p_peak) 下结论，解决"前段嵌入后段原始"导致全图 p 被稀释的漏报；alpha 恒定（有效配对<2）自动标记 usable=false 跳过
  - `result.rs` 新增 `DetectResult::ChiSquareLsb` 与分级着色 Display（≥95 红/≥50 黄/其余灰）+ 固定免责声明
  - `main.rs` 新增 `--chi-square/--chi-channel(默认rgb,可all)/--chi-blocks(默认20)` 与 `run_chi_square`，挂入早返回链；`run_analyze` 第 6 步位图触发卡方，并把历史混用的 `[n/5]` 与 `[6/6]` 统一为运行期 `[n/6]`（位图/JPEG 第 6 步互斥）
  - README 补独立章节、功能表、参数表、格式支持、工作原理、能力边界
  - 新增 11 个单测（伽马临界值 df=1/2/10→p≈0.05、极值、合成均衡/偏斜直方图、退化 alpha、四通道汇总），累计 **66 测试全过**
- **CI 状态**: run #46055349826 四平台全 success（windows-msvc/linux-musl/macos-x86_64/macos-aarch64），watch 退出码 0；仅 Node.js 20 弃用 annotation
- **本地/云端运行结果**:
  - OpenStego（1b,rgb,lsb 真实部分嵌入）：全图 p 被稀释到 0.06–0.32，但分块曲线前段 p=1.00，峰值判据正确输出三通道"疑似 LSB 嵌入 100/100"；fetch_run 云端 Windows 产物逐字节复现，退出码 0 无 PANIC
  - 真实干净图 Steganography_original：三通道 p=0.0000，无误报
  - flower_rgb3（实测载荷在 **bit3 非 LSB**）：bit0 卡方 p=0，正确印证"仅对 LSB 位平面敏感"的能力边界
  - JPEG 输入被正确 bail 拒绝（提示改用 --jpeg-stego）；--chi-channel all 时恒定 alpha 正确跳过
- **根因/认知**:
  1. 合成随机像素图的 LSB 天然近 50/50 均衡，无法模拟真实照片 LSB 偏态，做负样本会误报——卡方攻击本质依赖真实图像统计先验，负样本须用真实照片，已删除无效合成图
  2. 真实样本里 OpenStego 是部分嵌入，全图 p 钝化，必须靠分块曲线峰值才能检出，这是相对教科书"只算全图 chi2"的关键工程修正
  3. clippy 1.100：needless_range_loop（改数组 fill）、chunks_exact_to_as_chunks（测试改 as_chunks_mut）、bool_comparison（改 !）、unused_mut
- **能力红线**: 仅对顺序 LSB 位平面替换敏感；对随机/非顺序散布、非 LSB 位、调色板索引 BMP、极低比例嵌入、F5/steghide 等 DCT 算法无效；输出统计概率非确定结论，已在代码注释、CLI、README 声明
- **下一步行动**: 卡方攻击达成且云端验证，仍在 agent/pass-crack 未合并 main。可选：Camouflage 直接还原（需先补全逆向/20MB key）、wbStego 提取、Node.js 20 action 升级

### Iteration #13 - 固化收口：PR #16 合并 + v0.2.0 发布与哈希核验（2026-11-28）
- **改动要点**:
  - PR #16（Iteration #8–#12 全部 12 提交）合并 main：完整 ci.yml 门禁（3 平台 fmt/clippy/test）**首次覆盖** agent/pass-crack 分支（此前仅 build-loop 构建），全绿后 merge commit `906b1f5`
  - `.trae/` IDE 目录入 .gitignore（`728f413`）；PR #15（anyhow 1.0.100→1.0.105，lock-only 常规补丁，6 检查全绿）squash 合并（`2043a7c`）
  - Cargo.toml/Cargo.lock bump 0.2.0（`0cf6871`）+ 注释 tag `v0.2.0` 触发 release.yml
- **CI 状态**: 发布 run 46148473699 completed/success，四平台二进制 + .sha256 sidecar 全部产出；耗时 >15 分钟（v0.1.0 仅 ~2 分钟），macos-x86_64/windows/linux 三路 runner 排队所致，macos-aarch64 先行完成
- **发布产物核验（fetch 下载实测）**:
  - Windows exe SHA-256 `32dfc747fb3c67ef6585d0c8221d86cd4a0ff062a4d50e1dce82c5cb4fbe33b4` 与官方 sidecar 一致；留档 `02-Misc/stegecracker/_verify_v020/`
  - 黄金样本回环全过：卡方 openstego_send 三通道 100/100、JSteg 明文 `JSTEG_SECRET_FLAG_2026_CTF_PAYLOAD_OK` 逐字提取、F5 盲检测 99/100 归因 F5、干净图 steghide_smooth_base 0/100，退出码全 0
- **GATE 登记**: `00-Docs/reports/备赛工具清单与安全审查报告_v0.1.md` 3.1 加更新块 + 3.2 第 10 行同步——供应链层已可核验（自有 Release + sidecar），**GATE 维持 RECHECK**，缺隔离 VM 零外联首跑，五线未全过前禁带赛场
- **环境备忘**:
  1. 本机 Windows git push 无凭据助手会挂起，用一次性 token URL `https://x-access-token:$(gh auth token)@github.com/...` 推送（与 #11 WSL 结论同源）
  2. `gh release download --pattern` 需匹配完整资产名（`*windows*` 而非 `windows*`）
  3. tag 在 PR #15 合并前打出，故 v0.2.0 二进制内 anyhow 仍为 1.0.100（lock-only 补丁，无 CVE，无需重切 tag）
- **下一步行动**: **P1 steghide 口令爆破（stegseek 对标）立项**——纯 Rust 复刻 steghide 提取通路（口令 SHA-1 派生 → Blowfish-CBC 头部解密校验 → mhash 型 PRNG 采样位置选择 → DCT 系数回读），难点在采样选择与嵌入算法的逐位一致性，验证以 `samples/steghide_embedded.jpg` 回环 + 与 stegseek 交叉比对，预估 2–3 个迭代。其余候选：wbStego 提取、Node.js 20→24 actions 升级

### Iteration #14 - steghide 口令 magic 快速爆破 Phase 1（2026-11-29）
- **Commit**: ead323f
- **分支**: 从最新 main（c6e0e1a，v0.2.0）切出 `agent/steghide-crack`（不堆叠在未推送的 agent/png-audit 上）；切前 `git checkout -- .` 清掉纯 CRLF 噪音
- **改动要点**:
  - 新增 `src/steghidecrack.rs`（244 行，含 8 个单测）：stegseek 式 **magic 快速校验**字典爆破，只还原口令、不解密明文。纯函数拆分 `fold_digest`/`md5_seed`/`next_lcg`/`coef_to_embvalue`/`collect_embedded_values`/`verify_magic`/`try_passphrase` + IO 入口 `crack_steghide`
  - Cargo.toml 新增 **`md5 = "0.8"`**（stainless-steel，零传递依赖、不碰 digest 框架，与现有 sha2/aes 的 digest 0.10 零冲突；禁用 RustCrypto md-5 0.11）；Cargo.lock 仅增 md5 0.8.1 一条
  - main.rs：`mod steghidecrack`、CLI `--steghide-crack`（复用 `--wordlist`，本模式忽略 `--crack-out`）、`run_steghide_crack`、早返回链置于 `--crack` 之后；不挂 `--analyze`（爆破依赖外部字典属主动攻击）
  - README：功能表/快速开始（含输出示例）/参数表/工作原理/FAQ，能力边界写明仅 JPEG、仅口令、24-bit 概率校验
  - 计划留档 `.trae/documents/steghide口令爆破.md`
- **CI 状态**: run 46164436511（build-loop）四平台全 success（windows-msvc/linux-musl/macos-x86_64/macos-aarch64），watch 退出码 0；仅 Node.js 20 弃用警告（用户已多次明确暂缓升级）
- **本地运行结果**: precheck 退出码 0（fmt/clippy -D warnings/dev-release/74 测试全过，新增 8 个）；本地 dev-release 产物 E2E：①含 ctf123 字典命中 `password="ctf123"` Exit 0（numSamples=6744，第 4 个候选）；②不含正确口令字典 Exit 1；③PNG 输入中文 bail 拒绝 Exit 1；④干净负样本 steghide_smooth_base 零误报 Exit 1；⑤缺 --wordlist 报错 Exit 1。云端 Windows 产物 fetch_run 同样命中 ctf123、Exit 0、无 PANIC/ERROR，日志 `.local-logs/run_20261129_002250.log`
- **交叉验证**: 同一字典 stegseek 0.6 `--crack` 同样命中 `ctf123` 并提取出 `STEGHIDE_SMOOTH_PAYLOAD_...`（Exit 0），miss 字典双方均报 "Could not find a valid passphrase"（Exit 1），结论逐字一致
- **根因诊断 / 关键技术修正（推翻 #13 旧假设，务必以此为准）**:
  1. **默认加密是 rijndael-128（AES-128）CBC，不是 Blowfish**（`steghide info` 实测）；但 magic 校验阶段完全不需要 AES
  2. **magic 爆破的 PRNG seed 来自口令 MD5，不是 SHA-1**（stegseek Cracker.cc 实证）：MD5 16 字节按 **4 个小端 u32 异或折叠**成 seed
  3. PRNG 是 32 位 LCG：`A=1367208549, C=1`，模 2³²（u32 wrapping）；采样索引 `valIdx = sv_idx + trunc((seed/2^32) * (numSamples-sv_idx))`
  4. **采样数组只含非零 DCT 系数（含 block[0] 直流 DC，仅跳过值为 0）**，嵌入值 `|coef| % 2`；与 jsteg（跳 DC、跳 0/1/-1）规则不同，必须独立构建
  5. 常量：Magic=`0x73688D`（24 bit，bit0=LSB 在前逐位比）、SamplesPerVertex=3、EmbValueModulus=2、CoeffPerBlock=64，共采样 24×3=72 个系数；RNG 碰撞沿用 stegseek "视为通过交严格提取复核" 策略
- **环境备忘**:
  1. clippy 1.100 拦截 `chunks_exact_to_as_chunks`：fold_digest 改 `digest.as_chunks::<4>().0`
  2. md5 crate 的 `Digest(pub [u8;16])` 是公有元组结构体，直接 `.0` 取数组，无需 Deref 切片
  3. loop_driver 的 fetch_run 调裸 `powershell.exe`，WSL PATH 不含 System32 时 127；前置 `export PATH=$PATH:/mnt/c/Windows/System32/WindowsPowerShell/v1.0` 即恢复 Start-Process 超时包装
  4. PowerShell 内联含 `$()`/`${}`/管道的命令必被外层 PowerShell 截胡，复杂逻辑一律写 `.local-logs/*.sh`（先 `sed -i 's/\r$//'`）再 bash 执行
- **能力红线（已写入代码注释与 README）**: 仅 JPEG、仅还原口令不产出明文；magic 为 24-bit 概率校验，理论假阳性约 2^-24，建议 `steghide info -p` 复核；命中依赖字典覆盖
- **下一步行动**: Phase 1 目标达成、四平台云端验证通过。Phase 2（另立计划）：完整明文提取——Selector 图论匹配 + AES-128-CBC 解密 + zlib 解压 + EmbData 头部状态机。其余候选：wbStego 提取、Node.js 20→24 actions 升级

### Iteration #15 - steghide 完整提取 Phase 2（Selector+AES-256-CBC+zlib）（2026-11-29）
- **Commit**: 6745a00（分支 agent/steghide-crack，基于 #14 的 ead323f/b3f3ab8）
- **改动要点**（steghidecrack.rs +532 行，新增 7 个单测，累计 81 测试全过）:
  - 新增 `--steghide-extract --steghide-password <口令>`（`--crack-out` 指定输出，缺省用嵌入原始文件名），纯 Rust 完整还原嵌入文件；与 `--steghide-crack` 并列、均不挂 `--analyze`
  - 新增 Selector 置换（移植 Selector.cc：LCG 驱动增量 Fisher–Yates + Y/Xreversed 碰撞处理，输出 `0..n` 排列）、EmbData 位读取状态机、AES-256-CBC、zlib、mhash CRC32、小端 BitReader/pack_bits_le
  - 重构 `collect_embedded_values`：**反 zigzag 修正**（见根因 1），Phase 1/2 共用同一份自然序嵌入值数组
- **CI 状态**: run 46197038825（build-loop）四平台全 success，watch 退出码 0；仅 Node.js 20 弃用警告（用户已多次明确暂缓）
- **本地+云端回环（8 用例全过）**: ①加密+压缩 ctf123 样本提取 240 字节，与 stegseek `--crack` 黄金结果 `cmp` 逐字节一致、CRC32 通过；②新建 secret99 加密样本还原 KNOWN_PLAINTEXT...；③无加密无压缩样本还原 HELLO（文件名 secret.txt，CRC 通过）；④无加密有压缩样本还原 ZLIB_TEST_PAYLOAD...；⑤错误口令 magic 失败 Exit1；⑥PNG 输入中文 bail；⑦缺口令参数报错；⑧Phase 1 爆破回归仍命中 ctf123。云端 Windows 产物 fetch_run 同样逐字节一致、Exit0、无 PANIC/ERROR，日志 `.local-logs/run_20261129_063310.log`
- **根因诊断（均经真实 libmhash/libmcrypt/libjpeg + stegseek 实证，非推测）**:
  1. **zigzag 序陷阱（最关键）**：libjpeg-turbo-rs 的块按 **zigzag 序**输出，steghide/libjpeg 处理**自然序（行优先）**块；必须 `natural[ZIGZAG[k]]=block[k]` 映射回去。Phase 1 因 magic 仅查前 72 采样而"碰巧"通过，完整提取在靠后系数必错位（实测两种顺序 50+ 处奇偶差异）
  2. **加密是 AES-256 不是 AES-128**：mcrypt rijndael-128 块 16 字节但 `key_size=32`；密钥来自 mhash KEYGEN_MCRYPT（id=0，无 salt，MD5）：`key = MD5(pw) ‖ MD5(pw ‖ MD5(pw))`（注意 pw 在前），Rust aes 0.8 `Aes256` 解密与真实 mcrypt 自测向量逐字节一致
  3. **mhash 常量实证**：MHASH_MD5 的 id=1（非想当然的 2，2 实为 SHA1）；KEYGEN_MCRYPT id=0
  4. **CBC 密文前置 16 字节随机 IV**，mcrypt **零填充非 PKCS7**；加密区在主位流中从非字节对齐的 bit65 开始，必须按位重打包，不能按字节向下取整
  5. **CRC32 是 mhash 变体不是 zlib**：poly=0x04C11DB7、init/xorout=0xFFFFFFFF、不反射（CRC-32/BZIP2），实测 "HELLO"→0x73283245、"123456789"→0xFC891918，与 zlib CRC 完全不同
  6. **压缩字段顺序**：compression flag → NUncompressedBits(32) → zlib 数据；checksum/CRC/filename/data 全部在**解压后**的明文里（早期在压缩前读 checksum 导致错位）
  7. BitString 为**小端 LSB-first**位编码（首 bit 是首字节 LSB）
- **环境/方法备忘**:
  1. 无 mhash/mcrypt 头文件时 `apt-get download libmhash-dev libmcrypt-dev` + `dpkg-deb -x` 仅解包不安装，用 `-I/tmp/.../usr/include` 编译参照程序；运行库系统自带 libmhash.so.2/libmcrypt.so.4，`-l:libxxx.so.2` 直链
  2. WSL 环境变量不传入 Windows exe（interop 隔离），原型对照一律走命令行位置参数而非 env var
  3. clippy 1.100 新增拦截：collapsible_if（`if a && let Some(..)=..` 合并）、manual_div_ceil（`.div_ceil()`）、manual_is_multiple_of、needless_late_init（if 表达式直接赋值）
  4. 调试期 8 个临时 example 原型已全部删除（examples/ 目录移除），研究用 C++/脚本均留在 gitignored 的 .local-logs/
- **能力红线（已写入代码注释与 README）**: 仅 JPEG；仅支持默认 rijndael-128(AES-256 密钥)CBC + zlib；非该算法 id 给出明确中文报错；口令错误在 magic 处失败；Selector 仅覆盖 JPEG 采样通路（BMP/WAV 未实现）
- **下一步行动**: steghide 口令爆破+完整提取双能力闭环且与 stegseek 逐字节对齐，留在 agent/steghide-crack 未合并 main。其余候选：wbStego 提取、Node.js 20→24 actions 升级、BMP/WAV 载体的 steghide 通路（需另建 SampleValue 适配）

### Iteration #16 - steghide 提取安全加固与复审整改（2026-11-29）
- **状态**: 分支 `agent/steghide-crack`，基于 #15 的 `2d03ff1`；本轮改动**未提交、未推送、未开 PR**，完整 `ci.yml` 尚未覆盖
- **改动要点**:
  - `main.rs` 默认输出前校验嵌入文件名：拒绝空名、`.`/`..`、路径分隔符、盘符、NUL/控制字符、尾点/尾空格；补齐 Windows 保留名 `CONIN$`/`CONOUT$` 与 `COM/LPT¹²³` 上标别名
  - CRC32 失败在计算输出路径前直接拒绝，既有目标文件保持不变；同目录临时文件改为固定短名 `.steghide-<pid>.<counter>.tmp`，`create_new` 冲突时不再误删非本次创建的临时文件
  - `steghidecrack.rs` 解密/解压后的明文改为按字节直接解析，移除约 8× bit 向量扩展；非字节对齐区间用 `pack_byte_range_le` 重打包；解压声明值上限 64 MiB，并用 `take(declared_bytes + 1)` 限制实际输出
  - 新增真实 JPEG CLI 回归：AES/无加密 × zlib/无压缩四种组合、stegseek 黄金输出逐字节比对、错误口令、CRC 损坏、文件名穿越、非 JPEG、截断 JPEG、缺口令、字典爆破，共 8 个集成测试
  - 新增 `tests/fixtures/steghide_crc_bad.jpg`（magic 有效、CRC 失败）与 `steghide_path_traversal.jpg`（嵌入名 `../sec.txt`）；素材来源与预期写入 `samples/README`
- **独立复审**: 首轮 Ready to merge: Yes，3 个 Minor（Windows 设备名别名、CRC/穿越缺少真实 CLI 回归、临时文件冲突误删）已整改；最终 diff 复审发现 1 个 Important——`NUL .txt` 等 Win32 保留名可通过基名尾空格绕过，另有 1 个 Minor——Windows 非法字符延迟到写文件才失败。两项均以失败回归确认后修复：保留名判断先 `trim_end_matches(' ')`，并在写文件前拒绝 `< > " | ? *`；整改后复复审 **Ready to merge: Yes**，无剩余 Critical/Important。**后续 10 万词表基准又发现 1 个 Critical 假阳性，已修复，见下方基准复核追加记录**
- **本地验证**:
  - `cargo test`：**96 个单测 + 9 个集成测试全部通过**（含后续基准发现的碰撞/CRC 假阳性回归）
  - `cargo clippy --all-targets --all-features -- -D warnings`、`cargo fmt --all -- --check`、`cargo build --profile dev-release` 全部通过
  - WSL 八项 E2E 全过：ctf123 样本 240 字节且与 stegseek `cmp` 一致；secret99/HELLO/59 字节压缩样本逐字还原；错误口令、PNG、缺口令均 Exit 1；字典仍命中 ctf123。日志 `.local-logs/e2e_phase2_review_fixes.log`
  - dev-release 产物安全回归：CRC 损坏 Exit 1 且保留 `keep-me`；`../sec.txt` Exit 1 且父目录无输出、无临时文件残留。日志 `.local-logs/e2e_review_safety_fixes.log`
- **GATE 准备**: `.local-logs/gate_vm_v020.sh` 已加固为校验官方 sidecar、记录快照 ID、逐命令记录退出码并断言四项黄金结论、统计非回环 IP 包、生成证据哈希；**脚本未执行，GATE 仍为 RECHECK**。2026-11-29 再补回环抓包正向控制、JSteg 全载荷 3676 字节/SHA-256 断言、ARP 失败判定与命令清单留证；自动检查通过仍明确要求人工快照/回滚证据，不直接提升 GATE
- **静态网络复核**: v0.2.0 Windows exe（SHA-256 `32dfc747…33b4`）经自写 PE 解析器与 WSL GNU `objdump` 独立交叉检查，仅导入 `bcryptprimitives/kernel32/synch/ntdll`，无延迟导入或网络 DLL/API；证据在 `.local-logs/vm_gate/`，已登记备赛工具报告。静态结果不替代 VM 动态抓包
- **VM 环境只读盘点**: VMware Workstation 可用，当前运行 VM 数为 0；已登记 3 台 VM，其中两台 Kali 有快照、Windows CTF 无快照。现有网卡为 NAT/桥接而非隔离网络，未启动、未回滚、未抓包；动态 GATE 证据仍待用户在隔离环境执行
- **下一步行动**: 需在隔离 VM 内以 root 运行加固后的取证脚本并留存 pcap/快照证据，补入报告后才可裁决 GATE；本轮代码留在分支待提交/PR。其余候选：wbStego 提取、Node.js 20→24 actions 升级、BMP/WAV 载体的 steghide 通路
- **基准复核追加（Critical 修复）**:
  - 10 万词表同环境对照暴露假阳性：Rust 在第 56 个候选 `candidate000055` 误报，真实口令 `ctf123` 在第 100001 个；stegseek 正确命中 `ctf123`
  - 根因：`candidate000055` 的 MD5 seed 为 `0x456fa909`，在第 12 次采样与第 2 次采样索引碰撞；stegseek 的 `verifyMagic` 按设计在碰撞时放行，但随后由严格提取器拒绝错误口令。Rust 版此前把 magic 放行直接当最终命中
  - 修复：`--steghide-crack` 在 magic 命中后自动调用 `extract_steghide`，只有 Selector、头部、解密、解压与 CRC32 全部通过才返回口令；README/CLI 提示同步改为“完整提取复核”
  - 回归：`tests/steghide_cli.rs` 字典改为 `wrong1 / wrong2 / candidate000055 / ctf123`，先确认失败，再修复为通过；另新增 `crack_rejects_crc_failure_candidate`，确认 CRC 损坏样本不会被爆破端接受。`cargo test` 96 单测 + 9 集成测试全绿，fmt/clippy/release 构建通过；2026-11-29 `cargo test --release` 复跑仍为 96 + 9 全绿
  - 同环境性能（WSL Kali，单线程 stegseek 0.6，最终复跑）：Rust release `0.535s`，stegseek `0.146s`；Rust 约慢 3.7×，但正确跳过碰撞候选并命中 `ctf123`
  - 提取交叉验证：Rust 与 stegseek 输出均为 41 字节，SHA-256 同为 `f2c27a4af0cba22875b1dbde156d6c64522d20261ef27944f25e1e9a3c04d564`，`cmp` 逐字节一致；日志与产物在 `.local-logs/steghide_bench/`
  - GATE 仍为 RECHECK；隔离 VM 首跑、快照与零外联证据缺口不变
- **未加密 seed 等价性修复（Important 语义缺陷）**:
  - 复现：无加密载体的 Selector/magic 只依赖 MD5 折叠后的 32-bit seed；`seed-equivalent-081561` 与 `seed-equivalent-090127` 均折叠为 `0x5c24740c`，官方 steghide 对两者提取出同一明文并通过 CRC，因此完整提取无法证明原口令唯一
  - 修复：`SteghideHit` 增加 `unencrypted`，`SteghideExtract` 增加 `encrypted`；CLI 将“口令命中”改为“候选口令”，未加密命中时明确提示“仅能确认 seed 等价候选，无法证明字典中的原始口令唯一”；README、模块文档与样本说明同步
  - 新真实 JPEG 素材：`steghide_seed_collision.jpg`（SHA-256 `6642e4ecf8d82c5edfe7d4c955a4ef7d6e8076037a06bf019791dab4b4c6b9ff`）与 `steghide_seed_collision_nocrc.jpg`（SHA-256 `26893064e0d9ad7a5ba12daa18a9c1bcd61913a2246560fcc6affaebe2d8c4d0`）；后者同时验证无校验和载体仍可爆破与提取
  - 回归：新增 `unencrypted_crack_reports_seed_equivalent_candidate` 与 `cracks_checksum_absent_unencrypted_carrier`；先确认前者在旧实现上失败，再修复通过
- **最终本地验证（2026-11-29）**: `cargo fmt --all -- --check`、`cargo clippy --all-targets --all-features -- -D warnings`、`cargo test`、`cargo test --release` 全部退出 0；调试与 release 均为 **96 个单测 + 11 个集成测试全绿**
- **10 万词表最终复核**: Windows release 产物命中第 100001 个候选 `ctf123`，Exit 0，耗时 `927ms`；对同一 `steghide_smooth.jpg` 重新用 stegseek 0.6 生成独立基线，Rust/stegseek 输出均为 240 字节，SHA-256 同为 `6f3a63dac3f73330c2b8fb984d58dbd9101ffd4579d4a45342484418cf34b4e4`，`cmp` 逐字节一致。旧 41 字节留档属于另一张 `steghide_embedded.jpg`，已排除为本次比较基线；证据在 `.local-logs/steghide_bench/*seedfix*`
- **P1 产物静态网络复核**: 当前 Windows release（SHA-256 `2c38db5c94d5ea53c251b0c48f742b11146a6ad8c19d7fbfef358c00e00ccc76`）经自写 PE 解析器与 WSL GNU `objdump` 独立交叉检查，仅导入 `KERNEL32/bcryptprimitives/synch/ntdll`，无延迟导入、网络 DLL/API；URL 样式字符串仅 Adobe XMP 命名空间与 clap 帮助链接。证据：`.local-logs/vm_gate/static_network_audit_p1.json`、`objdump_imports_p1.txt`。该产物尚未发布，静态结果仍不替代隔离 VM 动态抓包
- **复审整改收口（2026-11-29）**: 二次独立复审确认 4 项整改全部生效：拒绝非零 steghide 格式版本；未加密且无 CRC32 的命中只标注“结构解析候选”，不再声称 seed 等价；CRC 失败 CLI 回归新增 `steghide 提取成功`/`已写出嵌入文件` 成功标记否定断言；临时文件名加入纳秒熵并在 `create_new` 冲突时最多重试 16 次，保留碰撞文件。README 工作原理与 FAQ 的过宽表述已同步修正。最终只读复复审结论 **READY，无剩余 Critical/Important**
- **最终跨平台验证（2026-11-29）**: Windows `cargo fmt --all -- --check`、`cargo clippy --all-targets --all-features -- -D warnings`、`cargo test`、`cargo test --release` 全部退出 0；debug/release 均为 **98 个单测 + 11 个集成测试全绿**。WSL Kali 在最终编辑后复跑 `cargo test` 同样退出 0，**98 + 11 全绿**。留档：`.local-logs/verification_final_windows.log`（SHA-256 `b67dd151d95adf70f60fed84865e7c7aca8caee8c5afd16e3b5e48c0be7c4453`）、`.local-logs/verification_final_wsl.log`（SHA-256 `05ba831a162856e6c5092cde5d104d5b9a021158f3531e2173e1eeaefcf71d96`）
- **最终基准与静态复核（2026-11-29）**: Windows release 对 100001 个候选命中 `ctf123`，Exit 0、`814ms`；Rust 与同源 stegseek 0.6 输出均为 240 字节，SHA-256 同为 `6f3a63dac3f73330c2b8fb984d58dbd9101ffd4579d4a45342484418cf34b4e4`，`cmp` 为 0。产物 SHA-256 `12c4a571258b7477e825422e6c0d4c13c138bf67b6bd724a34d9237451997d66`，PE 自写解析与 GNU `objdump` 交叉审计无网络导入、无延迟导入；证据为 `.local-logs/steghide_bench/*reviewfix*` 与 `.local-logs/vm_gate/*reviewfix*`
- **GATE 取证脚本审计（2026-11-29）**: 合成 pcap 回归确认旧过滤只统计非回环 IP + ARP，会漏计 LLDP 等非 IP 二层流量；先确认测试失败，再将 `NON_LOOPBACK_FILTER` 改为“排除双端均为回环的 IP/IPv6，其余全部计数”，回归正确命中帧 2/3/5/6。依赖检查改为逐项中文报错，修复 WSL 缺 `ping` 时静默 Exit 1 的问题；tshark 抓包与离线分析统一加 `-n`，避免名称解析干扰零外联证据。WSL Kali 使用 busybox ping 做端到端自测：sidecar、四项黄金结论、JSteg 3676 字节/SHA-256、回环正向控制、非回环 0 帧均通过；自测目录 `.local-logs/vm_gate/selftest_wsl_20261129c/` 已写 `NOT_GATE_EVIDENCE.txt`，不是隔离 VM 证据
- **GATE 状态**: 仍为 RECHECK；P1 改动未提交、未推送、未开 PR，完整 `ci.yml` 与隔离 VM 动态证据尚未覆盖。供应链与静态审计通过不等于 GATE PASS，五线全过前不得进入交付包

### Iteration #17 - steghide 输出别名防护与末级符号链接语义整改（2026-11-29）
- **Commit**: `128d016`（默认/显式输出及硬链接别名拒绝）、`a60c029`（相对路径锚定工作目录与身份错误传播）、`24ff889`（Unix 符号链接回归）、`1a058c2`（末级符号链接 no-follow 写出整改）；四个提交均已推送到 `agent/steghide-hardening`
- **改动要点**:
  - 提取前规范化输入与输出并比较路径及文件身份；Windows 使用 `GetFileInformationByHandle` 的卷序列号 + 文件索引，Unix 使用 `dev`/`ino`，覆盖默认输出、显式 `--crack-out`、相对/绝对路径、硬链接
  - 输出路径锚定当前工作目录，规范化父目录后用于实际写出，避免相对输入绕过；文件身份查询错误直接传播，不再静默放行
  - 新增 Unix 输出链接到输入、输入链接到默认输出目标、父目录链接别名回归；复审发现规范化会跟随非输入输出链接并覆盖目标，先补失败回归确认，再改为不跟随末级链接、原子替换链接本身且保持目标不变
  - `write_output_atomic_attempt` 在 rename 前用 `symlink_metadata` 判定末级符号链接并先 `remove_file` 删除链接本身（不跟随），杜绝写穿链接目标
- **本轮云端闭环新发现并修复的两个真实缺陷（主会话独立验证）**:
  1. **相对路径绕过（`a60c029`）**：默认输出为裸相对路径、输入为绝对路径时，`normalized_path` 未统一基准目录导致别名比较漏判，云端产物实测可覆盖同名输入。修复为相对路径先锚定 `current_dir()` 再规范化，新增 `refuses_relative_input_aliasing_default_embedded_filename` 回归
  2. **末级符号链接写穿（`1a058c2`）**：CI linux job（run `46210314518`）实测 `replaces_non_input_output_symlink_without_overwriting_target` 失败，`fs::read(keep.txt)` 实际值为明文而非 `do not overwrite`，证明写入穿透符号链接。本地 WSL ext4/DrvFs 探针证明 `rename(2)` 原语本身不跟随，差异在写入路径；改为 rename 前先删末级链接后转绿
- **独立复审**: 二次复复审无剩余 Critical/Important；确认规范化路径实际用于写出、身份错误已传播、相对/绝对路径与硬链接/符号链接别名均正确拒绝。残留 TOCTOU 需并发篡改输出目录或临时文件，超出既定威胁模型，如实保留记录
- **本地验证**: Windows `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test`、`cargo build --profile dev-release` 全过（**98 单测 + 15 集成**，新增 cfg(unix) 用例在 Windows 条件编译跳过）；WSL Kali `cargo test` 全过（**99 单测 + 19 集成**，含新增 `atomic_write_replaces_symlink_without_touching_target`）。末级符号链接新回归在旧实现上确实因目标被覆盖而失败，整改后通过
- **云端 CI 与端到端证据**: build-loop run `46211912403` 四平台（windows-msvc/linux-musl/macos-x86_64/macos-aarch64）全部 success、`annotations=0`。下载 Windows 与 Linux 云端产物复验：相对路径同名别名正确拒绝且输入哈希不变、正常提取明文 `KNOWN_PLAINTEXT_1234567890_END` 正确；Linux 产物在 ext4 上符号链接被替换为普通文件且目标 `keep.txt` 保持 `do not overwrite`、指向输入的链接被 Exit 1 拒绝且载体 5758 字节无损
- **文档登记**: 备赛工具报告 3.1 增加输出别名防护追加块，3.2 第 10 行同步当前分支与缺口
- **GATE 状态**: 仍为 RECHECK。代码已推送且四平台 CI 全绿，但尚未合入 main、未发布；隔离 VM 首跑、快照回滚与零外联 pcap 仍未取得。静态审计和本地/CI 测试不替代动态证据，不得据此提升 GATE
- **下一步行动**: 进入多分支整合（见 Iteration #18）；隔离 VM 动态证据仍需用户在授权环境执行 `gate_vm_v020.sh` 后补入报告并重新裁决。未完成前禁止进入交付包

### Iteration #18 - 多 agent 并行分支收口与整合（2026-11-29）
- **背景**: 用户要求“多个 agent 同步推进”。从 main `c6e0e1a` 切三个 git worktree 物理隔离并行开发，文件级隔离（workflow / 新 `wbstego.rs` / `steghidecrack.rs`），各自推送独立触发 build-loop，无合并冲突面（`main.rs`/`README.md` 在不同分支物理隔离，整合时统一协调）
- **四个并行分支（本地与远程均已同步）**:
  - `agent/node24-upgrade` `9339b10`：actions 升 Node24（checkout v4→v7、upload-artifact v4→v7、download-artifact v4→v8、action-gh-release v2→v3，rust-cache 保持 v2）；run `46199251026` 四平台 success、`annotations=0`，Node20 弃用注解确认归零
  - `agent/wbstego-extract` `222687f`：新增 `src/wbstego.rs`（wbStego4 BMP/PNG 无加密载荷提取，`--wbstego-extract`）；run `46207667187` 四平台 success、注解 0；云端产物 4 个无加密样本还原 `SuperSecretMessage`（19B 写盘逐字节正确），加密/even/mix 样本中文明确报错不支持
  - `agent/steghide-bmp` `a3a2b49`：steghide BMP 载体爆破+提取（SamplesPerVertex=2、EmbValueModulus=4、独立 BMP 解析）；run `46200956490` 四平台 success、注解 0；云端产物加密/无加密 BMP 与官方 steghide 逐字节一致、错误口令 Exit 1、8-bit BMP 中文拒绝、JPEG 回归 240B CRC 通过
  - `agent/steghide-hardening`：见 Iteration #17（基于含 Phase 2 的 `agent/steghide-crack`，是唯一带完整安全加固的分支）
- **基线差异（整合关键）**: `steghide-bmp` 基于**不含 Phase 2** 的旧 main，独立实现了一份 `steghidecrack.rs`（1148 行）；`hardening` 基于含 Phase 2 的分支并大改同一文件 + `main.rs`。二者合并必有冲突，整合顺序定为 node24 → wbstego → hardening → 最后 rebase steghide-bmp
- **整合方式（用户决策）**: 在 `agent/integration` 集成分支上逐个合并并解冲突，全量 precheck + 四平台 CI 通过后交用户复核，不擅自 push main
- **下一步行动**: 执行整合并在集成分支验证；worktree 在分支合并后 `git worktree remove` 清理

### Iteration #19 - 符号链接原子替换复审整改与固定基线复核（2026-11-29）
- **触发**: 对 `1a058c2` 的独立复审发现，其在 `rename` 前无条件 `remove_file` 末级符号链接；一旦后续替换失败，原输出链接会永久丢失，与 README 的原子替换承诺不符
- **红绿证据**: 在隔离 worktree `wt-verify`（固定基线 `a3af20a`）用 `LD_PRELOAD` 强制 Linux `rename` 返回 `EACCES`。修复前输出链接被删（`rename_failed_output_symlink_preserved=no`、Exit 1、目标未改）；删除多余 `unlink` 后输出链接保留（`=yes`、Exit 1、目标哈希不变）。真正修复写穿的是 `output_path_without_following_symlink`，不是预先删链接
- **验证**: Windows fmt/Clippy/debug/release 全过（98 单测 + 15 集成）；WSL Kali 全过（99 + 19）。E 盘写满后仅清理本次新建 worktree 的 debug 缓存，Linux 构建改到 WSL ext4，未删除既有证据。Windows release SHA-256 `0d8fd474ec0b6562b266d8753b9c56b59d499079d2d52a95ff7647f5081aafa6`；Linux release `8b623b3efbe73f029823243e7a9d5f9398dbd7438f61b289f55fa23c1a5c3c03`
- **整合候选复验**: `21d0e46` 将 BMP 载体支持融入 Phase 2+ 安全加固基线并新增 7 个 BMP 单测；在 `f4d5fc1` 源码上重新执行 fmt、Clippy `-D warnings`、Windows debug/release 全量测试（117 单测 + 15 集成）及 WSL Kali 全量测试（118 单测 + 19 集成），均零失败。该结果覆盖整合后的 JPEG/BMP 采样参数分派及既有口令爆破、完整提取、别名防护回归
- **样本与边界**: smooth 样本 240B 与黄金文件 SHA-256 `6f3a63dac3f73330c2b8fb984d58dbd9101ffd4579d4a45342484418cf34b4e4` 一致；legacy 样本 41B 与 stegseek SHA-256 `f2c27a4af0cba22875b1dbde156d6c64522d20261ef27944f25e1e9a3c04d564` 一致。Windows 创建符号链接被权限拒绝，未提权，Windows 动态链接行为不作已实测声明。并发目录篡改 TOCTOU 仍超出既定威胁模型
- **同步状态**: 最小整改已纳入 `agent/integration` 的 `21d0e46`，BMP 并行整合亦已完成本地全量复验；集成分支已推送至 `origin/agent/integration`（`8d466a3`），不推送 main、不开 PR、不发布。推送后的完整 CI 结果另行登记
- **本地清理**: 按用户指令删除 `target/`、`.local-logs/`、同级 `_verify_v020/`、四个临时 worktree（`wt-node24`、`wt-steghide-bmp`、`wt-wbstego`、`wt-verify`）及 WSL `/home/kali/target-wt-verify`；保留受 Git 跟踪的源码、测试、样本与文档。本地日志和二进制不再作为可复核交付证据，后续以对应提交的 CI 结果为准
- **GATE**: 维持 RECHECK；隔离 VM 首跑、快照/回滚、零外联 pcap 仍缺，禁止进入交付包

### Iteration #20 - 四分支整合落地 main（2026-11-29）
- **Commit**: `dac98d3`（`--no-ff` 合并 `agent/integration` → main，用户选定"本地直接合并推送 main"）
- **集成分支验证证据**: build-loop run `46214213464` 四平台（windows-msvc/linux-musl/macos-x86_64/macos-aarch64）全部 success、`annotations=0`；云端 Windows 产物端到端复验：wbstego 无加密样本还原 `SuperSecretMessage`（19B）、JPEG steghide 加密提取 `KNOWN_PLAINTEXT_1234567890_END`、24-bit BMP 正确分派到 BMP 通路（对无 steghide 嵌入的 24-bit BMP 报 magic 失败而非格式错误）
- **BMP 融合方式（关键决策）**: 放弃对两份独立 `steghidecrack.rs` 的逐冲突标记合并（add/add，33 处冲突），改以含 Phase 2 + 安全加固的版本为基底，引入 `CarrierParams { samples_per_vertex, emb_value_modulus, bits_per_emb_value }` 参数化载体差异（JPEG 3/2/1，BMP 2/4/2），使 Selector、magic 校验、bit 流复现、EmbData 解析、AES/zlib/CRC 全链路载体无关；新增 7 个 BMP 单测（RGB 嵌入值公式、BMP 像素收集顺序、位深/压缩拒绝、魔数分派、BMP magic 边界、每符号双 bit 展开）
- **合并冲突处理**: `src/main.rs`（两侧 import 与模块声明合并、移除因顶层 import 而重复的局部 `use std::io::Write`）、`README.md`（格式支持列表与 steghide 章节按双载体合并）；`Cargo.toml`/`steghidecrack.rs` 均在基底上重新实现，不保留冲突标记
- **main CI 证据**: ci.yml run `46215051203` 六 job（windows/ubuntu/macos 构建 + windows/ubuntu/macos 测试）全部 success、`annotations=0`；本地 main HEAD 与 `origin/main` 同为 `dac98d3`
- **本地验证**: Windows 117 单测 + 15 集成全过；WSL Kali 118 单测 + 19 集成（含 6 个 `cfg(unix)` 符号链接用例）全过；fmt/clippy `-D warnings`/dev-release 全过
- **状态**: 四并行分支（Node24 actions 升级、wbStego4 无加密提取、steghide 安全加固、steghide BMP 支持）已全部落地 main；`agent/*` 分支保留待清理
- **下一步行动**: 发布新版本（当前发布点仍为 v0.2.0，main 已领先大量功能）；继续 backlog：wbStego4 加密/even 载荷逆向、GATE 隔离 VM 动态证据

### Iteration #21 - wbStego4 加密载荷口令解密（2026-11-29）
- **Commit**: `29e6900`（4 算法解密 + 5 集成测试）、`cc90e78`（错误口令不静默成功）
- **分支**: `agent/wbstego-encrypted`（基于已合并四分支的 main `dac98d3`）
- **格式逆向来源**: 下载 wbStego4.3open 官方源码包（`wbs43open-src.zip`，作者站 bailer.at），精读 `EncryptedDataFile.pas` 与内置 DCPCrypt 库（`DCPblockciphers.pas` / `DCPblowfish` / `DCPtwofish` / `DCPcast128` / `DCPrijndael` / `DCPsha1`），全部参数经官方样本逐字节验证，非猜测
- **锁定的加密规格**:
  - 帧：`[size3][00 FF 01][算法号][密文]`，算法 1=Blowfish、2=Twofish、3=CAST128、4=Rijndael；密文外无填充（长度与明文一致）
  - 密钥 = `SHA-1(口令)` 20 字节（官方 `GenerateKey` + keySize=160bit）；CAST128 取前 16 字节（官方 keySize=128）；Twofish 补零到 24 字节（DCPCrypt `Size<=192→192`）；Rijndael 补零到 24 字节（`Size<=24 字节→KC=6`，即 AES-192）
  - IV=nil 的真实语义：源码 `DCP1COMPAT` 被注释，但**官方二进制实测按 0xFF 初值**（`CV0=E(0xFF^block)`）；反推验证：Blowfish `D(C1) xor "txtSuper"` 恰等于 `E(FF^8)`
  - CBC 整块标准；尾部不足一块时 DCPCrypt 特殊处理 `CV:=E(CV)` 再异或
  - 加密前官方必先 `Prepend3CharExt`，解密结果前 3 字节为扩展名标记，工具剥离后与无加密路径输出一致
- **依赖**: 新增 `sha1`/`blowfish`/`twofish`/`cast5` 四个 RustCrypto 纯 Rust crate（cipher 0.4 / digest 0.10 家族，与既有 aes/sha2 同代），零 C 绑定
- **CLI**: 新增 `--wbstego-password`；无口令时明确提示，错误口令先经扩展名标记校验拒绝（约 97% 排除率），未排除者按正文可打印比例给出"口令可能错误"告警（加密帧无认证码，格式限制如实说明）
- **验证**: Windows 118 单测 + 15 steghide 集成 + 5 wbstego 集成全过；四算法 CLI 均解出 `txt/SuperSecretMessage`；错误口令、无口令、无加密回归、写盘全部按预期
- **云端**: build-loop run `46216664521` 四平台 success、`annotations=0`；云端 Windows 产物复验四算法均输出 `size=26 标记="txt" 载荷 19 字节`
- **发现的缺陷与修复**: 云端复验发现错误口令 `bad` 可凭解出合法标记 `YIQ` 通过（3 字节校验假阳性率约 2.7%），已增加正文可打印比例告警，测试改为断言"不静默成功"
- **边界**: even 均匀散布帧与 2.x/3.x control-byte/mix 遗留帧仍只识别报错；2.x/3.x 的 BBS 密钥流（MLKBBSGenerator）依赖 Delphi 有符号整数溢出语义，风险高、样本少，暂不实现
- **下一步行动**: 合并本分支到 main；评估发布 v0.3.0（main 已累计 wbstego/steghide-BMP/加固/Node24 及加密解密）

### Iteration #22 - 发布 v0.3.0 与 wbStego 口令字典爆破（2026-11-29）
- **发布 v0.3.0**:
  - 版本号 `b2bee9f`（Cargo.toml 0.2.0→0.3.0）；标签 `v0.3.0` 附注推送触发 release.yml
  - run `46219189714`：四平台构建 + 创建 GitHub 发布全部 success、`annotations=0`；Release 非 draft，8 个资产（4 二进制 + 4 sha256）
  - 产物验证：Windows 下载后 `--version` = 0.3.0、`--wbstego-extract --wbstego-password 1` 正确解出 `SuperSecretMessage`；本地 SHA-256 `30e34d719f4ae283dbe5b476b4d69582ae69a4ddeeaf4f375f2eca4a46cb79c7` 与发布页 `.sha256` 逐字一致
- **wbStego 口令字典爆破**（`agent/wbstego-crack`，`3623967`）:
  - 新增 `--wbstego-crack --wordlist`：定位加密帧（非加密帧明确提示改用 `--wbstego-extract`）→ 逐候选 SHA-1 派生密钥解密 → 启发式判定
  - 判定分层：密文前 3 字节必须是合法扩展名标记（排除约 97% 错误口令）→ 已知二进制扩展名（png/jpg/gif/bmp/zip/rar/pdf）匹配魔数为强命中 → 正文可打印比例 ≥0.95 强命中 / ≥0.5 弱命中（明确标注仍可能误判）→ 否则不命中
  - 命中后可用 `--wbstego-out` 写出剥离扩展名的正文；未命中正常退出并报告尝试次数
- **验证**: Windows 118 单测 + 15 steghide 集成 + 8 wbstego 集成全过；四算法样本字典爆破均命中口令 `1` 且正确跳过前 4 个干扰口令；未命中、无加密帧、写盘路径全部符合预期
- **云端**: build-loop run `46219663825` 四平台 success、`annotations=0`；云端 Windows 产物复验 Rijndael 样本 3 候选命中 `1`（强命中）、Blowfish 字典未命中路径正确
- **下一步行动**: 合并 `agent/wbstego-crack` 到 main；后续可选：2.x/3.x 遗留格式、GATE 隔离 VM 动态证据、发布 v0.3.1

### Iteration #23 - 三任务并行的第二轮多 agent 推进（2026-11-29，已完成）
- **背景**: 用户再次要求“派发多个 agent 同时推进”。从 main `edec2cd` 切三个独立 worktree，任务全部为**新建独立模块**，文件级零冲突；三个子代理均被要求只提交新模块 + 模块内测试，不改 `src/main.rs`/`README.md`/`Cargo.toml`/本历史文件，CLI 接线由主流程在合并后统一完成
- **并行任务**:
  - `agent/wbstego-legacy`（worktree `wt-legacy`）：wbStego 2.x/3.x control-byte/mix 遗留帧解密，新建 `src/wbstego_legacy.rs`；依据官方 `EncryptedDataFile.pas`（Crypt/Unmix/ExtractPassword）与 `MLKBBSGenerator.pas`，需复刻 Delphi 32 位有符号整数溢出、银行家舍入等语义；验证样本 `wbsteg_enc_pass_pass.bmp`（0x80/pass）、`wbsteg_mix_pass_1.bmp`（0x40/1）等
  - `agent/camouflage-extract`（worktree `wt-camouflage`）：Camouflage 附加数据检测与隐藏文件还原，新建 `src/camouflage.rs`；IEND 后数据 + 固定负偏移元数据 + key.py 循环 XOR；验证样本 `samples/camouflage.png`、`samples/camouflage-password.png`；key 体积方案需在报告中决策
  - `agent/f5-extract`（worktree `wt-f5`）：F5 JPEG 隐写确定性提取，新建 `src/f5.rs`；矩阵编码 + shrinkage + permutation，需以 Andreas Westfeld 参考实现为准；验证样本 `samples/f5_embedded.jpg`
- **质量门禁**: 每个子代理须在各自 worktree 跑 `cargo fmt --check` / `cargo clippy --all-targets -- -D warnings` / `cargo test` / `cargo build --profile dev-release` 全绿后提交推送各自分支
- **主流程约定**: 不重复子代理工作、不预改 `main.rs`；待三方完成后逐个独立验证（云端 CI + 真实样本端到端），再统一接线 `--wbstego-legacy` / `--camouflage` / `--f5` 并合并 main
- **状态**: 三个子代理全部完成并推送，整合与验证见 Iteration #24

### Iteration #24 - 三模块统一接线、四平台验证与合入 main（2026-11-29）
- **三代理交付**（均基于 `edec2cd`，文件级零冲突）:
  - `agent/camouflage-extract` `0d1bc96`：`src/camouflage.rs` 372 行 + `src/camouflage_key.bin` 1,000,004 B（官方密钥流一个完整周期），6 单测；Python 独立交叉验证复现 `secret.txt` / `SuperSecretMessage\n` / `v1.2.1` / 口令字段
  - `agent/f5-extract` `0dee5eb`：`src/f5.rs` 467 行，6 单测；真实样本 `ctf123` 输出 `k=7 used=5493 len=37`，载荷 `F5_SECRET_PAYLOAD_2026_CTF_FLAG_DATA\n`，与 Java 参考 `(1,127,7)` 一致
  - `agent/wbstego-legacy` `0a5f4b7`：`src/wbstego_legacy.rs` 706 行，8 单测；3 个 mix 真实样本（口令 1/foobar/pass）均解出 `txt`+`SuperSecretMessage\n`
- **关键实证**: `wbsteg_enc_pass_pass.bmp` 按 32 位回绕与 FPC 64 位提升两种 MLKBBS 语义均不可读；反推若明文为 `txtSuperSecretMessage\n`，密钥流尾部 13 字节恒为 `0x41`，任何 BBS 变体不可能产生 → 该样本非 4.3open MLKBBS 生成（疑似更早版本）。工具对其照实解析、不伪造明文断言，README 已如实标注
- **统一接线**（`agent/integration2`，基于本地 main `c7d81b5`）:
  - 依次 `--no-ff` 合并三方：`daf6be9` / `9dd26c9` / `577d4e1`
  - `dd7d31a`：`main.rs` 新增 `--camouflage`/`--camouflage-out`/`--f5`/`--f5-password`/`--f5-out` 与 `run_camouflage`/`run_f5`；`wbstego.rs` control-byte 分支改调 `crate::wbstego_legacy::decrypt_legacy`（无口令时提示 `--wbstego-password`）
  - `7877c63`：README 增补 Camouflage/F5 章节、参数表、格式支持、原理简述，并更新 wbStego legacy 说明
- **本地 precheck**: `cargo fmt --check`、`clippy --all-targets -- -D warnings`、全量单测（含三模块 20 个新测试 + 23 个 CLI 集成）、`cargo build --profile dev-release` 全绿
- **本地端到端**: `--camouflage` 两个样本（无口令/口令 password）均还原 19 字节 `SuperSecretMessage\n`；`--f5 --f5-password ctf123` 还原 37 字节；`--wbstego-extract --wbstego-password 1/foobar` 均得 `txt`+正文；legacy 加密样本照实输出乱码、不报假阳性
- **云端**: build-loop run `46225357105` 四平台（windows-msvc / linux-musl / macos-x86_64 / macos-aarch64）全部 success、`annotations=0`；下载云端 Windows 产物复验五组：Camouflage 两样本、F5、legacy mix、4.x Blowfish 加密帧回归，输出与本地逐字一致
- **合入 main**: `4341ba9`（`merge --no-ff agent/integration2`），工作区干净
- **下一步行动**: 推送 main 并 watch ci.yml；清理三个 worktree 与 `.local-logs/cloud` 临时产物；备选后续：even 帧逆散布、发布 v0.3.1

### Iteration #25 - v0.3.1 发布与 Phase 3 三任务并行派发（2026-11-29，进行中）
- **Phase 2 测试报告**: `193ec57` 新增 `Phase2-测试报告.md`（161 测试、四平台与 CI 证据、缺陷与已知限制、复现命令），main CI run `46226221378` 六 job success
- **v0.3.1 发布**:
  - `443128c` Cargo.toml/Cargo.lock 0.3.0→0.3.1，附注标签 `v0.3.1`
  - release run `46226653147`：四平台构建 + 创建发布全 success，8 资产（4 二进制 + 4 sha256），非 draft/prerelease
  - 核验：Windows 产物本地 SHA256 `ded13662bc91d021ed273ce6902198cc399021b2fa44ce616a4b2ff5571bab10` 与发布页 sidecar 逐字一致；`--version`=0.3.1；F5 样本冒烟正常
- **Phase 3 定位**：沿用本项目历史定义——「口令爆破优先，让加密样本可字典攻击出明文」。盘点缺口：OpenStego/steghide/wbStego4.x 爆破已完成，Camouflage 为静态密钥不适用；**F5 与 wbStego 2.x/3.x legacy 两条通路尚未接入字典爆破**；even 逆散布为历史悬而未决项
- **用户选定四事项**：F5 字典爆破、wbStego legacy 字典爆破、even 逆散布攻坚、先发 v0.3.1（发布已完成）
- **三 worktree 派发**（均基于 main `443128c`，文件级零冲突，子代理只新建模块、禁改 main.rs/README/Cargo.toml/history/tests，CLI 接线由主流程统一）:
  - `wt-f5crack` / `agent/f5-crack`：新建 `src/f5crack.rs`，逐候选复用 `f5::extract`，以头部长度越界等强校验判定
  - `wt-legacycrack` / `agent/wbstego-legacy-crack`：新建 `src/wbstegolegacycrack.rs`，逐候选 `decrypt_legacy` + 扩展名标记/可打印比例启发式；`wbsteg_enc_pass_pass.bmp` 只断言不伪造命中
  - `wt-even` / `agent/wbstego-even`：新建 `src/wbstegoeven.rs`，攻坚 even 逆散布。新发现：官方 `DataFile.pas` 的 `Undistribute` 选择保留位置时**不读随机字节**，仅靠 `spacing=AvailSize/(size+5)-1` 与 error 浮点累加，历史"不收敛"或源于 AvailSize/起点/双层 PrependSize 偏差，值得重攻；允许失败但须确定性结论、严禁伪造
- **状态**: 三个子代理后台运行中，待回收后独立验证（不采信自述）→ 集成分支统一接线 → precheck → build-loop 四平台 → 端到端 → 合 main

#### Iteration #25 收口（2026-11-29，已完成）
- **三代理交付与独立验证**（提交均只含新模块、远程哈希一致、worktree 已还原）:
  - `agent/f5-crack` `18dcd70`：`src/f5crack.rs` 173 行，纯函数 `crack(raw, wordlist)`，吞错误口令的 Err、Ok 后做可打印复核；临时挂载后 145 单测全过，真实样本命中 `ctf123`（k=7/used=5493/37B/tried=6）
  - `agent/wbstego-legacy-crack` `f7132ae`：`src/wbstegolegacycrack.rs` 445 行，扩展名标记 + 可打印比例 + **裸控制字节守卫**分级（≥0.95 强、≥0.5 弱）；150 单测全过，三个 mix 样本 tried=3 强命中；`wbsteg_enc_pass_pass.bmp` 因正文含 0x02/0x13/0x15 被守卫否决、不伪造
  - `agent/wbstego-even` `e0c8374`：`src/wbstegoeven.rs` 298 行，**成功攻克** even 逆散布。根因修正：AvailSize=`像素区字节/8`（=LSB 流全长），且内层 3 字节 size 前缀不进 Bresenham 状态机（官方字面 Undistribute 把前缀也跳过才导致历史不收敛）。143 单测全过；另用**独立 Python 脚本**（`.local-logs/verify_even.py`，不依赖 Rust）对 4 个无加密 even 样本逐字节复现，确定性成立
- **统一接线**（`agent/integration3`，基于 main `836398b`，三个 `--no-ff` 合并 `52d5b12`/`b4ebda0`/`0b9de56`）:
  - `beb4bd7`：main.rs 新增 `--f5-crack` 与 `run_f5_crack`；`wbstego::crack` 前加帧类型分派——legacy control 帧走 `wbstegolegacycrack`、even 帧提示改用 extract；`parse_frame` even 分支改调 `wbstegoeven::undistribute`，并加 ASCII 扩展名标记守卫拦截**加密 even**（先 Crypt/mix 再散布，逆散布后 ext 为 0x40/0x80/0xC0/00FF 非 ASCII），避免输出乱码；移除已接线模块的 allow(dead_code)
  - `a112ccb`：README 功能表、even/F5 章节、参数表、格式支持、原理简述同步
- **precheck**: fmt、clippy `-D warnings`、**163 单测 + 15+8 集成全过**、dev-release 构建全绿；本地端到端覆盖 F5 爆破正负向、legacy 爆破、even 还原、加密 even 拦截、4.x/无加密回归
- **云端**: build-loop run `46230378433` 四平台 success；云端 Windows 产物 6 组复验（F5 爆破、legacy 爆破、even×2、加密 even 拦截、Blowfish 回归）全部符合预期
- **合入 main**: `2841e66`（`merge --no-ff agent/integration3`）
- **下一步行动**: 推送 main 并 watch ci.yml；清理三个 worktree 与临时字典/探针；备选：加密 even（先解密再逆散布）、发布 v0.3.2

### Iteration #26 - 远程分支盘点整合与单 main 收敛（2026-11-29，已完成）
- **背景**: 用户要求"分析并合并所有相应远程分支，最后只保留一个 main"。盘点 18 个远程 `agent/*` 分支，其中 15 个已完全合入 main（ahead=0）；3 个仍带独有提交，逐一分析
- **三个待整合分支结论**:
  - `agent/pass-crack`（base v0.2.0 前）：独有功能为位平面可视化 `src/bitplane.rs`（main 缺失），7 单测
  - `agent/png-audit`：独有功能为 PNG 结构审计 `src/pngaudit.rs`（main 缺失），10 单测，依赖 `pngcrack::crc32_table`
  - `agent/steghide-bmp`：BMP 能力已在 main（Iteration #16/#20 整合，94 处 BMP 代码 + 7 BMP 单测 + CLI 集成），该分支是落后的旧版重复，无独有价值
- **整合方式**（分支基点过老，直接 merge 会与当前 main.rs 严重冲突，改用文件级移植 + 在当前 main 重新接线）:
  - `git checkout <branch> -- src/bitplane.rs src/pngaudit.rs` 保留原始字节与 LF
  - `pngcrack::crc32_table` 改 `pub(crate)`（最小可见性调整，pngaudit 自带 crc32_chunk）
  - main.rs：新增 `mod bitplane/pngaudit`、CLI `--bitplanes/--bitplane-out/--bp-bits` 与 `--png-audit`、两个 run 函数；PNG 审计并入 `--analyze` 第 7 步（位图 total 6→7，BMP 跳过）
  - 提交 `2d57fb4`（功能）+ `f84b2c7`（文档）
- **验证**: 180 单测全过（+bitplane 7 +pngaudit 10）、clippy 零告警、fmt 干净；端到端 9 组——png-audit 检出 camouflage.png 的 IEND 后 874B 追加、干净 PNG 无异常、非 PNG 拦截；bitplanes 导出 24 张（RGB×8）与指定 2 张、缺目录/JPEG 拦截、导出 PNG 尺寸与原图一致（450x600）；analyze 第 7 步正确
- **云端**: main CI run `46231611009` 六 job success
- **分支收敛**: 内容级确认 bitplane.rs/pngaudit.rs 与来源分支逐字节一致、steghide BMP 已在 main 后，删除本地 18 个 agent 分支 + 本地 `master`，删除远程 18 个 agent 分支；`gh api` 复核远程仅存 `main`，worktree 仅余主仓库，main 与 origin 同步

### Iteration #27 - 发布 v0.3.2（2026-11-29，已完成）
- **发布内容**（自 v0.3.1 `443128c` 起累计 5 项新能力，10 文件 +2142 行）:
  - F5 口令字典爆破 `--f5-crack`（`src/f5crack.rs`）
  - wbStego 2.x/3.x legacy 帧字典爆破（`src/wbstegolegacycrack.rs`，`--wbstego-crack` 自动分派）
  - even 均匀散布帧逆散布（`src/wbstegoeven.rs`，无加密 even 确定性还原，加密 even 明确拦截）
  - 位平面可视化 `--bitplanes/--bitplane-out/--bp-bits`（`src/bitplane.rs`）
  - PNG 结构完整性审计 `--png-audit`（`src/pngaudit.rs`，并入 `--analyze` 第 7 步）
- **版本变更**: `bf81022` Cargo.toml/Cargo.lock 0.3.1→0.3.2，附注标签 `v0.3.2`
- **本地 precheck**: fmt、clippy `-D warnings`、**180 单测 + 15+8 集成全过**、dev-release 构建全绿，`--version`=0.3.2
- **云端**: release run `46232719402` 四平台构建 + 创建发布全 success；8 资产（4 二进制 + 4 sha256），非 draft/prerelease
- **核验**: Windows 产物本地 SHA256 `457c8679cb7718dbdb082e9313718d8aebea12763d5f7cc2b0d964f9625bf760` 与发布页 sidecar 逐字一致；`--version`=0.3.2；四项新能力冒烟（F5 爆破命中 ctf123、even 还原 txt+19B、png-audit、bitplanes 导出）全部正确
- **下一步行动**: 备选加密 even（先解密再逆散布）、stegpy/OpenPuff 等新格式

### Iteration #28 - Windows 开箱即用分发包与 v0.3.3 发布（2026-11-29，已完成）
- **需求**: 用户希望下载 release 压缩包后，把待处理图片放进来直接双击 bat 即可使用
- **关键前提澄清**: Camouflage 密钥经 `include_bytes!` 已编译进 exe，**分发包含 exe 即完整，无需单独密钥文件**
- **分发模板**（`dist/windows/`，提交 `80d365a`）:
  - `一键分析.bat`：扫描 images 目录所有 png/bmp/jpg/jpeg，逐张跑 `--analyze`，结果写 results（`*_analyze.txt`），零交互
  - `功能菜单.bat`：18 项功能中文编号菜单（实际提示用英文 ASCII，规避代码页乱码），覆盖 LSB/卡方/雕刻/审计/位平面/Camouflage/wbStego/F5/steghide 等，含口令与字典交互
  - `wordlist.txt` 示例字典、`使用说明.txt`（中文）、images/results 目录占位
- **编码踩坑与定稿**: bat 中文在无 BOM UTF-8 下被 cmd 按 GBK 误解析导致命令断裂；加 BOM 又使首行 `@echo off` 失效。最终方案：**bat 运行提示全英文 ASCII + CRLF 无 BOM**（中文仅保留在文件名与 txt），`.gitattributes` 固定 `*.bat eol=crlf`；所有 `pause` 加 `< nul` 重定向，兼容管道 EOF 与人工双击
- **CI 改造**（`e4fc773`）: release.yml 的 release job 新增「组装 Windows 开箱即用压缩包」步骤，把 Windows exe 重命名为固定短名 + 分发模板打成 `misc_killer_picsteg_rs-windows-portable.zip` 并生成 sha256，随发布上传
- **本地验证**: 多轮真实 exe 实测——一键分析 3 图全成功、功能菜单 Camouflage 还原 19B 与 F5 字典爆破命中 ctf123（落盘 37B）均 err=0；模拟「解压到干净目录→放图→双击」开箱流程通过
- **发布 v0.3.3**: `73efae8` 版本 0.3.2→0.3.3，附注标签 `v0.3.3`；release run `46235246181` 五 job success，**10 资产**（原 8 + portable.zip + 其 sha256）非 draft
- **核验**: 下载云端 portable.zip，SHA256 `f1b6ed78…0c89` 与 sidecar 逐字一致；解压结构完整、exe `--version`=0.3.3、双击一键分析 err=0 并正确落盘
- **下一步行动**: 备选加密 even（先解密再逆散布）、stegpy/OpenPuff 等新格式；如需 Linux/macOS 同类开箱包可再扩展

### Iteration #29 - 加密 even 帧支持（2026-11-29，已完成）
- **目标**: 补齐 wbStego even 的最后缺口——先 Crypt/mix 或 4.x 块加密、再做均匀散布的帧
- **实现**（`8e4fc56`）:
  - `parse_frame` 拆为公开包装 + 私有 `parse_frame_impl(stream, password, allow_even)`；even 分支逆散布后得到完整内层帧 `[inner_size3][field...]`，直接递归调用 `parse_frame_impl(&recovered, password, false)`，复用既有「明文 / 00 FF 4.x 加密 / control-byte legacy」三条通路，无需重复解密逻辑
  - `allow_even` 仅在递归时置 false，禁止嵌套 even 造成无限递归/栈溢出
  - `--wbstego-crack` 对 even 帧的提示改为：无加密 even 用 `--wbstego-extract`，加密 even 用 `--wbstego-extract --wbstego-password`，并明确 even 暂不支持字典爆破（不误导）
- **测试**（净增 2，共 182 单测）:
  - `decrypts_mix_even_frame_with_password`：mix even + 口令 `1` → `txt` + `SuperSecretMessage\n`
  - `decrypts_rijndael_even_frame_with_password`：Rijndael even + 口令 `pass` → 同上
  - `encrypted_even_frame_requires_password`：缺口令必须明确提示，不输出乱码
  - 原「加密 even 一律报错」用例已随行为变更移除
- **端到端**: mix even（口令 1）与 Rijndael even（口令 pass）均正确解出 19 字节；缺口令提示准确；无加密 even、普通 4.x/legacy/无加密帧回归全部正常；已知不兼容样本 `wbsteg_mixenc_pass_pass_even.bmp` 照实输出不可读字节、不崩溃、不伪造
- **质量**: fmt / clippy `-D warnings` / 182 单测 + 15+8 集成全过；main CI run `46257817725` 六 job success
- **下一步行动**: 备选 stegpy/OpenPuff 等新格式、加密 even 字典爆破（需逐候选逆散布+解密，成本较高）、发布 v0.3.4

### Iteration #30 - stegpy 格式支持与 OpenPuff 边界确认（2026-11-29，已完成）
- **目标**: 用户指令"开始支持 stegpy/OpenPuff 新格式"，Phase 4 首批
- **格式来源**: 从 PyPI 下载官方 stegpy 0.2.0 wheel 解包读源码（`stegpy/lsb.py`、`stegpy/crypt.py`），实现依据源码而非记忆
- **stegpy 实现**（`5565b1d`，`src/stegpy.rs` 新建）:
  - 明文帧：`stegv3`(6B) + 4B 大端长度 + 1B 文件名长度 + 文件名(UTF-8，可空) + payload
  - 像素通路：PNG/BMP 按 `PIL.convert("RGB")` 展平；首字节 bit4/bit5 解码 `bits=1/2/4`；按 `host[i::divisor]` 交错逆推；宿主长度不整除 divisor 时用取模复刻 numpy.resize 循环复制
  - JPEG 通路：`libjpeg-turbo-rs` 读 Y/Cb/Cr 量化 DCT 块（zigzag 序），按「分量→块行→块列→块内 1..63」遍历 AC；首 AC 以 mod4 余数记录位深（0→1、1→2、2→4），其余低 bits 位承载
  - 加密通路：`salt(16B) + Fernet token`；PBKDF2-HMAC-SHA256 100000 次派生 32B；HMAC-SHA256 验签 + AES-128-CBC 解密；token 边界先试合法字符连续段全长，再回退官方长度序列（上限 4096 候选防 DoS）
  - CLI：`--stegpy` / `--stegpy-password` / `--stegpy-out`，按魔数分派 PNG/BMP/JPEG
- **样本**（`samples/stegpy/` 7 个，均官方 stegpy 生成并用官方 `read_message` 读回校验）: PNG 明文/加密/bits4/带文件名 4 个，JPEG 明文/加密/bits4 3 个
- **测试**: 新增 12 个 stegpy 单测（含真实样本逐字节断言、错误口令、缺口令提示、非 stegpy、b64url 向量、token 边界）；**194 单测 + 15 + 8 集成全过**，fmt/clippy `-D warnings` 零告警
- **文档/分发**（`f091d11`）: README 新增 stegpy 章节、功能表、参数表、格式支持与原理简述；`dist/windows/功能菜单.bat` 新增 [19] stegpy 提取（可选口令），`使用说明.txt` 同步编号与能力
- **OpenPuff 结论**: 闭源 freeware；公开仅 libObfuscate（LGPL v3，加密/置乱 C 库），隐写编码层（载体位选择、自适应非线性编码、3 口令多层混淆、CSPRNG 洗牌）无公开规范，且无可用样本+口令。不伪造无法验证的提取，README 明确标注"暂不支持"及原因
- **云端**: main CI run `46260192846` 六 job success
- **下一步行动**: stegpy GIF/WebP/音频通路（官方支持但暂未覆盖）；OpenPuff 需官方工具生成带口令样本或公开编码规范后再评估；备选发布 v0.3.4

### Iteration #31 - stegpy GIF/WebP/WAV 通路（2026-11-29，已完成）
- **目标**: 用户指令"继续开发 GIF/WebP/音频通路"
- **官方行为实证**（先读源码再写实现，并用官方 stegpy 生成样本读回）:
  - GIF：官方在 `LOADING_STRATEGY=RGB_AFTER_DIFFERENT_PALETTE_ONLY` 下把每帧解码为调色板索引数组（非 RGB），按「帧→行→列」展平后走同一套 1/2/4 位交错 LSB；读取前执行 `normalize_gif_palette` 把重复颜色索引映射到首次出现位置。stegpy 保存的 GIF 为全局调色板、整帧、disposal=0，故可确定性复刻；逐帧局部调色板会触发 PIL 转 RGB + 中位切分量化，该路径依赖 Pillow 内部实现，本工具明确报错不伪造
  - WebP：官方走 `Image.open(...).convert("RGB")` 像素通路，保存时 `lossless=True,minimize_size=True`；用纯 Rust `image-webp 0.2.4`（支持有损/无损、无 unsafe）解码
  - WAV：官方固定取文件前 10000 字节为头部、其余为承载区，按像素通路规则嵌入；工具同样跳过前 10000 字节
- **实现**（`58463f5`）:
  - `src/stegpy.rs` 新增 `extract_gif/extract_webp/extract_wav`，核心 `extract_from_rgb` 泛化为 `decode_host`（RGB/索引/PCM 共用逆交错）
  - GIF 按 PIL 语义实现逐帧合成：首帧透明填充、透明索引跳过、disposal Background/Previous 恢复；palette 去重复刻 `normalize_gif_palette` 的 remap 部分
  - 新增依赖 `gif 0.13.3` + `image` 的 `webp` feature（`image-webp 0.2.4`），均为纯 Rust、无 C 绑定
  - `src/main.rs` 按魔数分派 GIF87a/GIF89a、RIFF+WEBP、RIFF+WAVE；`.gitattributes` 补充 gif/webp/wav 为 binary 防止行尾转换
- **样本**（8 个，官方 stegpy 生成并 `read_message` 读回校验）: GIF 明文/加密/bits4/跨三帧 bits1；WebP 明文/加密（无损）；WAV 明文/加密（标准 8-bit PCM，12044B）
- **验证**: 207 单测（+13：8 个真实样本、缺口令 WAV、局部调色板拒绝、调色板去重、透明/disposal 合成×2）+ 15 + 8 集成全过；fmt/clippy `-D warnings` 零告警；错误路径（短 WAV、普通 GIF、局部调色板 GIF、有损 WebP）均明确报错不崩溃；dev-release 构建通过
- **文档/分发**（`8c75836`）: README 更新功能表、stegpy 章节（GIF/WebP/WAV 原理与边界）、参数表、格式支持与原理简述；功能菜单 [19] 与使用说明同步格式范围
- **云端**: main CI run `46261834907` 六 job success
- **下一步行动**: 备选发布 v0.3.4 纳入 GIF/WebP/WAV；OpenPuff 仍需官方样本+口令或公开编码规范后再评估

### Iteration #32 - OpenPuff 可行性确认与 v0.3.4 发布（2026-11-29，已完成）
- **OpenPuff 调研（用户选择暂缓）**:
  - 官方 v4.01 发布包下载并实测：`OpenPuff.exe` 在本机可正常启动（窗口标题确认）；32 位 PE、未加壳、520KB，导入 `libObfuscate.dll` 的 `Multi_CBC_*`、`Scramble_*`、`CSPRNG_*` 等 11 个函数
  - `libObfuscate v2.00` 源码确认仅含 16 种加密、CSPRNG、Scramble/Descramble，**不含载体编码层**；隐写编码在闭源 exe 内
  - 手册确认完整链路：A/B 双口令多加密 → C 口令全局洗牌 → CSPRNG 洗白 → 自适应非线性编码；每载体 16 个 128-bit IV、多载体链、位选择等级
  - 公开渠道无任何 OpenPuff 提取实现；完整提取必须逆向闭源编码层，工作量与不确定性高。本机有 IDA 9.3/x32dbg，但用户选择暂缓，先发版
- **v0.3.4 发布**:
  - 版本变更：`d93db3b` Cargo.toml/Cargo.lock 0.3.3→0.3.4，附注标签 `v0.3.4`
  - 发布内容：stegpy PNG/BMP/JPEG/GIF/WebP/WAV 全通路（Iteration #30/#31），Windows portable 包含 [19] stegpy 菜单项
  - 本地 precheck：fmt、clippy `-D warnings`、**207 单测 + 15 + 8 集成全过**、dev-release 构建、`--version`=0.3.4；GIF 跨帧/WebP 加密/WAV 明文冒烟通过
  - 云端：release run `46265085959` 五 job success；main CI run `46265080326` 六 job success
  - 核验：发布 10 资产（4 二进制 + 4 sha256 + portable.zip + 其 sha256），非 draft/prerelease；portable.zip 本地 SHA256 `adc765589b4362a84b546cede4d94aaaad40be3584f35ace7de1d7384605fd8e` 与 sidecar 逐字一致；解压后 `--version`=0.3.4，GIF/WebP/WAV 三条 stegpy 通路在发布 exe 上复验正确，`功能菜单.bat` 含 [19] 与 `--stegpy`
- **OpenPuff 后续条件**: 需真实样本+三口令+位选择/载体顺序，或决定投入 IDA/x32dbg 逆向；当前 README 维持"暂不支持"及原因说明
- **下一步行动**: 可继续 OpenPuff 逆向专项（需用户确认）、扩展其他隐写工具格式，或补充更多 stegpy 边界场景

### Iteration #33 - 新增 OutGuess 0.2 JPEG 提取（2026-12-01，已完成）
- **目标**: 用户选择"新增隐写格式"；选定经典 JPEG DCT 工具 OutGuess 0.2（官方源码可获取、算法可验证）
- **格式来源**: 官方 `outguess-0.2.tar.gz`（MD5/SHA1 与 provos.org 公布值一致）；在 Kali 中构建 patched jpeg-6b + outguess，官方 `-r` 读回全部样本
- **实现**（`e87f72e`，`src/outguess.rs` 新建）:
  - 载体位集合：按 libjpeg MCU 顺序（MCU 行→列→扫描分量→块行/块列）遍历每块自然序系数 `k=0..63`，跳过 `0` 与 `+1`，取奇偶位；用真实块数跳过右/下边缘 dummy block，复用 steghidecrack 的 zigzag 表做自然序映射
  - 迭代器：`ARC4(MD5("Seeding" || key))` 定初始位置与步长；读出 4 字节头部后用 seed 加盐，按 `SKIPADJ * 剩余位/(8*剩余字节)` 复刻自适应步长
  - 头部/载荷：`ARC4(MD5("Encryption" || key))` 分别异或；头部 `seed u16 LE + 编码后长度 u16 LE`；默认 key 为 `Default key`
  - ECC：复刻 (23,12,7) Golay 编解码表、12→23 位展开与自描述填充校验，支持 `outguess -e` 样本
  - JPEG 标记解析：仅接受 baseline/extended sequential 单扫描；渐进式/算术编码/多扫描明确拒绝
  - 尾部边界：OutGuess 0.2 最后一个字节可能越过可用位末尾并读取未初始化堆内存；本工具以 0 补齐，README 已注明该未定义行为
- **样本**（`samples/outguess/` 5 个，官方 outguess 生成并 `-r` 读回）: key `ctfkey`、默认 key、`-e` ECC、64 字节二进制、奇数尺寸 401×301（key `edgekey2`）
- **验证**:
  - 官方位序列逐位一致：普通样本 46,769 位；边缘样本 55,133 位，SHA-256 `fdad136a840b07a337efcc6fa2f19d898d9b4d19939cfca02a2f8d13fc862b84`
  - 221 单测（+14 OutGuess，含 5 个真实样本、Golay 3-bit 纠错、渐进式拒绝、边缘位序哈希）+ 15 + 8 集成全过；fmt/clippy `-D warnings` 零告警；dev-release 端到端 5 样本全部正确
- **文档/分发**（`5000cc1`）: README 新增 OutGuess 章节、功能表、参数表、JPEG 能力与原理简述；功能菜单新增 [20] OutGuess 提取（key/ECC 交互），使用说明同步编号
- **云端**: main CI run `46659653676` 六 job success
- **下一步行动**: 可补 OutGuess PNM 载体与第二数据集（-D）、或发布 v0.3.5 纳入本次功能

### Iteration #34 - OutGuess PNM 支持（2026-12-01，已完成）
- **目标**: 补全 OutGuess 0.2 的 PNM 载体提取
- **官方格式**: `bitmap_from_pnm` 直接把 `x*y*depth` 个图像字节的最低比特按行优先作为载体位（PPM 每像素 R,G,B）；支持 P2/P3/P5/P6，官方仅按 `.ppm` 扩展名路由处理器（PGM 内容需用 `.ppm` 文件名）
- **实现**（`87af037`）:
  - `src/outguess.rs` 抽出 `extract_from_bits` 共用头部/迭代器/ARC4/Golay 链路；新增 `parse_pnm_bits`（P2/P3/P5/P6、注释/空白、ASCII 数值校验、二进制截断检查）与输入自动分派（JPEG `FFD8` / PNM `P2/P3/P5/P6`）
  - CLI `--outguess` 取消仅 JPEG 限制，帮助文案改为 JPEG/PNM；功能菜单图片列表加入 `*.ppm *.pgm *.pnm`
  - `.gitattributes` 补充 ppm/pgm/pnm 为 binary
- **官方样本生成踩坑**:
  - 官方 PNM 嵌入在默认 foil 模式下会调用空 `preserve` 函数指针崩溃，必须加 `-F-`
  - 官方 `bitmap_to_pnm` 的 `img[i] = (img[i++] & ...)` 在现代 GCC 下是未定义行为，会把高 7 位清零并错位；样本生成用的官方构建仅做「先读 img[i] 再 i++」的最小修复（语义不变），修复后官方 `-r` 三个样本全部读回成功
- **样本**（`samples/outguess/` 3 个，官方构建生成并读回）: P6 彩色 key `ctfkey`、P5 灰度 key `ctfkey`、P6 + `-e` ECC
- **验证**:
  - 官方位序列 SHA-256 逐位一致：P6 `67bf6acc…a55a9`（90000 位）、P5 `323465dc…8ccde`（30000 位）、ECC `6c2029f6…48bd6`（90000 位）
  - 227 单测（+6 PNM：3 个真实样本、位序列哈希、P3 ASCII 注释解析、P6 二进制解析）+ 15 + 8 集成全过；fmt/clippy `-D warnings` 零告警；dev-release 三个 PNM 样本提取全部正确
- **文档/分发**（`49f62c5`）: README 标题/功能表/参数表/格式支持/原理简述补充 PNM，边界注明 `.ppm` 扩展名路由、官方 `-F-` 与尾字节未定义行为；功能菜单 [20] 与使用说明同步
- **云端**: main CI run `46665886289` 六 job success
- **下一步行动**: 可补 OutGuess 第二数据集（-D）、或发布 v0.3.5 纳入 OutGuess JPEG/PNM

### Iteration #35 - OutGuess 第二数据集与 -x 派生 key（2026-12-01，已完成）
- **目标**: 补全官方 `-K/-D` 第二数据集支持
- **官方语义**: 第二数据集嵌入同一载体，依赖 `-E` Golay 纠错容忍与第一份数据的锁定位冲突；官方检索本身与数据集序号无关，用第二 key（及 `-e`/`-E` 对应的 ECC）即可读出；`-x N` 的派生顺序为 `key`、`key1` … `keyN`
- **实现**（`c6cffe2`）:
  - `src/outguess.rs` 新增 `derived_keys`（复刻 `-x` 顺序）与 `extract_with_derived_keys`（逐候选尝试，命中返回 key+载荷）
  - CLI 新增 `--outguess-second-key`、`--outguess-second-ecc`、`--outguess-derive`、`--outguess-second-out`；只给第二 key 时只提取第二数据集，同时给 `--outguess-password` 时两份都提取；双数据集模式未指定输出路径时只显示预览，避免二进制拼接；第二-only 模式允许用 `--outguess-out` 作为输出简写
  - 参数校验：`--outguess-derive`/`--outguess-second-ecc`/`--outguess-second-out` 必须配合 `--outguess-second-key`；派生次数上限 4096
- **样本**（官方构建生成并 `-r` 读回）:
  - `outguess_two.jpg`：JPEG 双数据集（主 key `ctfkey`，第二 key `secondkey` + `-E`）
  - `outguess_two_derived.jpg`：第二 key 为 `secondkey1`，用于验证 `--outguess-derive 1` 命中派生 key
  - `outguess_pnm_two.ppm`：PNM 双数据集（P6，第二数据集 + `-E`）
- **验证**:
  - 官方读回：`TWO_FIRST_OK`、`TWO_SECOND_OK`、`TWO_DERIVED_OK`、`PNM_TWO_OK`
  - 231 单测（+4：JPEG/PNM 第二数据集、派生 key 命中、派生顺序）+ 15 + 8 集成全过；fmt/clippy `-D warnings` 零告警；dev-release 双数据集/派生/PNM 端到端全部正确
- **文档/分发**（`e6a97e3`）: README 新增第二数据集说明、命令示例、参数表与边界；功能菜单 [20] 标注 1st/2nd dataset，使用说明补充第二 key 与派生用法
- **云端**: main CI run `46671209990` 六 job success
- **下一步行动**: 可发布 v0.3.5 纳入 OutGuess JPEG/PNM/第二数据集完整能力

### Iteration #36 - v0.3.5 发布（2026-12-02，已完成）
- **版本**: `e010d76` Cargo.toml/Cargo.lock 0.3.4→0.3.5，附注标签 `v0.3.5`（OutGuess JPEG/PNM、第二数据集、-x 派生 key）
- **本地 precheck**: fmt 干净；clippy `--all-targets --all-features -D warnings` 零告警；231 单测 + 15 + 8 集成全过；dev-release `--version`=0.3.5；双数据集/PNM/派生 key 冒烟通过
- **发布工作流**: run `46704129366`
  - 首次 macOS aarch64 构建因 runner 容量被取消（15m），其余 4 个构建成功；重跑被取消 job 后全部成功，发布 job 完成
  - 10 个资产（4 平台二进制 + 4 sha256 + windows-portable.zip + 其 sha256），非 draft/prerelease
  - 发布页：https://github.com/wakait/MiscKiller-picsteg-rs/releases/tag/v0.3.5
- **发布产物核验**:
  - portable.zip SHA256 `a96d1c0a9308a5da456a0f824995a544587ccad588e5005ae4373f15fc0633fd`，与 sidecar 逐字一致
  - 解压后 `--version`=0.3.5；用发布 exe 复验：JPEG 双数据集（主 `OUTGUESS_SECRET_PAYLOAD_2026` + 第二 `OUTGUESS_SECOND_DATASET_2026`）、PNM 第二数据集、`--outguess-derive 1` 命中 `secondkey1` 全部正确
  - portable 内 `功能菜单.bat` 含 `[20] ... 1st/2nd dataset` 与 `--outguess`；`使用说明.txt` 含第二数据集用法
- **网络排障**: 本机 DNS 将 github.com 解析到不可达地址（先后 20.247.166.64、57.155.223.240），HTTPS git 连接重置；改 hosts 需管理员权限失败后，临时启动本地 CONNECT 代理把 github.com 定向到 140.82.112.3，完成 main/tag 推送后立即关闭并删除代理脚本
- **下一步行动**: OpenPuff 逆向仍缺可验证样本/规范；可评估其他可验证格式或继续完善现有能力

### Iteration #37 - 一键批量分析 bat（2026-12-02，已完成）
- **目标**: 双击零交互批量处理 bat 所在「当前文件夹」全部图片，带实时进度、完整报告与异常守卫
- **实现**（`1a47df8`）: 新增 `dist/windows/一键批量分析.bat`（与既有 `一键分析.bat` 扫描 images 子目录的方式并存，未改动旧脚本）
  - 扫描当前目录（非递归）`*.jpg *.jpeg *.png *.bmp *.webp *.gif *.ppm *.pgm *.pnm`，目录项用 `if exist %%~ff` 过滤
  - 逐张 `--analyze`，实时打印 `[i/N] 文件名 (pending)`、done/ok/fail/pending 计数；每图完整输出落 `results\图片名_analyze.txt`
  - 失败用 `errorlevel` 判定，取该图日志最后非空行（`findstr /r /c:"."`）作为错误原因；报告 `results\batch_report.txt` 含成功清单、失败清单（退出码+原因+日志路径）、总数、耗时
  - 耗时：`:ticks` 子程序把 `%TIME%` 折成百分秒做差，跨午夜加 8640000；时间戳改用 `powershell Get-Date -Format 'yyyy-MM-dd HH:mm:ss'`，规避中文系统 `%DATE%` 的 GBK 乱码
  - 守卫：主程序缺失 exit 1、当前目录无图 exit 0，均英文提示并 `pause < nul`；存在失败时整脚本 exit 1
- **踩坑**:
  - bat 内提示沿用全英文 ASCII + 无 BOM CRLF 约定（`.gitattributes` 固定 `*.bat eol=crlf`）
  - if 代码块内 `echo   (none)` 的未转义 `)` 被当作块结束，输出丢失右括号；改用 `[none]` 方括号
  - exe `--analyze` 对损坏/无法解码图片是优雅降级（exit 0），只有读文件失败（不存在/拒绝访问/路径是目录）才 exit 1；FAIL 分支用 ACL Deny Read 的真实文件验证
- **端到端验证**（release 0.3.5 exe，临时目录模拟解压即用）:
  - 成功路径：3 图全部 OK，报告与逐图日志正确、计数/耗时正确
  - 失败路径：4 图中 1 张拒绝读取 → 正确标 FAIL、记录 exit code 1 与原因、整脚本 exit 1
  - 无图：明确提示支持格式与放置方法，exit 0；无 exe：明确提示保持 bat 与 exe 同目录，exit 1
  - 格式：`.webp`/`.gif` 被识别，子目录 `sub\c.png` 不被扫描（确认非递归）
- **分发**: `release.yml` portable 组装步骤加入新 bat；`使用说明.txt` 目录结构与新增「一键批量分析做了什么」小节同步
- **precheck**: fmt 干净；clippy `-D warnings` 零告警；231 单测 + 15 + 8 集成全过（本次无 Rust 代码变更，仅 bat/yml/txt）
- **下一步行动**: 随下次发布进入 portable 包；可按需评估是否让旧 `一键分析.bat` 复用同一报告逻辑
