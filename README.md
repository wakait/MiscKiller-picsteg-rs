# MiscKiller-picsteg-rs

[![CI](https://github.com/wakait/MiscKiller-picsteg-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/wakait/MiscKiller-picsteg-rs/actions/workflows/ci.yml)
[![Release](https://github.com/wakait/MiscKiller-picsteg-rs/actions/workflows/release.yml/badge.svg)](https://github.com/wakait/MiscKiller-picsteg-rs/actions/workflows/release.yml)

面向 CTF 图片隐写（Misc 方向）的一体化命令行工具，使用 Rust 编写，单文件、零运行时依赖、跨平台。

工具在经典 [zsteg](https://github.com/zed-0xff/zsteg) 的 PNG/BMP 最低有效位（LSB）检测能力之上，进一步集成了明文字符串扫描、元数据检查、文件雕刻、PNG 宽高爆破、加密载荷字典攻击等 CTF 高频考点，目标是用一条命令覆盖图片隐写题的常规排查流程。

> 说明：文中出现的 LSB、CRC、EXIF、AES、magic 等为业界通用技术名词或命令参数，保留英文以避免歧义；其余面向用户的说明均使用中文。

## 功能一览

| 能力 | 对标工具 | 说明 |
|---|---|---|
| LSB 隐写检测 | zsteg | 支持 PNG/BMP，多通道、多位深、多种像素顺序全组合扫描 |
| LSB 卡方攻击 | stegdetect | 对 LSB 位平面做 chi-square 统计检验，不依赖明文即可研判 LSB 隐写及嵌入比例 |
| 明文字符串扫描 | strings | 对整个文件原始字节扫描 ASCII 与 UTF-16LE 字符串并给出偏移 |
| 元数据检查 | exiftool | 解析 PNG 文本块，以及 JPEG 的 EXIF、XMP、Photoshop、COM 注释段 |
| 文件雕刻/分离 | foremost、binwalk | 内置 13 种文件签名，识别追加或嵌套的嵌入文件并可导出 |
| PNG 宽高爆破 | stegsolve | 基于 IHDR 的 CRC32 还原被篡改的真实宽高，并可写回修复 |
| PNG 结构审计 | pngcheck | 逐块重解析 PNG，校验签名/CRC32/块顺序/IHDR 合法性/IEND 后追加数据，回答容器是否被手工篡改或拼接 |
| 位平面可视化 | stegsolve | 把各通道 bit0-7 渲染为黑白 PNG，人工研判 LSB 平面是否出现结构化文字或异常规律 |
| 加密载荷爆破 | stegseek | 针对 OpenStego 载荷进行字典攻击（PBKDF2 + AES） |
| steghide 口令爆破/提取 | stegseek | magic 快速校验字典攻击（MD5+LCG）还原候选口令；并可用口令完整提取（Selector 置换 + AES-256-CBC + zlib） |
| JPEG JSteg 提取 | jsteg | 读取量化 DCT 交流系数的 LSB，确定性提取 JSteg 隐写载荷 |
| JPEG DCT 盲检测 | steghide/F5 分析 | 基于校准攻击的启发式评分，研判 F5/steghide 等对卡方免疫的算法 |
| wbStego 载荷提取/爆破 | wbStego4open | 逆向官方 Delphi 源码，确定性提取 BMP/PNG wbStego 帧，支持无加密、4.x 块加密口令解密、2.x/3.x legacy 帧解密与字典爆破、even 均匀散布帧逆散布（含加密 even） |
| F5 载荷提取/爆破 | F5 | 复刻 Java 参考实现的洗牌置换、矩阵编码与 shrinkage，按口令确定性提取 JPEG 载荷，并支持口令字典爆破 |
| stegpy 载荷提取 | stegpy | 复刻官方 0.2.0 的 `stegv3` 帧与 1/2/4 位交错 LSB，支持 PNG/BMP/JPEG/GIF/WebP/WAV 与 Fernet 口令解密 |
| OutGuess 载荷提取 | OutGuess 0.2 | 复刻官方 ARC4 迭代器与载体位集合，支持 JPEG/PNM、key、`-e` Golay 纠错与二进制载荷 |
| Camouflage 隐藏文件还原 | Camouflage | 解析 PNG IEND 之后的附加数据，内置官方密钥流，还原隐藏文件、文件名、版本与口令 |
| 一键综合分析 | 综合 | 按实战顺序串联上述检查，单命令输出完整结论 |
| 压缩数据识别 | zsteg | 自动识别 zlib 压缩流并尝试解压 |
| 专有格式识别 | zsteg | 识别 OpenStego、wbStego 等工具的特征头 |

## 安装

### 方式一：下载预编译二进制

前往 [发布页面](https://github.com/wakait/MiscKiller-picsteg-rs/releases)，根据操作系统下载对应文件：

- **Linux**：`misc_killer_picsteg_rs-linux-x86_64`
- **macOS（Apple Silicon 芯片）**：`misc_killer_picsteg_rs-macos-aarch64`
- **macOS（Intel 芯片）**：`misc_killer_picsteg_rs-macos-x86_64`
- **Windows**：`misc_killer_picsteg_rs-windows-x86_64.exe`

在 Linux 或 macOS 上，下载后需要添加可执行权限：

```bash
chmod +x misc_killer_picsteg_rs-*
```

### 方式二：从源码构建

需要先安装 Rust 工具链（推荐通过 [rustup](https://rustup.rs/) 安装）：

```bash
cargo build --release
# 构建产物位于 target/release/ 目录
./target/release/misc_killer_picsteg_rs --help
```

## 快速开始

### 一键综合分析（最常用）

对一张图片执行完整排查流水线，依次完成元数据、明文、文件雕刻、PNG 宽高、LSB 五项检查：

```bash
misc_killer_picsteg_rs --analyze 图片.png
```

### LSB 隐写检测

```bash
# 默认检查（自动选择最常见的扫描组合）
misc_killer_picsteg_rs 图片.png

# 尝试所有已知方法（耗时更长，覆盖更全）
misc_killer_picsteg_rs -a 图片.png

# 按指定参数提取载荷，重定向保存为文件
misc_killer_picsteg_rs -E "1b,rgb,lsb,xy" 图片.png > output.bin
```

### 明文字符串扫描

```bash
# 扫描整个文件中的可读字符串（默认最小长度 4）
misc_killer_picsteg_rs --strings-scan 图片.png

# 自定义最小长度为 8
misc_killer_picsteg_rs --strings-scan --strings-min 8 图片.png
```

### 元数据检查

```bash
misc_killer_picsteg_rs --meta 图片.jpg
```

### 文件雕刻与分离

```bash
# 仅报告发现的嵌入文件及其偏移、大小
misc_killer_picsteg_rs --carve 图片.png

# 同时将雕刻出的文件导出到指定目录
misc_killer_picsteg_rs --carve --carve-out-dir ./输出目录 图片.png
```

### PNG 宽高 CRC 爆破

当 PNG 被人为改小宽或高、导致画面显示不完整时使用：

```bash
# 爆破真实宽高并打印候选尺寸
misc_killer_picsteg_rs --ihdr-brute 被篡改.png

# 爆破后直接写回，生成修复后的图片
misc_killer_picsteg_rs --ihdr-brute --fix-ihdr-out 修复后.png 被篡改.png
```

### OpenStego 载荷字典爆破

准备一个每行一个候选密码的字典文件，然后执行：

```bash
misc_killer_picsteg_rs --crack --wordlist 字典.txt 加密图片.png

# 命中后将解密明文写入文件
misc_killer_picsteg_rs --crack --wordlist 字典.txt --crack-out 明文.bin 加密图片.png
```

### steghide JPEG/BMP 口令爆破与完整提取

针对用 `steghide embed` 嵌入的 JPEG 或 24-bit BMP（CTF 常见，可加密或未加密），工具提供两种能力：

**① 口令爆破（`--steghide-crack`）**：对标 stegseek 做 **magic 快速校验 + 严格提取复核**。用每个候选口令的 MD5 派生 PRNG seed，复现 steghide 在 DCT 系数上的采样路径，校验其中的 24-bit magic；命中后再执行 Selector、加密信息解析、解密（如有）、解压与可用校验和验证，避免 RNG 碰撞导致的假阳性。单候选通常只需 1 次 MD5 + 至多 72 次 LCG/查表，适合大字典。

> **未加密载体的固有限制**：steghide 的 Selector 与 magic 只依赖 MD5 折叠后的 32-bit seed。不同口令若折叠成同一 seed，会还原同一明文；有 CRC32 时工具只能报告“seed 等价候选”，无法证明字典中的原始口令唯一。若载体既未加密又未提供 CRC32，则候选仅通过结构解析，连 seed 等价性也无法证明。加密载体还会用完整 MD5 派生 AES 密钥，不受 32-bit seed 等价关系影响。

```bash
misc_killer_picsteg_rs --steghide-crack --wordlist 字典.txt 隐写.jpg
```

输出示例（加密载体命中候选口令）：

```text
[i] 可用非零 DCT 系数（numSamples）= 51386，magic 需采样 72 个
[+] 候选通过加密载荷完整提取复核！共尝试 100001 个密码
[+] steghide 候选口令： password="ctf123"（共尝试 100001 个候选）
[i] 已通过完整提取复核（Selector、加密信息、解压与可用校验和）；可用 --steghide-extract 再次写出明文。
```

**② 完整提取（`--steghide-extract`）**：拿到口令后，纯 Rust 复刻 steghide 的完整提取通路并还原嵌入文件——反 zigzag 重建自然序非零系数 → Selector 置换复现 bit 流 → 解析 EmbData 头部 → AES-256-CBC 解密（mcrypt 零填充，IV 前置于密文）→ zlib 解压 → mhash CRC32 校验 → 还原原始文件名与数据。

```bash
# 提取嵌入文件，默认按嵌入时的原始文件名写出，也可用 --crack-out 指定路径
misc_killer_picsteg_rs --steghide-extract --steghide-password ctf123 隐写.jpg --crack-out 明文.bin
```

输出示例：

```text
[+] steghide 提取成功： 原始文件名="msg250.txt" 大小=240 字节 压缩=true CRC32=通过
[i] 已写出嵌入文件： "明文.bin"
```

> **能力边界**：两种模式支持 **JPEG** 与 **24-bit 未压缩 BMP（BI_RGB）** 两类载体，按文件魔数自动分派；BMP 通路要求 BITMAPINFOHEADER（biSize=40）、24-bit 位深，拒绝 8-bit 等其他位深与压缩位图及负 biHeight。爆破模式只输出候选口令、不写出明文；magic 命中后会按载体条件自动复核：加密载体验证完整 AES 密钥，未加密但带 CRC32 的载体验证 CRC，二者可排除采样碰撞产生的 magic 假阳性；未加密且无 CRC32 的载体仅做结构解析，无法证明 seed 等价性或原口令唯一。未加密带 CRC 的载体只能确认 seed 等价候选；加密载体还会验证完整 AES 密钥。提取模式支持 steghide 默认的 rijndael-128（AES-256 密钥、128-bit 块）CBC 加密，以及可选的 zlib 压缩；CRC32 采用 mhash 变体（与 zlib CRC 不同，工具已对齐）。错误口令通常会在 magic 校验处快速失败；采样碰撞可能让错误口令通过 magic，因此必须经过后续完整提取复核，不能仅凭 magic 命中认定口令正确。CRC32 校验失败时拒绝写出并返回非零退出码。默认输出会拒绝嵌入文件名中的路径、设备名和控制字符，并通过同目录临时文件原子替换目标文件；临时文件碰撞会重试且不删除他人文件。无论默认输出还是显式 `--crack-out`，输出路径只要与输入文件相同（包括符号链接、硬链接等别名）都会拒绝写入。解压声明上限为 64 MiB。两者都不挂入 `--analyze`（依赖外部口令/字典，属主动操作）。

## LSB 卡方（chi-square）统计攻击

前述 LSB 检测依赖"提取后是否命中明文/文件特征"，若载荷加密或无明显特征则难以判断是否真有隐写。卡方攻击（Westfeld/Pfitzmann 经典方法）不依赖明文：LSB 顺序嵌入会把随机比特写进像素最低位，使像素值配对 POC（pairs of values，即 (0,1)(2,3)…(254,255)）内两值的频次趋于相等。工具统计 256 个像素值频次，计算卡方量与其上侧概率 p 值——p→1 表示 LSB 接近完全随机（疑似嵌入），p→0 表示自然图像。

为应对"只在图片前段嵌入、后段仍是原始数据"导致全图 p 被稀释的情况，工具还会沿扫描线把像素分块、增量累计直方图，得到 p 值随处理进度上升的曲线，并以曲线峰值与拐点估计嵌入比例。

```bash
# 默认分析 R/G/B 三通道，逐通道输出 p 值、卡方量、自由度与嵌入比例估计
misc_killer_picsteg_rs --chi-square 可疑.png

# 四通道全分析（alpha 恒定时自动跳过并标注）；自定义分块曲线粒度
misc_killer_picsteg_rs --chi-square --chi-channel all --chi-blocks 20 可疑.bmp

# -v 额外打印每通道的分块 p 值曲线（至多 10 个点）
misc_killer_picsteg_rs --chi-square -v 可疑.png
```

输出示例（含 LSB 嵌入的样本）：

```text
chi-square[R]: 疑似 LSB 嵌入 可疑度=100/100 p=1.0000
（chi2=150.915 df=126 嵌入比例估计=5.0%） ［启发式盲检测，非确定性结论，仅供研判］
chi-square[A]: 通道恒定或有效配对不足，跳过
```

结论分三档：p≥0.95 为"疑似 LSB 嵌入"（亮红）、0.5–0.95 为"部分嵌入可疑"（黄色）、<0.5 为"未见显著 LSB 均衡"（灰色）。

> **能力边界**：卡方攻击仅对**顺序、LSB 位平面替换**敏感。对随机/非顺序散布、非 LSB 位（如藏在 bit3）、调色板索引 BMP、极低比例嵌入、以及 F5/steghide 等 JPEG DCT 域算法无效；自然高纹理图也可能偶现高 p，须与 LSB 提取、文件雕刻等结果交叉验证。该功能仅支持 PNG/BMP，JPEG 请使用 `--jpeg-stego`。

## PNG 结构完整性审计（pngcheck 类）

从原始字节逐块重解析 PNG，按 RFC 2083 / ISO 15948 的核心规则检查容器结构，回答"文件是否被手工篡改/拼接"，与像素域 LSB 分析互补：

- **签名与边界**：8 字节 PNG 签名、块长度字段是否截断/越界；
- **CRC32**：每块的 CRC32 与重算值是否一致（复用 `pngcrack` 的查表实现）；
- **IHDR/IDAT/IEND 规则**：IHDR 必须首位且唯一、IEND 必须末位且唯一、IDAT 连续性、未知关键块（critical chunk）告警；
- **追加数据**：IEND 之后是否存在附加字节（文件拼接/隐藏容器的常见痕迹）。

问题分三级：`错误`（结构违规、CRC 失配、截断）、`警告`（IEND 后追加、IDAT 夹断等可疑情形）、`信息`。核心为零 IO 纯函数，截断/越界一律降级为 issue 而非 panic。

```bash
# 输出分级问题清单（无异常时仅报告解析块数）
misc_killer_picsteg_rs --png-audit 可疑.png
```

输出示例（IEND 后有追加数据）：

```text
[i] 共解析 3 个块，发现 1 个问题：
  [警告] offset=218      IEND: IEND 之后存在 874 字节追加数据（常见于文件拼接/隐藏容器）
汇总：错误 0 警告 1 信息 0
```

> **能力边界**：只校验 PNG **容器结构**，不检测像素域 LSB 隐写（那是卡方/位平面的职责），也不做 PLTE/tRNS/APNG 等深度语义校验与 zlib 流内部完整性检查。该功能也已并入 `--analyze` 流水线（位图第 7 步，仅 PNG 触发）。

## 位平面（bit plane）可视化导出

把 RGBA8 像素中指定通道的某一个二进制位（bit0=LSB … bit7=MSB）提取出来，渲染成黑白二值灰度 PNG：该位为 1 记白（255）、为 0 记黑（0）。自然图像的高位平面连续、接近原图轮廓，低位平面呈细碎随机噪点；若 LSB 平面出现结构化文字/图案或异常规律，往往提示像素域 LSB 隐写（stegsolve 同类人工研判）。

```bash
# 导出默认 R/G/B 三通道的全部 8 个位平面（24 张 PNG）到指定目录
misc_killer_picsteg_rs --bitplanes --bitplane-out planes 图片.png

# 只导出 B 通道的 bit0/bit1（通道复用 --chi-channel，位用 --bp-bits）
misc_killer_picsteg_rs --bitplanes --bitplane-out planes --chi-channel b --bp-bits 0,1 图片.png
```

文件命名 `{图片名}_{R|G|B|A}_bit{0..7}.png`，导出目录不存在会自动创建。

> **能力边界**：产出的是**辅助人工研判的可视化材料，不是确定性检测结论**；仅反映像素域位平面，对 JPEG DCT 域算法（F5/steghide/JSteg）、调色板索引隐写不适用，加密/压缩载荷可能只呈随机噪点。需结合 LSB 提取、卡方 p 值交叉验证。

## wbStego 载荷提取（BMP/PNG）

wbStego 是一款 Delphi 编写的经典隐写工具，把任意文件藏进 BMP（以及由 BMP 转换的 PNG）像素字节的最低位。本工具对照 wbStego4.3open 官方源码（`BMPReplace.pas`/`DataFile.pas`/`EncryptedDataFile.pas`、`MLKBBSGenerator.pas` 与内置 DCPCrypt 库）逐字节还原其编码，提供确定性提取，支持无加密帧、4.x 块加密帧，以及 2.x/3.x control-byte legacy 帧（Crypt/mix，口令解密）。

### 编码与帧格式

- **比特承载（24bpp BMP）**：载体像素区（imagedata，含 4 字节行填充、保持原始 bottom-up 顺序）的每个颜色字节承载 1 比特，取其 LSB；秘密字节按 `bit7 → bit0` 顺序写入，提取时按 MSB-first 打包。
- **wbStego4 帧**：`[3 字节小端 size][3 字节字段][size-3 字节载荷]`。3 字节字段在无加密时是原始文件扩展名/标记（如 `txt`、`ABC`、`foo`，无扩展名时用 `/`/`\` 填充）；帧末另有 3 字节内层 size。
- **PNG 差异**：wbStego4open 本身只写 BMP，PNG 样本是 BMP 转换产物。其调色板 BGR 通道（跳过 alpha）的 LSB 流与 BMP 蓝通道一致，呈反转帧布局，工具会自动识别并按行（6 字节块）还原载荷。
- **加密帧（4.x 块加密）**：字段为 `00 FF 01`，紧随 1 字节算法编号（1=Blowfish、2=Twofish、3=CAST128、4=Rijndael）。密钥为 `SHA-1(口令)` 20 字节；CAST128 取前 16 字节，Twofish/Rijndael 右侧补零到 24 字节（分别为 192-bit Twofish 与 AES-192），Blowfish 直接使用 20 字节。官方二进制以 DCPCrypt 的 `DCP1COMPAT` 兼容模式编译，无显式 IV 时链值初值为 `E(0xFF^block)`；整块走标准 CBC，尾部不足一块时按 DCPCrypt 特有的 `E(CV)` 异或处理。加密前官方必先预置 3 字节扩展名，故解密结果前 3 字节即原始扩展名标记。
- **even（均匀散布）帧**：对应官方「Distribute data evenly」选项，按 `spacing = avail/(inner+5)-1` 的浮点 Bresenham 间距在帧中插入随机字节。实证逆散布选择保留位置时**不读取随机填充内容**，只依赖 spacing/error 状态序列，且内层 3 字节长度前缀不参与状态机，因此**无加密 even 帧可确定性还原**（4 个真实样本逐字节验证）。加密 even（先 Crypt/mix 或 4.x 块加密再散布）逆散布后得到完整内层帧，工具会继续按对应加密通路解密，需提供 `--wbstego-password`。
- **2.x/3.x control-byte / mix 遗留帧**：`[size3][control][ext3][body]`，`size` 含 control 字节（如 size=23=1+3+19）。control byte 的 bit7 为 Crypt（BBS 密钥流 XOR，复刻 `MLKBBSGenerator.pas` 的 32 位有符号回绕语义）、bit6 为 Mix（按口令做矩阵转置逆混合）、bit0 与口令奇偶校验联动决定 transmit（嵌入口令的剥离）。解密顺序严格对照 `TEncryptedDataFile.Decrypt`：Crypt → Unmix → ExtractPassword，需要 `--wbstego-password`。

```bash
# 无加密帧：终端打印帧信息、明文预览，并把原始载荷输出到 stdout
misc_killer_picsteg_rs --wbstego-extract 隐写.bmp

# 直接把载荷写入文件
misc_killer_picsteg_rs --wbstego-extract --wbstego-out payload.bin 隐写.bmp

# 4.x 块加密帧：提供口令解密（错误口令会被扩展名标记校验拒绝）
misc_killer_picsteg_rs --wbstego-extract --wbstego-password 口令 --wbstego-out payload.bin 加密.bmp

# 4.x 块加密帧：不知道口令时用字典爆破
misc_killer_picsteg_rs --wbstego-crack --wordlist 字典.txt --wbstego-out payload.bin 加密.bmp

# 2.x/3.x control-byte legacy 帧（Crypt / mix）：提供口令解密
misc_killer_picsteg_rs --wbstego-extract --wbstego-password 1 --wbstego-out payload.bin 遗留.bmp

# 2.x/3.x legacy 帧：不知道口令时用字典爆破（自动识别帧类型，与 4.x 共用 --wbstego-crack）
misc_killer_picsteg_rs --wbstego-crack --wordlist 字典.txt --wbstego-out payload.bin 遗留.bmp

# even 均匀散布帧（无加密）：直接 --wbstego-extract 即可确定性逆散布还原
misc_killer_picsteg_rs --wbstego-extract 散布.bmp

# 加密 even 帧（先去 Crypt/mix 或 4.x 块加密、再散布）：逆散布后自动解密，需提供口令
misc_killer_picsteg_rs --wbstego-extract --wbstego-password 口令 加密散布.bmp
```

输出示例：

```text
[+] wbStego 帧：size=22 标记="txt" 载荷 19 字节
    明文预览: SuperSecretMessage
[i] 已将 19 字节载荷写入 payload.bin
```

> **能力边界**：加密帧目前支持 4.x 的 Blowfish/Twofish/CAST128/Rijndael 四种算法，需已知口令或使用 `--wbstego-crack` 字典爆破。该格式**没有校验和或认证码**：错误口令先由「解密结果前 3 字节必须是合法扩展名标记」排除约 97%，未排除者还会检查正文可打印比例与已知文件魔数（png/jpg/gif/bmp/zip/rar/pdf）——强命中要求魔数匹配或正文高度可打印，弱命中会明确标注"仍可能误判"，工具无法在数学上强证明口令唯一。`--wbstego-crack` 会自动识别帧类型：4.x 块加密帧走算法解密，2.x/3.x control-byte legacy 帧走 BBS/mix 判定（裸控制字节守卫可排除 `wbsteg_enc_pass_pass.bmp` 这类伪弱命中）。无加密 even 均匀散布帧可经 `--wbstego-extract` 确定性逆散布还原；加密 even（先加密再散布）逆散布后会继续走对应的 legacy/4.x 解密通路，需提供口令，缺少口令时明确提示。2.x/3.x legacy 帧的 mix 路径已用真实样本逐字节验证；Crypt 路径按官方 `MLKBBSGenerator` 的 32 位有符号语义复刻，但对更早版本生成的样本不保证兼容——例如仓库样本 `wbsteg_enc_pass_pass.bmp` 反推可知其密钥流尾部存在长程常量，任何 BBS 变体都不可能产生，故该样本并非由 4.3open 的 MLKBBS 生成；工具对它会照实给出帧结构与正文解析结果，但不伪造明文断言。

## Camouflage 隐藏文件还原

Camouflage 是一款把文件"伪装"进图片尾部的小工具：它在 PNG 的 `IEND` 块之后追加一段数据，其中保存隐藏文件的密文、原始文件名、版本与可选口令，并用一个固定的内置密钥流做循环 XOR。本工具无需口令即可解析结构并还原隐藏文件。

- **附加数据定位**：文件尾部倒数第 281 字节起 4 字节小端给出附加数据起点 `start`，倒数第 285 字节起 4 字节小端给出隐藏文件密文长度。
- **密文还原**：密文从附加数据偏移 30 开始，与内置密钥流按 `key[i % 周期]` 循环 XOR；密钥流严格以 1,000,004 字节为周期，仓库内置一个完整周期（`src/camouflage_key.bin`）。
- **文本字段**：版本（定长 20）、口令（定长 255）、文件名（定长 255）分别位于附加数据的固定负偏移处；每个字段先按 `0x20` 截断，再对前缀从密钥流起点做 XOR，最后去掉末尾填充。
- **头部签名**：兼容 `00 00 b8 ed cd 01` 及 `?? ?? d9 01`/`?? ?? c3 01` 变体。

```bash
# 检测并还原隐藏文件（终端打印版本、口令、文件名与正文预览）
misc_killer_picsteg_rs --camouflage 伪装.png

# 将还原出的隐藏文件写入指定路径
misc_killer_picsteg_rs --camouflage --camouflage-out 隐藏文件.bin 伪装.png
```

输出示例：

```text
[+] Camouflage 载荷：版本=v1.2.1 口令=（无） 文件名="secret.txt" 大小=19 字节
    明文预览: SuperSecretMessage
[i] 已将 19 字节隐藏文件写入 隐藏文件.bin
```

> **能力边界**：Camouflage 的附加数据结构与密钥流均来自官方实现且为静态密钥，因此还原是确定性的；若 `IEND` 之后的数据被截断、重排或二次编辑，定位字段会失配，工具会明确提示"未发现 Camouflage 附加数据"。内置口令字段仅作展示，还原隐藏文件本身不依赖它。

## F5 隐写提取（JPEG）

F5 是 JPEG DCT 域的经典隐写算法：先按口令对量化 AC 系数做伪随机洗牌，再用矩阵编码每 `2^k-1` 个系数承载 `k` 比特，嵌入时把系数绝对值减 1（shrinkage），从而在保持一阶统计的同时对抗卡方攻击。本工具复刻 Java 参考实现（matthewgao/F5），提供确定性提取。

- **系数遍历**：按 MCU 交错顺序（MCU 行 → 列 → 分量 → V×H 块）取系数，块内按 zigzag；跳过每块 DC 与值为 0 的系数。
- **口令与置换**：以口令派生 Java `sun.security.provider.SecureRandom`（SHA-1 状态机）并做 Fisher-Yates 洗牌；未提供口令时沿用参考实现默认值 `abc123`。
- **头部解码**：32 比特 LSB-first 读取长度字，`k=(len>>24)%32`、载荷长度为低 23 位，再用同一 PRNG 随后的 4 字节异或去掉伪随机填充；Java `byte` 的有符号语义已按 `i8` 复刻。

```bash
# 使用默认口令 abc123 提取
misc_killer_picsteg_rs --f5 隐写.jpg

# 指定口令并写出载荷
misc_killer_picsteg_rs --f5 --f5-password ctf123 --f5-out payload.bin 隐写.jpg

# 不知道口令时用字典爆破（命中后可用 --f5-out 写出载荷）
misc_killer_picsteg_rs --f5-crack --wordlist 字典.txt --f5-out payload.bin 隐写.jpg
```

输出示例（字典爆破）：

```text
[+] F5 候选口令：password="ctf123"（k=7，消费系数=5493，共尝试 5 个候选）
    载荷 37 字节，明文预览: F5_SECRET_PAYLOAD_2026_CTF_FLAG_DATA
[i] 已将 37 字节载荷写入 payload.bin
```

> **能力边界**：F5 提取是确定性的，但需要正确口令；口令错误时头部长度字段通常直接越界，工具会报"系数耗尽/长度异常"。`--f5-crack` 据此对字典逐候选尝试——错误口令的提取错误被吞掉继续，结构上通过头部强校验后再做一次可打印复核以防碰撞，全部失败则报告未命中（退出码 0）。该判定依赖文本类载荷的可打印性，纯二进制载荷的爆破可能漏报。若需先研判是否存在 DCT 域隐写，可配合 `--jpeg-stego` 盲检测。

## stegpy 载荷提取（PNG/BMP/JPEG/GIF/WebP/WAV）

stegpy（7thSamurai/stegpy）是一款基于 LSB 与 JPEG DCT 的隐写工具。本工具对照其官方 0.2.0 源码逐字节复刻，支持明文与口令加密两类载荷：

- **明文帧**：`stegv3`（6B）+ 4B 大端 payload 长度 + 1B 文件名字节数 + 文件名（UTF-8，可空）+ payload。
- **像素通路（PNG/BMP）**：官方把图像按 `PIL.convert("RGB")` 展平，每个宿主字节低 `bits` 位承载数据（1/2/4，默认 2）；首字节 bit4/bit5 记录位深，工具自动识别。消息按 `host[i::divisor]` 交错写入，提取时按同一规则逆推。
- **JPEG 通路**：读取 Y/Cb/Cr 量化 DCT 块，按「分量 → 块行 → 块列 → 块内 zigzag 1..63」遍历交流系数；首个交流系数记录位深，其余系数低 `bits` 位承载消息。
- **GIF 通路**：官方把每帧解码为调色板索引（而非 RGB），按「帧 → 行 → 列」展平后走同一套 LSB 规则，并在读取前把重复颜色的索引归一化到首次出现位置；工具复刻索引解码、帧合成与调色板去重。
- **WebP 通路**：官方按 `Image.open(...).convert("RGB")` 展平，语义与 PNG 像素通路一致；工具用纯 Rust 解码器还原 RGB。
- **WAV 通路**：官方固定把文件前 10000 字节当作头部，其余字节为承载区，按像素通路同一规则嵌入；工具跳过前 10000 字节后逆推。
- **加密载荷**：`salt(16B) + Fernet token`。密钥由 PBKDF2-HMAC-SHA256(口令, salt, 100000 次) 派生 32 字节；Fernet 前半为 HMAC-SHA256 签名键、后半为 AES-128-CBC 密钥。

```bash
# 明文载荷（自动识别位深）
misc_killer_picsteg_rs --stegpy 隐写.png

# 加密载荷：提供口令
misc_killer_picsteg_rs --stegpy --stegpy-password ctf123 --stegpy-out payload.bin 隐写.jpg

# GIF / WebP / WAV 同样按魔数自动分派
misc_killer_picsteg_rs --stegpy 隐写.gif
misc_killer_picsteg_rs --stegpy 隐写.webp
misc_killer_picsteg_rs --stegpy 隐写.wav
```

输出示例：

```text
[+] stegpy 载荷：位深=2 bit/字节 状态=已解密 文件名="（无文件名）" 大小=30 字节
    明文预览: STEGPY_ENCRYPTED_PAYLOAD_2026
[i] 已将 30 字节载荷写入 payload.bin
```

> **能力边界**：支持 PNG/BMP 像素通路、JPEG DCT 通路、GIF 索引通路、WebP 像素通路与 WAV 音频通路。GIF 若使用逐帧局部调色板，官方会转 RGB 后走 PIL 中位切分量化，该路径依赖 Pillow 内部实现、本工具不复制，会明确报错而非给出错误结果；官方保存的 WebP 为无损格式（有损 WebP 会破坏低比特，无法提取属预期）。WAV 严格按官方约定跳过前 10000 字节，短于该长度的文件无承载区。加密载荷必须提供正确口令，错误口令会被 Fernet 的 HMAC 拒绝。调色板/灰度图依赖解码器展开为 RGB，与 PIL 的极端模式可能存在差异。**OpenPuff 暂不支持**：其隐写编码层闭源，公开资料仅含加密/置乱库（libObfuscate）与载体格式列表，缺少可验证的提取规范与样本口令，本工具不提供无法验证的"猜测式"支持。

## OutGuess 载荷提取（JPEG/PNM）

OutGuess 0.2（Niels Provos）是经典的 JPEG DCT / PNM 隐写工具。本工具对照官方 `outguess-0.2` 源码复刻其提取链路：

- **JPEG 载体位集合**：按 libjpeg 的 MCU 顺序（MCU 行 → MCU 列 → 扫描分量 → 块行/块列）遍历每个 8×8 块的自然序系数 `k=0..63`，跳过值为 `0` 与 `+1` 的系数，其余取奇偶位（`coef & 1`）。
- **PNM 载体位集合**：官方 `bitmap_from_pnm` 直接把 `x*y*depth` 个图像字节的最低比特依次作为载体位（行优先；PPM 每像素 R,G,B），支持 P2/P3/P5/P6。
- **迭代器**：`ARC4(MD5("Seeding" || key))` 决定初始位置与跳过步长；头部 4 字节读完后用其中的 16-bit seed 重新加盐，并按剩余载荷长度自适应调整步长。
- **加密/头部**：头部与载荷分别用 `ARC4(MD5("Encryption" || key))` 异或；头部为 `seed u16 LE + 编码后载荷长度 u16 LE`。
- **ECC**：官方 `-e` 使用 (23,12,7) Golay 码，每 12 bit 数据编码为 23 bit、可纠正 3 bit 错误；提取时必须加 `--outguess-ecc`。
- **第二数据集**：官方 `-K/-D` 会在同一载体再嵌入一份数据，并通常用 `-E` Golay 码容忍与第一份数据的锁定位冲突。本工具用 `--outguess-second-key` + `--outguess-second-ecc` 提取第二数据集；`--outguess-derive N` 复刻官方 `-x` 的 key 派生顺序（`key`、`key1` … `keyN`）。只给第二 key 时只提取第二份；同时给 `--outguess-password` 时两份都提取。

```bash
# 带 key 的 JPEG 样本
misc_killer_picsteg_rs --outguess --outguess-password ctfkey 隐写.jpg

# 官方默认 key（嵌入时未使用 -k）
misc_killer_picsteg_rs --outguess 隐写.ppm

# -e Golay 纠错样本，并将二进制载荷写出
misc_killer_picsteg_rs --outguess --outguess-password ctfkey --outguess-ecc --outguess-out payload.bin 隐写.jpg

# 只提取第二数据集（官方 -K secondkey -E）
misc_killer_picsteg_rs --outguess --outguess-second-key secondkey --outguess-second-ecc 双数据集.jpg

# 一次提取两份：主数据集写入 first.bin，第二数据集写入 second.bin
misc_killer_picsteg_rs --outguess --outguess-password ctfkey --outguess-second-key secondkey \
  --outguess-second-ecc --outguess-out first.bin --outguess-second-out second.bin 双数据集.jpg

# 第二 key 使用官方 -x 派生（依次尝试 secondkey、secondkey1 … secondkey5）
misc_killer_picsteg_rs --outguess --outguess-second-key secondkey --outguess-derive 5 --outguess-second-ecc 双数据集.jpg
```

输出示例：

```text
[+] OutGuess 载荷：大小=29 字节 ECC=否
    明文预览: OUTGUESS_SECRET_PAYLOAD_2026
```

### 第二数据集提取示例

官方用 `-K/-D` 嵌入第二份数据，通常同时加 `-E` 让 Golay 码容忍与第一份数据的锁定位冲突：

```bash
outguess -k ctfkey -d first.txt -K secondkey -D second.txt -E cover.jpg two.jpg
```

**① 只知道第二 key**：只给 `--outguess-second-key`，`--outguess-second-ecc` 对应官方 `-E`：

```bash
misc_killer_picsteg_rs --outguess --outguess-second-key secondkey \
  --outguess-second-ecc --outguess-second-out second.bin 双数据集.jpg
```

```text
[+] OutGuess 第二数据集：大小=29 字节 ECC=是
    明文预览: OUTGUESS_SECOND_DATASET_2026
[i] 已将 29 字节载荷写入 second.bin
```

**② 两份 key 都知道**：同时给出 `--outguess-password` 与 `--outguess-second-key`，用两个输出参数分别落盘：

```bash
misc_killer_picsteg_rs --outguess --outguess-password ctfkey \
  --outguess-second-key secondkey --outguess-second-ecc \
  --outguess-out first.bin --outguess-second-out second.bin 双数据集.jpg
```

```text
[+] OutGuess 主数据集：大小=29 字节 ECC=否
    明文预览: OUTGUESS_SECRET_PAYLOAD_2026
[i] 已将 29 字节载荷写入 first.bin
[+] OutGuess 第二数据集：大小=29 字节 ECC=是
    明文预览: OUTGUESS_SECOND_DATASET_2026
[i] 已将 29 字节载荷写入 second.bin
```

**③ 第二 key 使用官方 `-x` 派生**：`--outguess-derive N` 依次尝试 `key`、`key1` … `keyN`，命中后打印实际使用的 key：

```bash
misc_killer_picsteg_rs --outguess --outguess-second-key secondkey \
  --outguess-derive 1 --outguess-second-ecc \
  --outguess-second-out second.bin 双数据集-派生.jpg
```

```text
[i] 第二数据集命中派生 key："secondkey1"
[+] OutGuess 第二数据集：大小=29 字节 ECC=是
    明文预览: OUTGUESS_SECOND_DATASET_2026
[i] 已将 29 字节载荷写入 second.bin
```

**④ PNM 双数据集**：用法相同；官方生成 PNM 样本时必须加 `-F-` 关闭 foil（否则官方 0.2 会空指针崩溃）：

```bash
outguess -F- -k ctfkey -d first.txt -K secondkey -D second.txt -E cover.ppm two.ppm
misc_killer_picsteg_rs --outguess --outguess-second-key secondkey \
  --outguess-second-ecc --outguess-second-out second.bin two.ppm
```

> 说明：双数据集模式下若未指定输出路径，工具只显示预览，避免两份二进制拼接到 stdout；只提取第二数据集时可省略 `--outguess-second-out`，载荷会写到 stdout，也可用 `--outguess-out` 作为输出路径简写。第一份用 `-e`、第二份用 `-E` 时，分别加 `--outguess-ecc` 与 `--outguess-second-ecc`。

> **能力边界**：JPEG 必须是 baseline/extended sequential 的**单扫描** JPEG（OutGuess 的 patched libjpeg 只在该路径回调）；渐进式、算术编码或多扫描 JPEG 会明确报错。PNM 支持 P2/P3/P5/P6，但官方 OutGuess 仅按 `.ppm` 扩展名识别该处理器，PGM 内容需使用 `.ppm` 文件名；官方 0.2 的 PNM 嵌入在默认 foil 模式下会因空函数指针崩溃，生成样本需加 `-F-` 关闭 foil。第二数据集通常依赖 `-E` Golay 纠错容忍锁定位冲突，未使用 ECC 的第二数据集可能无法嵌入或提取；`--outguess-derive` 与官方 `-x` 一样按候选顺序返回首个通过结构校验的结果，OutGuess 无校验和，非 ECC 场景下的误命中无法完全排除。单独提取第二数据集时也可以直接把它当作主 key：`--outguess-password secondkey --outguess-ecc`（官方检索本身与数据集序号无关）。OutGuess 载荷本身没有魔数或校验和：错误 key 通常因头部长度越界报错，但也可能解出随机字节，需结合题目上下文研判；`-e` 样本未加 `--outguess-ecc` 时同样可能报错或输出乱码。另需注意：OutGuess 0.2 在最后一个字节可能把迭代器走到可用位末尾之外，官方实现会读取未初始化堆内存（行为未定义）；本工具以 0 补齐，末字节可能与官方 GUI 输出不一致。该功能不挂入 `--analyze`（依赖外部 key，属主动操作）。

## JPEG DCT 域隐写分析

PNG/BMP 的隐写通常改像素最低位，而 JPEG 的信息承载单位是 8×8 块经过离散余弦变换（DCT）并量化后的系数。本工具提供两类互补的 JPEG 分析能力：**JSteg 确定性提取**与 **F5/steghide 启发式盲检测**，均仅支持 JPEG 输入（按 `FF D8 FF` 魔数校验）。

### JSteg（DCT 域 LSB）提取

JSteg 是最经典的 JPEG 隐写：把秘密比特替换进量化后 DCT **交流（AC）系数**的最低位。工具直接读取量化 DCT 系数（跳过 IDCT 与色彩转换），按标准规则对称提取——跳过每块直流（DC）系数、跳过值为 `0/1/-1` 的 AC 系数，对其余系数取绝对值的最低位，再按「分量 → 块 → 块内 zigzag 索引」顺序、MSB-first 打包成字节。

```bash
# 检测并在终端打印可打印明文预览
misc_killer_picsteg_rs --jsteg 隐写.jpg

# 将提取的原始字节（或长度前缀解析出的明文）写入文件
misc_killer_picsteg_rs --jsteg --jsteg-out payload.bin 隐写.jpg
```

输出示例：

```text
jsteg: 可用 AC 系数=29413 提取比特=29413 打包字节=3676 text: "JSTEG_SECRET_FLAG_2026_CTF_PAYLOAD_OK\t"
```

### F5 / steghide 盲检测（校准攻击）

F5（系数减 1 + 矩阵编码）与 steghide（图论交换保持一阶直方图）都会刻意维持一阶统计，对传统 LSB/卡方（chi-square）检验免疫，无法确定性识别。学术界主流应对是**校准攻击**（Fridrich/Pevný 方法）：把待测 JPEG 解码后裁掉边缘 4 个像素，再用**原图同一张量化表**重压缩，迫使 8×8 网格错位而量化矩阵不变，得到一张近似原始载体的参考图，然后比较两者的 DCT 统计差异。

工具在无训练分类器的前提下，对亮度 AC 系数计算五个维度并做「显著性门控」评分（0–100）：

| 维度 | 含义 | 主要指示 |
|---|---|---|
| 零系数占比偏移 | 待测与校准图零 AC 占比之差 | F5 的系数收缩（zero shrinkage） |
| 一阶直方图 L1 散度 | 系数值分布差异 | 整体统计扰动 |
| 块间共现 L1 散度 | 相邻块同位置系数对的联合分布差异（Fridrich 公式 8） | 块间依赖破坏，对 steghide 敏感 |
| 块间变化相对偏离 | 相邻块同位置系数差的均值变化（公式 5） | 块间依赖破坏 |
| 块效应 B1 相对偏离 | 8 像素块边界的不连续度变化（公式 6） | 重压缩/嵌入痕迹 |

每一维只有越过经验阈值才计分，亚阈值的校准噪声一律记 0，避免多个微小偏差累加成假阳性；综合分映射为「未发现明显异常 / 低度 / 中度 / 高度可疑」，并给出 F5、steghide 或不确定的启发式归因。

```bash
# 终端输出结论、归因、可疑度与关键指标
misc_killer_picsteg_rs --jpeg-stego 可疑.jpg

# 将含全部五维指标的完整文本报告写文件留档
misc_killer_picsteg_rs --jpeg-stego --stego-out 报告.txt 可疑.jpg
```

F5 样本输出示例：

```text
jpeg-dct: 结论=高度可疑 归因=F5 可疑度=99/100
（零占比 0.540 vs 校准 0.492，一阶散度 0.115，块间共现散度 0.164，校准成功） ［启发式盲检测，非确定性结论，仅供研判］
```

干净 JPEG 输出示例：

```text
jpeg-dct: 结论=未发现明显异常 归因=不确定 可疑度=0/100
（零占比 0.219 vs 校准 0.224，一阶散度 0.027，块间共现散度 0.024，校准成功） ［启发式盲检测，非确定性结论，仅供研判］
```

> **能力边界（务必知悉）**：盲检测输出的是**可疑度而非确定结论**，不提取明文、不保证归因准确，阈值为经验值，存在假阳/假阴。特别是高纹理图上的低嵌入率 steghide，其图论交换只改动极少量系数且不增加零，单图启发式在无训练富模型（SRM + SVM/CNN）分类器时可能无法与干净图区分——这是学界公认难点。`--analyze` 流水线在识别到 JPEG 时会自动在 `[6/6]` 步骤同时运行 JSteg 提取与盲检测。

## 命令参数说明

### 基础检测参数（兼容 zsteg 用法）

| 参数 | 作用 |
|---|---|
| `-a, --all` | 尝试所有已知的扫描方法 |
| `-E, --extract <参数>` | 按指定参数提取载荷，如 `1b,rgb,lsb`；也支持 `imagedata`、`chunk:N` |
| `-o, --order <顺序>` | 像素遍历顺序，如 `xy`、`yx`、`bY` 等 |
| `-c, --channels <通道>` | 通道组合，如 `r`、`rgb`、`bgr` |
| `-b, --bits <位深>` | 使用的位数，如 `1`、`1,3,5`、区间 `1-8` 或掩码 `0x88` |
| `--lsb` / `--msb` | 最低位优先 / 最高位优先 |
| `-P, --prime` | 仅分析质数位置的字节或像素 |
| `--shift <N>` | 在结果前补 N 个零比特 |
| `--invert` | 对每个字节异或 `0xFF` |
| `-l, --limit <N>` | 限制检查的字节数，`0` 表示不限制 |
| `-v, --verbose` | 输出更详细的信息，可重复使用提升详细度 |
| `-q, --quiet` | 抑制警告信息，可重复使用 |

### 本工具扩展参数

| 参数 | 作用 |
|---|---|
| `--analyze` | 一键执行完整分析流水线 |
| `--strings-scan` | 全文件明文字符串扫描 |
| `--strings-min <N>` | 字符串扫描的最小长度，默认 4 |
| `--meta` | 仅输出图片元数据 |
| `--carve` | 启用文件雕刻 |
| `--carve-out-dir <目录>` | 雕刻文件的导出目录 |
| `--ihdr-brute` | 启用 PNG 宽高 CRC 爆破 |
| `--ihdr-max <N>` | 宽高爆破的候选上限，默认 65535 |
| `--fix-ihdr-out <路径>` | 将修复后的 PNG 写入该路径 |
| `--crack` | 启用 OpenStego 字典爆破 |
| `--steghide-crack` | 启用 steghide 口令字典爆破（magic 快速校验 + 完整提取复核，输出候选口令，支持 JPEG/24-bit BMP） |
| `--steghide-extract` | 用已知口令完整提取 steghide 嵌入文件（Selector+AES+zlib，支持 JPEG/24-bit BMP） |
| `--steghide-password <口令>` | steghide 完整提取所用口令（配合 `--steghide-extract`） |
| `--wordlist <文件>` | 爆破所用字典文件（配合 `--crack` / `--steghide-crack`） |
| `--crack-out <路径>` | 明文输出路径（OpenStego 解密明文，或 steghide 提取的嵌入文件） |
| `--jsteg` | 启用 JPEG JSteg（DCT 域 LSB）检测与载荷提取 |
| `--jsteg-out <路径>` | 将 JSteg 提取的原始字节写入该路径 |
| `--wbstego-extract` | 启用 wbStego 载荷提取（BMP/PNG；无加密帧直读，含 even 逆散布；4.x 块加密与 2.x/3.x legacy 帧需配合 `--wbstego-password`） |
| `--wbstego-crack` | 启用 wbStego 口令字典爆破（配合 `--wordlist`；自动识别 4.x 块加密帧与 2.x/3.x legacy 帧，启发式判定并标注强弱命中） |
| `--wbstego-password <口令>` | wbStego 解密口令（4.x：Blowfish/Twofish/CAST128/Rijndael；2.x/3.x：BBS 密钥流与 mix 混合） |
| `--wbstego-out <路径>` | 将 wbStego 提取/爆破出的载荷正文写入该路径；缺省时打印到 stdout |
| `--camouflage` | 启用 Camouflage 附加数据检测与隐藏文件还原（仅 PNG，无需口令） |
| `--camouflage-out <路径>` | 将 Camouflage 还原出的隐藏文件写入该路径；缺省时打印到 stdout |
| `--f5` | 启用 F5 JPEG 隐写确定性提取（矩阵编码 + shrinkage，仅 JPEG） |
| `--f5-crack` | 启用 F5 口令字典爆破（配合 `--wordlist`，仅 JPEG；命中后可用 `--f5-out` 写出） |
| `--f5-password <口令>` | F5 提取口令，缺省为参考实现默认值 `abc123` |
| `--f5-out <路径>` | 将 F5 提取/爆破出的载荷写入该路径；缺省时打印到 stdout |
| `--stegpy` | 启用 stegpy 载荷提取（PNG/BMP 像素、JPEG DCT、GIF 索引、WebP、WAV，自动识别 1/2/4 位） |
| `--stegpy-password <口令>` | stegpy 加密载荷解密口令（配合 `--stegpy`） |
| `--stegpy-out <路径>` | 将 stegpy 提取的隐藏文件写入该路径；缺省时打印到 stdout |
| `--outguess` | 启用 OutGuess 0.2 JPEG/PNM 载荷提取（可选 key，支持 `-e` Golay 纠错） |
| `--outguess-password <key>` | OutGuess 提取 key，缺省为官方默认值 `Default key` |
| `--outguess-ecc` | 按 `-e` Golay 纠错模式解码（样本用 `outguess -e` 生成时必须指定） |
| `--outguess-out <路径>` | 将 OutGuess 主数据集载荷写入该路径；缺省时打印到 stdout |
| `--outguess-second-key <key>` | 第二数据集 key（官方 `-K`）；只给该 key 时仅提取第二数据集 |
| `--outguess-second-ecc` | 第二数据集按 `-E` Golay 纠错模式解码（第二数据集通常必须使用） |
| `--outguess-derive <N>` | 第二数据集 key 派生次数（官方 `-x`：依次尝试 key、key1..keyN，上限 4096） |
| `--outguess-second-out <路径>` | 将第二数据集载荷写入该路径（配合 `--outguess-second-key`） |
| `--jpeg-stego` | 启用 JPEG DCT 域 F5/steghide 启发式盲检测 |
| `--stego-out <路径>` | 将盲检测完整文本报告写入该路径 |
| `--chi-square` | 启用 PNG/BMP 的 LSB 卡方（chi-square）统计攻击 |
| `--chi-channel <通道>` | 卡方分析通道，r/g/b/a 组合或 all，默认 rgb |
| `--chi-blocks <N>` | 卡方分块曲线的块数，默认 20 |
| `--bitplanes` | 启用位平面可视化导出（仅 PNG/BMP，需配合 `--bitplane-out`） |
| `--bitplane-out <目录>` | 位平面 PNG 导出目录，不存在会自动创建 |
| `--bp-bits <规格>` | 要导出的位平面：all、单个 0-7 或逗号列表，默认 all；通道复用 `--chi-channel` |
| `--png-audit` | 启用 PNG 结构完整性审计（CRC/块顺序/IHDR/IEND 后追加，仅 PNG） |

## 支持的图片格式

- **PNG**：完整支持 LSB 分析、LSB 卡方攻击、位平面可视化、PNG 结构完整性审计、文本块元数据、IHDR 爆破、文件雕刻、Camouflage 隐藏文件还原、stegpy 载荷提取，以及 wbStego 载荷提取（含 4.x 块加密与 2.x/3.x legacy 解密）
- **BMP**：完整支持 LSB 分析、LSB 卡方攻击、位平面可视化、stegpy 载荷提取，以及 wbStego 载荷提取（含 4.x 块加密、2.x/3.x legacy 解密/爆破与 even 逆散布）
- **JPEG/JPG**：支持元数据段扫描（EXIF/XMP/COM 等）、JSteg（DCT 域 LSB）载荷提取、F5 确定性提取与口令字典爆破、stegpy 载荷提取（含加密）、OutGuess 0.2 载荷提取（key/ECC）、steghide 口令字典爆破与完整嵌入文件提取，以及基于校准攻击的 F5/steghide 启发式盲检测
- **PNM（P2/P3/P5/P6）**：支持 OutGuess 0.2 载荷提取（key/ECC；官方仅按 `.ppm` 扩展名识别该处理器）
- **GIF**：支持 stegpy 载荷提取（调色板索引通路，含多帧跨帧载荷；逐帧局部调色板载体不支持）
- **WebP**：支持 stegpy 载荷提取（无损 WebP 的 RGB 像素通路）
- **WAV**：支持 stegpy 载荷提取（音频通路，按官方约定跳过前 10000 字节头部）

## 工作原理简述

- **LSB 检测**：逐像素读取指定颜色通道的最低若干位，按选定顺序重新拼回字节流，再判断其中是否包含文本、压缩数据或已知文件特征。
- **LSB 卡方攻击**：统计 256 个像素值频次，对 (0,1)(2,3)… 等像素值配对计算卡方量与上侧 p 值；LSB 随机嵌入会使对内频次趋同、p 值趋近 1。再沿扫描线分块累计直方图，用曲线峰值与拐点研判部分嵌入及大致比例。
- **宽高爆破**：PNG 的 IHDR 块自带 CRC32 校验。篡改宽高会使校验失配，工具遍历候选宽高并重算 CRC，找到与文件内校验值一致的组合即为真实尺寸。
- **文件雕刻**：依据各类文件的固定起始魔数（及部分格式的结束标记）在原始字节中定位嵌入文件，不依赖文件扩展名。
- **字典爆破**：OpenStego 使用固定盐值与低迭代次数的 PBKDF2 派生密钥，再以 AES-CBC 加密。工具逐个尝试字典中的密码，通过填充合法性与解压结果判断是否命中。
- **steghide 口令爆破**：对每个候选口令计算 MD5，把 16 字节摘要按 4 个小端 u32 异或折叠为 PRNG seed；再用 32 位 LCG（A=1367208549，C=1，模 2³²）复现 steghide 在非零 DCT 系数（含 DC，仅跳过零系数）上的采样路径，每 3 个采样聚成 1 bit，与嵌在系数里的 24-bit magic 逐位比对。magic 命中后再以完整提取通路复核，过滤采样碰撞造成的假阳性；未加密载体只依赖折叠 seed，有 CRC32 时输出会明确标注 seed 等价候选，无 CRC32 时只能标注结构解析候选，二者都不能声称原口令唯一。无需为每个候选单独写出明文。
- **steghide 完整提取**：libjpeg-turbo-rs 输出的是 zigzag 序系数块，先按标准 zigzag 表映射回 steghide/libjpeg 使用的自然序，再构建非零系数嵌入值数组（`|系数| % 2`）。用口令 seed 经 Selector（LCG 驱动的增量置换，带碰撞处理）把采样位置还原为 bit 流，按 EmbData 状态机读出 magic/版本/加密信息/明文长度。加密样本的密钥为 `MD5(口令) ‖ MD5(口令‖MD5(口令))` 共 32 字节（AES-256），密文前置 16 字节随机 IV、mcrypt 零填充，CBC 解密后按标志位做 zlib 解压，再读 mhash 变体 CRC32（非反射，poly=0x04C11DB7，init/xorout=0xFFFFFFFF）、原始文件名与数据；提取结果已与官方 stegseek 逐字节对齐。
- **steghide BMP 通路差异**：24-bit BMP 不用 DCT 系数，而是直接解析原始像素。每个像素按 B,G,R 文件字节序读取并计算嵌入值 `(((r ^ g) & 1) << 1) | ((r ^ b) & 1)`（模数 4，每值携带 2 bit），每 2 个采样聚成一个嵌入符号（JPEG 为每 3 个采样、模数 2、每值 1 bit）；`numSamples = width × height`，逐像素无跳过，行按 4 字节对齐填充、自底向上排列。Selector、EmbData 状态机、AES/zlib/CRC 等后续链路与 JPEG 完全共用。
- **JSteg 提取**：直接读取量化后的 DCT 系数，跳过 DC 与 `0/1/-1` 的 AC 系数，对其余系数取绝对值最低位，按分量、块、zigzag 顺序还原比特流并打包为字节。
- **F5 提取**：按口令派生 Java SecureRandom 做 Fisher-Yates 洗牌，以 MCU 交错顺序遍历非零 AC 系数，跳过 DC 与 0 值；先用 32 比特头读出矩阵参数 k 与载荷长度并去除伪随机填充，再按每 `2^k-1` 个系数解出 k 比特，完成矩阵解码。
- **F5 字典爆破**：逐候选口令复用 F5 提取；错误口令会使头部长度越界或 k 非法而报错，这些候选被跳过，结构通过后再做载荷可打印复核，命中即返回并记录尝试次数。
- **even 逆散布**：读内层长度 `inner` 与载体容量 `avail`，算 `spacing=avail/(inner+5)-1`；内层 3 字节长度前缀原样保留，对其余字节用 `error` 浮点累加（`error<1` 保留并加 spacing，否则减 1 跳过填充），全程不依赖随机填充内容即可还原原始帧。
- **stegpy 提取**：PNG/BMP 按 RGB 展平后从首字节 bit4/bit5 读位深，按 `host[i::divisor]` 交错规则逆推消息；JPEG 读取 Y/Cb/Cr 量化 DCT 块，遍历 AC 系数（首系数存位深）；GIF 按调色板索引逐帧解码并复刻透明/处置合成，再把重复颜色索引归一化；WebP 解码为 RGB；WAV 跳过前 10000 字节头部；可选 `salt + Fernet` 解密（PBKDF2-HMAC-SHA256 10 万次派生密钥，HMAC 校验后 AES-128-CBC 解密）。
- **OutGuess 提取**：JPEG 按 libjpeg MCU 顺序遍历量化 DCT 自然序系数（跳过 0 与 +1）；PNM 直接按行优先取每个图像字节的 LSB。`ARC4(MD5("Seeding"/"Encryption" || key))` 分别驱动位选择迭代器与异或流，头部读出 seed 与载荷长度后重新加盐并按剩余长度自适应调整步长；`-e` 样本按 (23,12,7) Golay 码解码并校验自描述填充。第二数据集用其 key 独立提取，`-x` 派生按 `key`、`key1` … `keyN` 顺序尝试。
- **Camouflage 还原**：从 PNG 尾部固定偏移读出附加数据起点与密文长度，用内置周期性密钥流做循环 XOR 还原隐藏文件；版本、口令、文件名三个文本字段按「先 0x20 截断、再密钥流前缀 XOR」还原。
- **DCT 盲检测**：对裁剪后用同一量化表重压缩得到的「校准参考图」，比较其与待测图在零系数占比、直方图、块间共现、块间变化、块效应五个维度的偏离，经显著性门控汇总为 0–100 的可疑度并启发式归因。

## 常见问题（FAQ）

**问：Windows 上为什么没有输出文件类型描述？**
答：类型识别会调用系统的 `file` 命令。Windows 默认不自带该命令，此时该子项会静默跳过，不影响字符串提取、LSB 分析等其他功能。可安装 Git for Windows 或 WSL 以获得 `file` 命令。

**问：宽高爆破会不会很慢？**
答：工具会先做宽度、高度两条线性扫描，覆盖绝大多数“只改宽或只改高”的题目，速度很快；仅当两者同时被改时才进入二维遍历，可通过 `--ihdr-max` 限制上限来控制耗时。

**问：字典爆破一定能成功吗？**
答：不能。爆破成功率取决于字典是否包含正确密码。OpenStego 的密钥派生迭代次数很低，因此单条候选的验证开销很小，适合大字典快速尝试。steghide 爆破模式先用 MD5 + 轻量 PRNG 的 magic 校验快速判负，命中后再自动执行完整提取复核，避免 RNG 碰撞导致的假阳性；本版本也可用 `--steghide-extract --steghide-password <候选口令>` 直接还原嵌入文件，提取结果与 stegseek 逐字节交叉验证。未加密载体存在 32-bit seed 等价关系：有 CRC32 时只能确认 seed 等价候选；无 CRC32 时连 seed 等价性也无法证明，只能确认结构解析候选。两种情况都不能声称已唯一恢复原口令。

**问：雕刻出的文件为什么有的延伸到了文件末尾？**
答：像 RAR、7z、ELF 这类格式没有简单可靠的结束标记，工具会将其边界标记为当前数据末尾，属预期行为，可结合偏移与上下文进一步判断。

**问：`--jpeg-stego` 给出的可疑度能当作确凿证据吗？**
答：不能。它是基于校准攻击的启发式统计评分，输出可疑度与算法倾向（F5/steghide/不确定），并非确定性结论，也不提取明文。F5 的零系数收缩特征较强、检出较可靠；而 steghide 用图论交换保持一阶直方图，在高纹理、低嵌入率场景下可能与干净图难以区分，出现假阴。请结合分值、各维散度与题目上下文综合研判，输出中也固定附带“非确定性结论，仅供研判”的提示。

**问：会修改原始图片吗？**
答：默认所有分析都是只读的。`--steghide-extract` 会按嵌入文件名写出明文，也可用 `--crack-out` 指定路径；`--fix-ihdr-out`、`--carve-out-dir` 等参数也会写文件。steghide 提取会拒绝与输入文件相同的输出路径（包括硬链接等别名），不会改动原图。

## 从源码开发

项目使用 GitHub Actions 做持续集成与发布：

- **CI（ci.yml）**：每次推送或合并请求时，在多平台运行格式检查、静态检查、单元测试与构建。
- **发布（release.yml）**：推送版本标签（如 `v1.0.0`）时，自动构建多平台二进制、生成校验和并创建发布。
- **构建闭环（build-loop.yml）**：开发分支推送时触发，使用保留调试符号的 `dev-release` 配置构建，供本地拉取验证。

本地提交前建议先运行门禁检查，确保格式、静态检查与测试全部通过：

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## 许可证

本项目沿用上游 zsteg-rust 的开源协议。详细信息请参阅仓库中的许可证文件。
