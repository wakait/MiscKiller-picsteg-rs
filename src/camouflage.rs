//! Camouflage（camouflage.unfiction.com，v1.2.x）隐写格式检测与隐藏文件还原。
//!
//! ## 格式结论
//!
//! 以下布局均由 `samples/camouflage.png` 与 `samples/camouflage-password.png`
//! 逐字节验证，并用官方公开的静态密钥完整解密出隐藏文件。
//!
//! Camouflage 不做像素级嵌入，而是把"秘密文件"直接追加到载体文件末尾
//! （PNG 即 IEND 之后），再在尾部写入一组固定偏移的元数据：
//!
//! ```text
//! 文件 = [原始载体 0..start) + 附加数据 craw
//! craw = raw[start..]
//!   craw[0 .. 30)          固定 30 字节头部
//!     [0..2)               前导字节，实测为 00 00（官方另有 20 00 变体）
//!     [2..6) [10..14) [18..22)  三个相同的 4 字节签名字段（实测量）
//!     [26..30)             隐藏文件大小 u32 LE（与 -285 处重复）
//!   craw[30 .. 30+size)    隐藏文件密文（逐字节 XOR 静态密钥）
//!   ……空白与元数据区……
//! ```
//!
//! 关键元数据位于**距文件末尾（即 craw 末尾）的固定负偏移**：
//!
//! | 负偏移 | 内容 | 长度 |
//! |-------:|------|------|
//! | `-20`  | 版本号，如 `v1.2.1` | 定长 20 字节 |
//! | `-275` | 口令（空口令即全空格） | 定长 255 字节 |
//! | `-540` | 载体文件名 | 定长 255 字节 |
//! | `-795` | 秘密文件名 | 定长 255 字节 |
//! | `-285` | 隐藏文件大小 u32 LE | 4 字节 |
//! | `-281` | 原始载体大小 / 附加数据起点 u32 LE | 4 字节 |
//! | `-277` | 标志位（实测 `0x0002`） | 2 字节 |
//!
//! 文本字段的存法是"先用静态密钥 XOR 明文字节，再用 `0x20` 空格补齐到定长"，
//! 因此读取时先在定长字段内按 `0x20` 截断，再对前缀做 XOR 还原并 UTF-8 解码。
//!
//! ## 静态密钥
//!
//! 官方工具用一段固定密钥流逐字节 XOR 密文，密钥始终从下标 0 开始使用
//! （文本字段与隐藏数据都是）。anjomro/camouflage-decryptor 公布的 20 MB
//! 密钥流实测**严格以 1,000,004 字节为周期**（第 0..=18 个完整块逐字节相同）。
//! 因此本模块只内置一个周期（`src/camouflage_key.bin`，约 977 KiB），运行时按
//! `key[i % 周期]` 循环使用，可还原任意大小的载荷，且完全离线、无需联网下载。
//!
//! ## 检测判据
//!
//! 1. 能从尾部读出合法的附加数据起点与隐藏文件大小（结构自洽）；
//! 2. PNG 载体的附加数据必须位于 IEND 之后；
//! 3. 头部签名字段匹配（`00 00`/`20 00` 前导 + 重复 4 字节签名，或官方参考
//!    实现提到的 `?? ?? d9 01`/`?? ?? c3 01` 变体）；
//! 4. 版本字段能正确 XOR 还原为可打印版本号（如 `v1.2.1`），作为最终确认。

/// 内置静态密钥流的一个完整周期（1,000,004 字节）。
const KEY: &[u8] = include_bytes!("camouflage_key.bin");

/// 隐藏文件密文在附加数据中的起始偏移（30 字节固定头部之后）。
const DATA_OFFSET: usize = 30;

/// 各字段相对附加数据末尾（= 文件末尾）的负偏移。
const OFF_VERSION: usize = 20;
const OFF_PASSWORD: usize = 275;
const OFF_SECRET: usize = 795;
const OFF_HIDDEN_SIZE: usize = 285;
const OFF_START: usize = 281;

/// 文本字段定长（版本字段除外）。
const TEXT_FIELD_LEN: usize = 255;
/// 版本字段定长。
const VERSION_FIELD_LEN: usize = 20;
/// 附加数据至少要能容纳最远的秘密文件名字段。
const MIN_TRAILER: usize = OFF_SECRET;

/// PNG 的 IEND 块（长度为 0 的块 + 固定 CRC）。
const PNG_IEND_CHUNK: &[u8] = b"\x00\x00\x00\x00IEND\xae\x42\x60\x82";

/// 还原出的 Camouflage 载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CamouflagePayload {
    /// 口令；无口令时为空，这里映射为 `None`。
    pub password: Option<String>,
    /// 被隐藏文件的原始文件名。
    pub filename: String,
    /// 还原后的隐藏文件内容。
    pub data: Vec<u8>,
    /// Camouflage 版本号，例如 `v1.2.1`。
    pub version: String,
}

/// 从原始文件字节中检测是否为 Camouflage 隐写文件。
pub fn detect(raw: &[u8]) -> bool {
    parse_view(raw).is_ok_and(|view| looks_like_camouflage(&view))
}

/// 解析 Camouflage 附加数据并还原隐藏文件。
pub fn extract(raw: &[u8]) -> anyhow::Result<CamouflagePayload> {
    let view = parse_view(raw)?;
    anyhow::ensure!(
        header_signature_ok(view.craw),
        "附加数据头部签名不匹配，可能不是 Camouflage 文件"
    );

    let version = read_text_field(view.craw, OFF_VERSION, VERSION_FIELD_LEN)?;
    anyhow::ensure!(
        version_looks_valid(&version),
        "版本字段异常（{version:?}），可能不是 Camouflage 文件或尾部偏移不匹配"
    );

    let password = read_text_field(view.craw, OFF_PASSWORD, TEXT_FIELD_LEN)?;
    let filename = read_text_field(view.craw, OFF_SECRET, TEXT_FIELD_LEN)?;
    let data = xor_key_prefix(&view.craw[DATA_OFFSET..DATA_OFFSET + view.hidden_size]);

    Ok(CamouflagePayload {
        password: if password.is_empty() {
            None
        } else {
            Some(password)
        },
        filename,
        data,
        version,
    })
}

/// 附加数据的结构视图。
struct CamouflageView<'a> {
    /// 附加数据（从 `start` 到文件末尾）。
    craw: &'a [u8],
    /// 隐藏文件密文长度。
    hidden_size: usize,
}

/// 校验基础结构并切出附加数据。
fn parse_view(raw: &[u8]) -> anyhow::Result<CamouflageView<'_>> {
    anyhow::ensure!(
        raw.len() >= OFF_HIDDEN_SIZE + 4,
        "文件仅 {} 字节，不足以包含 Camouflage 附加数据",
        raw.len()
    );

    let start = read_u32_le(&raw[raw.len() - OFF_START..raw.len() - OFF_START + 4]) as usize;
    anyhow::ensure!(start >= 8, "附加数据起点 {start} 非法（小于文件头长度）");
    anyhow::ensure!(
        start < raw.len(),
        "附加数据起点 {start} 超出文件大小 {}",
        raw.len()
    );

    let craw = &raw[start..];
    anyhow::ensure!(
        craw.len() >= MIN_TRAILER,
        "附加数据仅 {} 字节，短于 Camouflage 元数据区（{MIN_TRAILER} 字节）",
        craw.len()
    );

    // PNG 载体的附加数据必须落在 IEND 之后。
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        let iend_end = png_iend_end(raw)
            .ok_or_else(|| anyhow::anyhow!("PNG 缺少 IEND 块，无法确认附加数据位置"))?;
        anyhow::ensure!(
            start >= iend_end,
            "附加数据起点 {start} 位于 PNG IEND 结束（{iend_end}）之前，不是合法的尾部附加"
        );
    }

    let hidden_size =
        read_u32_le(&craw[craw.len() - OFF_HIDDEN_SIZE..craw.len() - OFF_HIDDEN_SIZE + 4]) as usize;
    anyhow::ensure!(
        DATA_OFFSET + hidden_size <= craw.len(),
        "隐藏文件大小 {hidden_size} 超出附加数据可用范围（{} 字节）",
        craw.len() - DATA_OFFSET
    );

    Ok(CamouflageView { craw, hidden_size })
}

/// 结构 + 签名 + 版本三者同时成立才认为是 Camouflage 文件。
fn looks_like_camouflage(view: &CamouflageView<'_>) -> bool {
    header_signature_ok(view.craw)
        && read_text_field(view.craw, OFF_VERSION, VERSION_FIELD_LEN)
            .is_ok_and(|version| version_looks_valid(&version))
}

/// 校验 30 字节固定头部的签名。
fn header_signature_ok(craw: &[u8]) -> bool {
    if craw.len() < DATA_OFFSET {
        return false;
    }
    let head = &craw[..DATA_OFFSET];
    // 前导：00 00 或 20 00
    let lead_ok = (head[0] == 0x00 || head[0] == 0x20) && head[1] == 0x00;
    // 官方参考实现提到的字节 4..6 变体
    let variant = matches!(&head[4..6], [0xd9, 0x01] | [0xc3, 0x01]);
    // 实测量：偏移 2/10/18 各有一个相同的 4 字节签名字段
    let repeated = head[2..6] == head[10..14] && head[2..6] == head[18..22];
    lead_ok && (variant || repeated)
}

/// 版本号形如 `v1.2.1` 或 `1.2.1`，且全部为可打印 ASCII。
fn version_looks_valid(version: &str) -> bool {
    if version.is_empty() || version.len() > VERSION_FIELD_LEN {
        return false;
    }
    if !version.chars().all(|c| c.is_ascii_graphic()) {
        return false;
    }
    let body = version.strip_prefix('v').unwrap_or(version);
    let mut parts = body.split('.');
    let major = parts.next().unwrap_or("");
    !major.is_empty() && major.chars().all(|c| c.is_ascii_digit()) && parts.next().is_some()
}

/// 读取距附加数据末尾 `from_end` 字节处、长度上限为 `field_len` 的文本字段。
///
/// 字段在磁盘上是"XOR 密文 + 0x20 空格补齐"，因此先按空格截断再解密。
fn read_text_field(craw: &[u8], from_end: usize, field_len: usize) -> anyhow::Result<String> {
    anyhow::ensure!(
        craw.len() >= from_end,
        "附加数据长度不足，无法读取偏移 -{from_end} 处的字段"
    );
    let field = &craw[craw.len() - from_end..];
    let field = &field[..field.len().min(field_len)];
    let end = field.iter().position(|&b| b == 0x20).unwrap_or(field.len());
    let plain = xor_key_prefix(&field[..end]);
    String::from_utf8(plain)
        .map_err(|_| anyhow::anyhow!("偏移 -{from_end} 处的字段不是合法的 UTF-8"))
}

/// 用静态密钥流（按周期循环）逐字节 XOR。
///
/// XOR 是对合运算，同一函数既可用于解密也可用于构造用例。
fn xor_key_prefix(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ KEY[i % KEY.len()])
        .collect()
}

/// 读取 4 字节小端整数（调用方保证切片长度足够）。
fn read_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// 返回 PNG 中 IEND 块结束后的偏移（即合法的尾部附加起点）。
fn png_iend_end(raw: &[u8]) -> Option<usize> {
    raw.windows(PNG_IEND_CHUNK.len())
        .rposition(|window| window == PNG_IEND_CHUNK)
        .map(|pos| pos + PNG_IEND_CHUNK.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// 读取仓库内样本；样本缺失时返回 `None`，让构造用例仍能覆盖偏移解析。
    fn sample(name: &str) -> Option<Vec<u8>> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("samples")
            .join(name);
        std::fs::read(&path).ok()
    }

    const SYNTHETIC_TRAILER: usize = 874;
    const SYNTHETIC_START: usize = 8;
    /// 载体文件名字段在附加数据内的负偏移（仅测试构造需要）。
    const OFF_CARRIER: usize = 540;

    fn write_field(craw: &mut [u8], from_end: usize, field_len: usize, text: &str) {
        let start = craw.len() - from_end;
        let enc = xor_key_prefix(text.as_bytes());
        let n = enc.len().min(field_len);
        craw[start..start + n].copy_from_slice(&enc[..n]);
    }

    /// 按实测布局构造一个合法的 Camouflage 文件（用于样本缺失时的偏移解析测试）。
    fn build_synthetic(password: &str, filename: &str, version: &str, data: &[u8]) -> Vec<u8> {
        let mut craw = vec![0x20u8; SYNTHETIC_TRAILER];
        // 30 字节固定头部
        craw[0] = 0x00;
        craw[1] = 0x00;
        let signature = [0xB8u8, 0xED, 0xCD, 0x01];
        craw[2..6].copy_from_slice(&signature);
        craw[10..14].copy_from_slice(&signature);
        craw[18..22].copy_from_slice(&signature);
        craw[26..30].copy_from_slice(&(data.len() as u32).to_le_bytes());
        craw[DATA_OFFSET..DATA_OFFSET + data.len()].copy_from_slice(&xor_key_prefix(data));

        // 尾部固定偏移元数据
        write_field(&mut craw, OFF_VERSION, VERSION_FIELD_LEN, version);
        write_field(&mut craw, OFF_PASSWORD, TEXT_FIELD_LEN, password);
        write_field(&mut craw, OFF_CARRIER, TEXT_FIELD_LEN, "carrier.png");
        write_field(&mut craw, OFF_SECRET, TEXT_FIELD_LEN, filename);
        let n = craw.len();
        let size = (data.len() as u32).to_le_bytes();
        craw[n - OFF_HIDDEN_SIZE..n - OFF_HIDDEN_SIZE + 4].copy_from_slice(&size);
        craw[n - OFF_START..n - OFF_START + 4]
            .copy_from_slice(&(SYNTHETIC_START as u32).to_le_bytes());
        craw[n - OFF_START + 4..n - OFF_START + 6].copy_from_slice(&2u16.to_le_bytes());

        let mut raw = vec![0u8; SYNTHETIC_START];
        raw.extend_from_slice(&craw);
        raw
    }

    #[test]
    fn extracts_real_sample_without_password() {
        let Some(raw) = sample("camouflage.png") else {
            eprintln!("跳过：samples/camouflage.png 不存在");
            return;
        };
        assert!(detect(&raw));
        let payload = extract(&raw).expect("应能还原 camouflage.png");
        assert_eq!(payload.version, "v1.2.1");
        assert_eq!(payload.filename, "secret.txt");
        assert_eq!(payload.password, None);
        assert_eq!(payload.data, b"SuperSecretMessage\n");
    }

    #[test]
    fn extracts_real_sample_with_password() {
        let Some(raw) = sample("camouflage-password.png") else {
            eprintln!("跳过：samples/camouflage-password.png 不存在");
            return;
        };
        assert!(detect(&raw));
        let payload = extract(&raw).expect("应能还原 camouflage-password.png");
        assert_eq!(payload.version, "v1.2.1");
        assert_eq!(payload.filename, "secret.txt");
        assert_eq!(payload.password.as_deref(), Some("password"));
        assert_eq!(payload.data, b"SuperSecretMessage\n");
    }

    #[test]
    fn parses_constructed_layout_with_password() {
        let data = b"flag{constructed}";
        let raw = build_synthetic("hunter2", "flag.txt", "v1.2.1", data);
        assert!(detect(&raw));
        let payload = extract(&raw).expect("应能解析构造的 Camouflage 布局");
        assert_eq!(payload.version, "v1.2.1");
        assert_eq!(payload.filename, "flag.txt");
        assert_eq!(payload.password.as_deref(), Some("hunter2"));
        assert_eq!(payload.data, data);
    }

    #[test]
    fn parses_constructed_layout_without_password() {
        let raw = build_synthetic("", "a.bin", "v1.2.1", b"abc");
        let payload = extract(&raw).unwrap();
        assert_eq!(payload.password, None);
        assert_eq!(payload.filename, "a.bin");
        assert_eq!(payload.data, b"abc");
    }

    #[test]
    fn key_stream_cycles_with_period() {
        let input = vec![0u8; KEY.len() + 4];
        let out = xor_key_prefix(&input);
        assert_eq!(&out[..8], &KEY[..8]);
        // 超过一个周期后应从密钥流开头重新开始
        assert_eq!(&out[KEY.len()..], &KEY[..4]);
    }

    #[test]
    fn rejects_non_camouflage() {
        assert!(!detect(&[]));
        assert!(!detect(&[0u8; 100]));
        if let Some(raw) = sample("plte1.png") {
            assert!(!detect(&raw), "普通 PNG 不应被误判");
        }
    }
}
