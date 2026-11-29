//! stegpy（7thSamurai/stegpy）图像隐写的确定性提取。
//!
//! 格式来自官方 0.2.0 源码（`stegpy/lsb.py`、`stegpy/crypt.py`）而非猜测：
//!
//! ## 明文帧
//! ```text
//! [6B magic "stegv3"][4B 大端 payload 长度][1B 文件名字节数]
//! [文件名字节（UTF-8，可为空）][payload]
//! ```
//!
//! ## 像素承载
//! 非 JPEG 载体在官方实现中按 `PIL.convert("RGB")` 展平为一维字节流，每个宿主字节
//! 的低 `bits` 位承载数据（`bits` 取 1/2/4，默认 2）。首个宿主字节的 bit4/bit5
//! 记录 `bits = 2 ^ ((byte0 & 0x30) >> 4)`，故提取时无需外部参数。
//!
//! 嵌入时先把 `bytes[0 .. divisor*len(msg)]` 的低 `bits` 位清零，再按
//! `host[i::divisor] |= msg >> (bits*i)` 交错写入，即第 `k` 个消息字节的第 `i`
//! 段位于 `host[i + k*divisor]`。提取按同一规则逆推；宿主长度不能被 `divisor`
//! 整除时，官方用 `numpy.resize` 循环复制尾部，这里同样以取模方式复刻。
//!
//! ## 加密帧
//! `--password` 时官方用 `salt(16B) + Fernet token` 替换明文帧：密钥由
//! PBKDF2-HMAC-SHA256(口令, salt, 100000 次) 派生 32 字节，Fernet 前半为 HMAC-SHA256
//! 签名键、后半为 AES-128-CBC 加密键。token 为 urlsafe base64，结构为
//! `0x80 | 8B 时间戳 | 16B IV | 密文 | 32B HMAC`。
//!
//! 能力边界：当前支持 PNG/BMP 像素通路与 JPEG DCT 通路（官方还支持 GIF、WebP、
//! 音频，待后续迭代）；调色板/灰度图依赖解码器展开为 RGB，与 PIL 的极端模式差异未覆盖。
//!
//! ## JPEG DCT 通路
//! 官方读取 Y/Cb/Cr 量化 DCT 块，按「分量 → 块行 → 块列 → 块内 zigzag 1..63」遍历
//! 交流系数（跳过 DC）。第一个交流系数以 mod 4 余数记录 `bits` 编码（0→1、1→2、
//! 2→4），其余系数低 `bits` 位按同样的交错规则承载消息。

use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use libjpeg_turbo_rs::read_coefficients;
use sha2::Sha256;

use crate::imageio::{Image, ImgFormat};

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// stegpy 明文的固定魔数。
const MAGIC: &[u8; 6] = b"stegv3";
/// 官方 PBKDF2 迭代次数。
const PBKDF2_ITERATIONS: u32 = 100_000;
/// Fernet 时间戳 + 版本 + IV + 最小密文块 + HMAC 的最小 token 原始字节数。
const MIN_FERNET_RAW: usize = 1 + 8 + 16 + 16 + 32;
/// 非填充 token 边界回退尝试上限，避免恶意输入导致二次方级尝试。
const MAX_FALLBACK_CANDIDATES: usize = 4096;

/// stegpy 提取结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StegpyPayload {
    /// 原始文件名；纯文本消息为空。
    pub filename: Option<String>,
    /// 隐藏的原始字节。
    pub data: Vec<u8>,
    /// 从首字节读出的每宿主字节承载位数（1/2/4）。
    pub bits: u8,
    /// 是否经过口令加密（提供了口令并成功解密）。
    pub encrypted: bool,
}

/// 对已解码图像执行 stegpy 提取（PNG/BMP 像素通路）。
pub fn extract(img: &Image, password: Option<&str>) -> anyhow::Result<StegpyPayload> {
    anyhow::ensure!(
        matches!(img.format, ImgFormat::Png | ImgFormat::Bmp),
        "stegpy 像素通路仅支持 PNG/BMP（JPEG 请走 DCT 通路）"
    );
    let rgb = rgba_to_rgb(&img.pixels);
    extract_from_rgb(&rgb, password)
}

/// 对 JPEG 原始字节执行 stegpy 提取（DCT 系数通路）。
pub fn extract_jpeg(raw: &[u8], password: Option<&str>) -> anyhow::Result<StegpyPayload> {
    let coefficients =
        read_coefficients(raw).map_err(|e| anyhow::anyhow!("解析 JPEG DCT 系数失败：{e}"))?;

    // 首个交流系数记录 bits 编码；其余交流系数低 bits 位承载消息。
    let mut bits: Option<u8> = None;
    let mut chunks: Vec<u8> = Vec::new();
    for component in &coefficients.components {
        for block in &component.blocks {
            for &coefficient in &block[1..] {
                let magnitude = coefficient.unsigned_abs() as u32;
                match bits {
                    None => {
                        bits = Some(match (magnitude & 3) as u8 {
                            0 => 1,
                            1 => 2,
                            2 => 4,
                            _ => 2,
                        });
                    }
                    Some(b) => {
                        chunks.push((magnitude & ((1u32 << b) - 1)) as u8);
                    }
                }
            }
        }
    }
    let bits = bits.ok_or_else(|| anyhow::anyhow!("JPEG 未包含可承载 stegpy 数据的交流系数"))?;
    let divisor = (8 / bits) as usize;
    let usable = chunks.len() - chunks.len() % divisor;
    let mut msg = vec![0u8; usable / divisor];
    for (k, slot) in msg.iter_mut().enumerate() {
        let mut byte = 0u8;
        for (i, chunk) in chunks[k * divisor..(k + 1) * divisor].iter().enumerate() {
            byte |= chunk << (bits as usize * i);
        }
        *slot = byte;
    }
    finish(msg, bits, password)
}

/// 把 RGBA8 像素压成 RGB，复刻官方 `PIL.convert("RGB")`（直接丢弃 alpha）。
fn rgba_to_rgb(rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgba.len() / 4 * 3);
    for px in rgba.as_chunks::<4>().0 {
        out.extend_from_slice(&px[..3]);
    }
    out
}

/// 纯函数核心：从 RGB 字节流提取（便于单测与后续复用）。
pub fn extract_from_rgb(rgb: &[u8], password: Option<&str>) -> anyhow::Result<StegpyPayload> {
    anyhow::ensure!(rgb.len() >= 8, "图像像素过少，无法承载 stegpy 数据");

    let bits = 1u8 << ((rgb[0] & 0x30) >> 4);
    anyhow::ensure!(
        matches!(bits, 1 | 2 | 4),
        "stegpy 位深标记异常（bits={bits}），可能不是 stegpy 载体"
    );
    let divisor = (8 / bits) as usize;
    let mask = (1u8 << bits) - 1;

    // numpy.resize 在长度不能整除 divisor 时循环复制原数组，这里用取模复刻。
    let capacity = rgb.len().div_ceil(divisor);
    let mut msg = vec![0u8; capacity];
    for (k, slot) in msg.iter_mut().enumerate() {
        let mut byte = 0u8;
        for (i, shift) in (0..divisor).enumerate() {
            let index = i + k * divisor;
            let value = rgb[index % rgb.len()];
            byte |= (value & mask) << (bits as usize * shift);
        }
        *slot = byte;
    }

    finish(msg, bits, password)
}

/// 可选解密 + 解析帧头。
fn finish(msg: Vec<u8>, bits: u8, password: Option<&str>) -> anyhow::Result<StegpyPayload> {
    let (plain, encrypted) = match password {
        Some(pwd) => (fernet_decrypt(pwd, &msg)?, true),
        None => (msg, false),
    };
    parse_message(&plain, bits, encrypted)
}

/// 解析 `stegv3` 明文帧。
fn parse_message(msg: &[u8], bits: u8, encrypted: bool) -> anyhow::Result<StegpyPayload> {
    anyhow::ensure!(msg.len() >= 11, "stegpy 数据过短（{} 字节）", msg.len());
    anyhow::ensure!(
        &msg[..6] == MAGIC,
        "未发现 stegpy 魔数 stegv3：载体可能未加密但数据损坏，或已加密而缺少 --stegpy-password"
    );

    let payload_len = u32::from_be_bytes([msg[6], msg[7], msg[8], msg[9]]) as usize;
    let filename_len = msg[10] as usize;
    let header_end = 11 + filename_len;
    anyhow::ensure!(
        header_end <= msg.len(),
        "stegpy 文件名长度（{filename_len}）超出数据范围"
    );
    anyhow::ensure!(
        payload_len <= msg.len() - header_end,
        "stegpy 载荷长度（{payload_len}）超出数据范围，数据可能损坏"
    );

    let filename = if filename_len == 0 {
        None
    } else {
        let name = std::str::from_utf8(&msg[11..header_end])
            .map_err(|_| anyhow::anyhow!("stegpy 文件名不是合法 UTF-8"))?;
        Some(name.to_string())
    };
    Ok(StegpyPayload {
        filename,
        data: msg[header_end..header_end + payload_len].to_vec(),
        bits,
        encrypted,
    })
}

/// 解密 `salt(16B) + Fernet token` 结构。
fn fernet_decrypt(password: &str, msg: &[u8]) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        msg.len() >= 16 + MIN_FERNET_RAW,
        "stegpy 加密数据过短（{} 字节），口令或数据可能不匹配",
        msg.len()
    );
    let (salt, token) = msg.split_at(16);

    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, PBKDF2_ITERATIONS, &mut key);
    let (signing_key, encryption_key) = key.split_at(16);

    for end in token_end_candidates(token) {
        let Some(raw) = b64url_decode(&token[..end]) else {
            continue;
        };
        if raw.len() < MIN_FERNET_RAW || raw[0] != 0x80 {
            continue;
        }
        let (body, mac) = raw.split_at(raw.len() - 32);
        let Ok(mut verifier) = HmacSha256::new_from_slice(signing_key) else {
            continue;
        };
        verifier.update(body);
        if verifier.verify_slice(mac).is_err() {
            continue;
        }
        let iv = &raw[9..25];
        let ciphertext = &raw[25..raw.len() - 32];
        if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
            continue;
        }
        let mut buf = ciphertext.to_vec();
        let Ok(decryptor) = Aes128CbcDec::new_from_slices(encryption_key, iv) else {
            continue;
        };
        if let Ok(plain) = decryptor.decrypt_padded_mut::<Pkcs7>(&mut buf) {
            return Ok(plain.to_vec());
        }
    }
    anyhow::bail!("stegpy 解密失败：口令错误或数据损坏")
}

/// 生成 Fernet token 的候选字节边界（按官方 `fernet_token_lengths` 的语义放宽）。
///
/// 官方实现会依次尝试“`=` 填充结尾”与所有 4 的倍数。实践中解码缓冲区其余字节为 0，
/// 合法字符连续段长度即完整 token 长度，因此优先尝试该长度，再回退到官方序列。
fn token_end_candidates(token: &[u8]) -> Vec<usize> {
    let mut max_end = 0usize;
    while max_end < token.len() && is_b64url(token[max_end]) {
        max_end += 1;
    }
    let mut ends = Vec::new();
    if max_end > 0 {
        ends.push(max_end);
    }
    if let Some(padding) = token[..max_end].iter().position(|&c| c == b'=') {
        let mut end = padding + 1;
        while end < max_end && token[end] == b'=' {
            end += 1;
        }
        if !ends.contains(&end) {
            ends.push(end);
        }
    }
    let mut end = 4usize;
    while end <= max_end && ends.len() < MAX_FALLBACK_CANDIDATES {
        if !ends.contains(&end) {
            ends.push(end);
        }
        end += 4;
    }
    ends
}

fn is_b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'=')
}

/// urlsafe base64 解码（容忍缺失/多余填充，遇到非法字符返回 None）。
fn b64url_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &c in input {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn sample(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("samples/stegpy")
            .join(name)
    }

    fn load(name: &str) -> Image {
        let path = sample(name);
        Image::load(&path).expect("加载 stegpy 样本")
    }

    #[test]
    fn extracts_plain_sample() {
        let img = load("stegpy_plain.png");
        let payload = extract(&img, None).expect("明文样本应可提取");
        assert_eq!(payload.bits, 2);
        assert!(!payload.encrypted);
        assert_eq!(payload.filename, None);
        assert_eq!(payload.data, b"STEGPY_SECRET_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_encrypted_sample() {
        let img = load("stegpy_encrypted.png");
        let payload = extract(&img, Some("ctf123")).expect("加密样本应可解密");
        assert_eq!(payload.bits, 2);
        assert!(payload.encrypted);
        assert_eq!(payload.filename, None);
        assert_eq!(payload.data, b"STEGPY_ENCRYPTED_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_bits4_sample() {
        let img = load("stegpy_bits4.png");
        let payload = extract(&img, None).expect("bits=4 样本应可提取");
        assert_eq!(payload.bits, 4);
        assert_eq!(payload.data, b"STEGPY_BITS4_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_filename_sample() {
        let img = load("stegpy_file.png");
        let payload = extract(&img, None).expect("带文件名样本应可提取");
        assert_eq!(payload.filename.as_deref(), Some("secret.txt"));
        assert_eq!(payload.data, b"file-payload-0123456789\n");
    }

    #[test]
    fn wrong_password_is_rejected() {
        let img = load("stegpy_encrypted.png");
        let err = extract(&img, Some("wrong")).unwrap_err().to_string();
        assert!(err.contains("解密失败"), "实际：{err}");
    }

    #[test]
    fn extracts_jpeg_plain_sample() {
        let raw = std::fs::read(sample("stegpy_jpeg_plain.jpg")).expect("读取 JPEG 样本");
        let payload = extract_jpeg(&raw, None).expect("JPEG 明文样本应可提取");
        assert_eq!(payload.bits, 2);
        assert_eq!(payload.data, b"STEGPY_JPEG_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_jpeg_encrypted_sample() {
        let raw = std::fs::read(sample("stegpy_jpeg_encrypted.jpg")).expect("读取 JPEG 样本");
        let payload = extract_jpeg(&raw, Some("ctf123")).expect("JPEG 加密样本应可解密");
        assert!(payload.encrypted);
        assert_eq!(payload.data, b"STEGPY_JPEG_ENCRYPTED_2026\n");
    }

    #[test]
    fn extracts_jpeg_bits4_sample() {
        let raw = std::fs::read(sample("stegpy_jpeg_bits4.jpg")).expect("读取 JPEG 样本");
        let payload = extract_jpeg(&raw, None).expect("JPEG bits=4 样本应可提取");
        assert_eq!(payload.bits, 4);
        assert_eq!(payload.data, b"STEGPY_JPEG_BITS4_2026\n");
    }

    #[test]
    fn encrypted_without_password_hints() {
        let img = load("stegpy_encrypted.png");
        let err = extract(&img, None).unwrap_err().to_string();
        assert!(err.contains("stegpy-password"), "实际：{err}");
    }

    #[test]
    fn rejects_non_stegpy_image() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("samples/cats.png");
        let img = Image::load(&path).expect("加载普通图片");
        let err = extract(&img, None).unwrap_err().to_string();
        assert!(
            err.contains("stegv3") || err.contains("位深"),
            "实际：{err}"
        );
    }

    #[test]
    fn b64url_decode_matches_reference_vectors() {
        assert_eq!(b64url_decode(b"aGVsbG8=").unwrap(), b"hello");
        assert_eq!(b64url_decode(b"aGVsbG8").unwrap(), b"hello");
        assert_eq!(b64url_decode(b"").unwrap(), Vec::<u8>::new());
        assert!(b64url_decode(b"a$b").is_none());
        // urlsafe 字母表：'-'/'_' 分别对应 '+'/'/'
        assert_eq!(b64url_decode(b"-_8=").unwrap(), vec![0xFB, 0xFF]);
    }

    #[test]
    fn token_candidates_prefer_full_valid_run() {
        let ends = token_end_candidates(b"AAAA");
        assert_eq!(ends[0], 4);
        let padded = token_end_candidates(b"AAA=");
        assert_eq!(padded[0], 4);
    }
}
