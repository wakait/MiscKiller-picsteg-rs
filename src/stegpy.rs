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
//! 能力边界：支持 PNG/BMP 像素通路、JPEG DCT 通路、GIF 索引通路、WebP 像素通路
//! 与 WAV 音频通路（官方还支持的其他格式暂未覆盖）；调色板/灰度图依赖解码器展开
//! 为 RGB，与 PIL 的极端模式差异未覆盖。
//!
//! ## GIF 通路
//! 官方在 `LOADING_STRATEGY=RGB_AFTER_DIFFERENT_PALETTE_ONLY` 下把每帧读成调色板索引
//! 数组（而非 RGB），把所有帧按「帧 → 行 → 列」展平后走同一套 LSB 交错规则；读取前
//! 还会用 `normalize_gif_palette` 把重复颜色的索引重映射到首次出现的位置。因此本模块
//! 用 `gif` crate 按索引解码、复刻帧合成与调色板去重，再做逆交错。
//!
//! ## WebP 通路
//! 官方按 `Image.open(...).convert("RGB")` 展平成像素流，语义与 PNG 像素通路一致；
//! 本模块用纯 Rust 的 `image`/`image-webp` 解码为 RGB。
//!
//! ## WAV 通路
//! 官方把文件前 10000 字节固定当作头部，其余字节为承载区，按像素通路同一规则嵌入；
//! 本模块直接跳过前 10000 字节后逆推。
//!
//! ## JPEG DCT 通路
//! 官方读取 Y/Cb/Cr 量化 DCT 块，按「分量 → 块行 → 块列 → 块内 zigzag 1..63」遍历
//! 交流系数（跳过 DC）。第一个交流系数以 mod 4 余数记录 `bits` 编码（0→1、1→2、
//! 2→4），其余系数低 `bits` 位按同样的交错规则承载消息。

use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use gif::{ColorOutput, DecodeOptions, DisposalMethod};
use hmac::{Hmac, Mac};
use libjpeg_turbo_rs::read_coefficients;
use sha2::Sha256;
use std::collections::HashMap;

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

/// 官方 WAV 通路固定把文件前 10000 字节当作头部，其余字节为承载区。
const WAV_HEADER_LEN: usize = 10_000;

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
    decode_host(&rgb, password)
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

/// 对 GIF 原始字节执行 stegpy 提取（调色板索引通路）。
pub fn extract_gif(raw: &[u8], password: Option<&str>) -> anyhow::Result<StegpyPayload> {
    let (mut frames, palette) = decode_gif_frames(raw)?;
    remap_duplicate_palette_indices(&mut frames, &palette);
    let mut host = Vec::with_capacity(frames.iter().map(Vec::len).sum());
    for frame in &frames {
        host.extend_from_slice(frame);
    }
    decode_host(&host, password)
}

/// 对 WebP 原始字节执行 stegpy 提取（RGB 像素通路，官方保存为无损 WebP）。
pub fn extract_webp(raw: &[u8], password: Option<&str>) -> anyhow::Result<StegpyPayload> {
    let img = image::load_from_memory_with_format(raw, image::ImageFormat::WebP)
        .map_err(|e| anyhow::anyhow!("解码 WebP 失败：{e}"))?;
    let rgb = img.to_rgb8();
    decode_host(rgb.as_raw(), password)
}

/// 对 WAV 原始字节执行 stegpy 提取（跳过官方约定的前 10000 字节头部）。
pub fn extract_wav(raw: &[u8], password: Option<&str>) -> anyhow::Result<StegpyPayload> {
    anyhow::ensure!(
        raw.len() > WAV_HEADER_LEN,
        "WAV 文件不足 {WAV_HEADER_LEN} 字节：官方把前 {WAV_HEADER_LEN} 字节当头部，无可用承载数据"
    );
    decode_host(&raw[WAV_HEADER_LEN..], password)
}

/// GIF 单帧的几何、处置方式与调色板索引（`gif` crate 已反交织）。
#[derive(Debug, Clone)]
struct GifFrameData {
    left: usize,
    top: usize,
    width: usize,
    height: usize,
    disposal: DisposalMethod,
    transparent: Option<u8>,
    indices: Vec<u8>,
}

/// 当前帧结束后需要作用到下一帧画布上的处置动作。
enum PendingDisposal {
    Fill {
        left: usize,
        top: usize,
        width: usize,
        height: usize,
        color: u8,
    },
    Restore {
        left: usize,
        top: usize,
        width: usize,
        height: usize,
        pixels: Vec<u8>,
    },
}

/// 按 PIL 语义解码 GIF：保留调色板索引，逐帧合成到逻辑屏幕大小。
///
/// 官方在 `RGB_AFTER_DIFFERENT_PALETTE_ONLY` 策略下，只有遇到逐帧局部调色板才会转
/// RGB 并进入 PIL 的中位切分量化路径；该路径依赖 Pillow 内部实现，本工具不复制，
/// 遇到局部调色板会明确报错而不是静默给出错误结果。
fn decode_gif_frames(raw: &[u8]) -> anyhow::Result<(Vec<Vec<u8>>, Vec<u8>)> {
    let mut options = DecodeOptions::new();
    options.set_color_output(ColorOutput::Indexed);
    let mut decoder = options
        .read_info(std::io::Cursor::new(raw))
        .map_err(|e| anyhow::anyhow!("解析 GIF 失败：{e}"))?;

    let width = decoder.width() as usize;
    let height = decoder.height() as usize;
    anyhow::ensure!(width > 0 && height > 0, "GIF 逻辑屏幕尺寸异常");
    let background = decoder.bg_color().unwrap_or(0) as u8;
    let palette = decoder
        .global_palette()
        .ok_or_else(|| anyhow::anyhow!("GIF 缺少全局调色板，官方会转灰度后量化，暂不支持"))?
        .to_vec();

    let mut frames: Vec<GifFrameData> = Vec::new();
    let mut frame0_transparency = None;
    while let Some(frame) = decoder
        .read_next_frame()
        .map_err(|e| anyhow::anyhow!("解码 GIF 帧失败：{e}"))?
    {
        anyhow::ensure!(
            frame.palette.is_none(),
            "GIF 使用了逐帧局部调色板：官方会转 RGB 后再做 PIL 中位切分量化，暂不支持该载体"
        );
        let frame_width = frame.width as usize;
        let frame_height = frame.height as usize;
        anyhow::ensure!(
            frame.buffer.len() == frame_width * frame_height,
            "GIF 帧数据长度异常（{} != {frame_width}×{frame_height}）",
            frame.buffer.len()
        );
        if frames.is_empty() {
            frame0_transparency = frame.transparent;
        }
        frames.push(GifFrameData {
            left: frame.left as usize,
            top: frame.top as usize,
            width: frame_width,
            height: frame_height,
            disposal: frame.dispose,
            transparent: frame.transparent,
            indices: frame.buffer.to_vec(),
        });
    }
    anyhow::ensure!(!frames.is_empty(), "GIF 不含任何图像帧");

    let composited = composite_gif_frames(width, height, background, frame0_transparency, &frames);
    Ok((composited, palette))
}

/// 复刻 PIL 的 GIF 合成：透明像素不覆盖画布，按 disposal 恢复背景或上一帧快照。
fn composite_gif_frames(
    canvas_width: usize,
    canvas_height: usize,
    background: u8,
    frame0_transparency: Option<u8>,
    frames: &[GifFrameData],
) -> Vec<Vec<u8>> {
    // PIL 对首帧画布：有透明色时整幅填充透明索引，否则为零值。
    let mut canvas = vec![frame0_transparency.unwrap_or(0); canvas_width * canvas_height];
    let mut output = Vec::with_capacity(frames.len());
    let mut pending: Option<PendingDisposal> = None;

    for frame in frames {
        if let Some(action) = pending.take() {
            match action {
                PendingDisposal::Fill {
                    left,
                    top,
                    width,
                    height,
                    color,
                } => fill_rect(&mut canvas, canvas_width, left, top, width, height, color),
                PendingDisposal::Restore {
                    left,
                    top,
                    width,
                    height,
                    pixels,
                } => restore_rect(&mut canvas, canvas_width, left, top, width, height, &pixels),
            }
        }

        // 处置动作基于“本帧绘制前”的画布与处置区域计算（PIL 在 seek 下一帧前应用）。
        let rect = clip_rect(
            frame.left,
            frame.top,
            frame.width,
            frame.height,
            canvas_width,
            canvas_height,
        );
        pending = match frame.disposal {
            DisposalMethod::Background => {
                rect.map(|(left, top, width, height)| PendingDisposal::Fill {
                    left,
                    top,
                    width,
                    height,
                    color: frame0_transparency
                        .or(frame.transparent)
                        .unwrap_or(background),
                })
            }
            DisposalMethod::Previous => {
                rect.map(|(left, top, width, height)| PendingDisposal::Restore {
                    left,
                    top,
                    width,
                    height,
                    pixels: crop_rect(&canvas, canvas_width, left, top, width, height),
                })
            }
            _ => None,
        };

        paste_gif_frame(&mut canvas, canvas_width, frame);
        output.push(canvas.clone());
    }
    output
}

/// 把帧矩形裁剪到画布范围内；完全越界返回 None。
fn clip_rect(
    left: usize,
    top: usize,
    rect_width: usize,
    rect_height: usize,
    canvas_width: usize,
    canvas_height: usize,
) -> Option<(usize, usize, usize, usize)> {
    if left >= canvas_width || top >= canvas_height || rect_width == 0 || rect_height == 0 {
        return None;
    }
    Some((
        left,
        top,
        rect_width.min(canvas_width - left),
        rect_height.min(canvas_height - top),
    ))
}

/// 将一帧索引叠加到画布，透明索引位置保持原值。
fn paste_gif_frame(canvas: &mut [u8], canvas_width: usize, frame: &GifFrameData) {
    let canvas_height = canvas.len() / canvas_width;
    let Some((left, top, width, height)) = clip_rect(
        frame.left,
        frame.top,
        frame.width,
        frame.height,
        canvas_width,
        canvas_height,
    ) else {
        return;
    };
    for row in 0..height {
        let source = row * frame.width;
        let target = (top + row) * canvas_width + left;
        for column in 0..width {
            let value = frame.indices[source + column];
            if frame.transparent == Some(value) {
                continue;
            }
            canvas[target + column] = value;
        }
    }
}

fn fill_rect(
    canvas: &mut [u8],
    canvas_width: usize,
    left: usize,
    top: usize,
    rect_width: usize,
    rect_height: usize,
    color: u8,
) {
    for row in 0..rect_height {
        let start = (top + row) * canvas_width + left;
        canvas[start..start + rect_width].fill(color);
    }
}

fn crop_rect(
    canvas: &[u8],
    canvas_width: usize,
    left: usize,
    top: usize,
    rect_width: usize,
    rect_height: usize,
) -> Vec<u8> {
    let mut pixels = Vec::with_capacity(rect_width * rect_height);
    for row in 0..rect_height {
        let start = (top + row) * canvas_width + left;
        pixels.extend_from_slice(&canvas[start..start + rect_width]);
    }
    pixels
}

fn restore_rect(
    canvas: &mut [u8],
    canvas_width: usize,
    left: usize,
    top: usize,
    rect_width: usize,
    rect_height: usize,
    pixels: &[u8],
) {
    for row in 0..rect_height {
        let start = (top + row) * canvas_width + left;
        let source = row * rect_width;
        canvas[start..start + rect_width].copy_from_slice(&pixels[source..source + rect_width]);
    }
}

/// 复刻官方 `normalize_gif_palette` 的索引重映射：重复颜色统一指向首次出现的索引。
///
/// 官方还会补齐 256 色调色板，但该调色板只用于保存，不参与提取，故这里只需重映射。
fn remap_duplicate_palette_indices(frames: &mut [Vec<u8>], palette: &[u8]) {
    let mut remap = [0u8; 256];
    for (index, slot) in remap.iter_mut().enumerate() {
        *slot = index as u8;
    }
    let mut first_index: HashMap<[u8; 3], u8> = HashMap::new();
    for (index, color) in palette.as_chunks::<3>().0.iter().take(256).enumerate() {
        let color = [color[0], color[1], color[2]];
        match first_index.get(&color) {
            Some(&first) => remap[index] = first,
            None => {
                first_index.insert(color, index as u8);
            }
        }
    }
    for frame in frames {
        for pixel in frame.iter_mut() {
            *pixel = remap[*pixel as usize];
        }
    }
}

/// 把 RGBA8 像素压成 RGB，复刻官方 `PIL.convert("RGB")`（直接丢弃 alpha）。
fn rgba_to_rgb(rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgba.len() / 4 * 3);
    for px in rgba.as_chunks::<4>().0 {
        out.extend_from_slice(&px[..3]);
    }
    out
}

/// 纯函数核心：从宿主字节流（RGB 像素、GIF 索引或 WAV 数据区）提取。
pub fn decode_host(host: &[u8], password: Option<&str>) -> anyhow::Result<StegpyPayload> {
    anyhow::ensure!(
        host.len() >= 8,
        "载体数据过少（{} 字节），无法承载 stegpy 数据",
        host.len()
    );

    let bits = 1u8 << ((host[0] & 0x30) >> 4);
    anyhow::ensure!(
        matches!(bits, 1 | 2 | 4),
        "stegpy 位深标记异常（bits={bits}），可能不是 stegpy 载体"
    );
    let divisor = (8 / bits) as usize;
    let mask = (1u8 << bits) - 1;

    // numpy.resize 在长度不能整除 divisor 时循环复制原数组，这里用取模复刻。
    let capacity = host.len().div_ceil(divisor);
    let mut msg = vec![0u8; capacity];
    for (k, slot) in msg.iter_mut().enumerate() {
        let mut byte = 0u8;
        for (i, shift) in (0..divisor).enumerate() {
            let index = i + k * divisor;
            let value = host[index % host.len()];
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
    fn extracts_gif_plain_sample() {
        let raw = std::fs::read(sample("stegpy_gif_plain.gif")).expect("读取 GIF 样本");
        let payload = extract_gif(&raw, None).expect("GIF 明文样本应可提取");
        assert_eq!(payload.bits, 2);
        assert!(!payload.encrypted);
        assert_eq!(payload.filename, None);
        assert_eq!(payload.data, b"STEGPY_GIF_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_gif_encrypted_sample() {
        let raw = std::fs::read(sample("stegpy_gif_encrypted.gif")).expect("读取 GIF 样本");
        let payload = extract_gif(&raw, Some("ctf123")).expect("GIF 加密样本应可解密");
        assert!(payload.encrypted);
        assert_eq!(payload.data, b"STEGPY_GIF_ENCRYPTED_2026\n");
    }

    #[test]
    fn extracts_gif_bits4_sample() {
        let raw = std::fs::read(sample("stegpy_gif_bits4.gif")).expect("读取 GIF 样本");
        let payload = extract_gif(&raw, None).expect("GIF bits=4 样本应可提取");
        assert_eq!(payload.bits, 4);
        assert_eq!(payload.data, b"STEGPY_GIF_BITS4_2026\n");
    }

    #[test]
    fn extracts_gif_multiframe_bits1_sample() {
        let raw = std::fs::read(sample("stegpy_gif_multiframe.gif")).expect("读取跨帧 GIF 样本");
        let payload = extract_gif(&raw, None).expect("跨帧 GIF 样本应可提取");
        assert_eq!(payload.bits, 1);
        let mut expected = b"GIF-MULTIFRAME-".to_vec();
        expected.extend("0123456789".repeat(18).bytes());
        assert_eq!(payload.data, expected);
    }

    #[test]
    fn extracts_webp_plain_sample() {
        let raw = std::fs::read(sample("stegpy_webp_plain.webp")).expect("读取 WebP 样本");
        let payload = extract_webp(&raw, None).expect("WebP 明文样本应可提取");
        assert_eq!(payload.bits, 2);
        assert_eq!(payload.data, b"STEGPY_WEBP_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_webp_encrypted_sample() {
        let raw = std::fs::read(sample("stegpy_webp_encrypted.webp")).expect("读取 WebP 样本");
        let payload = extract_webp(&raw, Some("ctf123")).expect("WebP 加密样本应可解密");
        assert!(payload.encrypted);
        assert_eq!(payload.data, b"STEGPY_WEBP_ENCRYPTED_2026\n");
    }

    #[test]
    fn extracts_wav_plain_sample() {
        let raw = std::fs::read(sample("stegpy_wav_plain.wav")).expect("读取 WAV 样本");
        let payload = extract_wav(&raw, None).expect("WAV 明文样本应可提取");
        assert_eq!(payload.bits, 2);
        assert_eq!(payload.data, b"STEGPY_WAV_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_wav_encrypted_sample() {
        let raw = std::fs::read(sample("stegpy_wav_encrypted.wav")).expect("读取 WAV 样本");
        let payload = extract_wav(&raw, Some("ctf123")).expect("WAV 加密样本应可解密");
        assert!(payload.encrypted);
        assert_eq!(payload.data, b"STEGPY_WAV_ENCRYPTED_2026\n");
    }

    #[test]
    fn wav_shorter_than_header_is_rejected() {
        let raw = vec![0u8; WAV_HEADER_LEN];
        let err = extract_wav(&raw, None).unwrap_err().to_string();
        assert!(err.contains("10000"), "实际：{err}");
    }

    #[test]
    fn gif_with_local_palette_is_rejected() {
        let mut bytes = Vec::new();
        {
            let mut encoder =
                gif::Encoder::new(&mut bytes, 2, 2, &[0, 0, 0, 255, 255, 255]).expect("创建 GIF");
            let frame = gif::Frame {
                width: 2,
                height: 2,
                buffer: std::borrow::Cow::Owned(vec![0, 1, 1, 0]),
                palette: Some(vec![0, 0, 0, 255, 255, 255]),
                ..Default::default()
            };
            encoder.write_frame(&frame).expect("写入 GIF 帧");
        }
        let err = extract_gif(&bytes, None).unwrap_err().to_string();
        assert!(err.contains("局部调色板"), "实际：{err}");
    }

    #[test]
    fn duplicate_palette_indices_are_remapped() {
        let mut frames = vec![vec![0u8, 1, 2, 3]];
        let palette = [10, 20, 30, 40, 50, 60, 10, 20, 30, 70, 80, 90];
        remap_duplicate_palette_indices(&mut frames, &palette);
        assert_eq!(frames[0], vec![0, 1, 0, 3]);
    }

    fn gif_frame(
        left: usize,
        top: usize,
        width: usize,
        height: usize,
        disposal: DisposalMethod,
        transparent: Option<u8>,
        indices: Vec<u8>,
    ) -> GifFrameData {
        GifFrameData {
            left,
            top,
            width,
            height,
            disposal,
            transparent,
            indices,
        }
    }

    #[test]
    fn gif_composite_applies_transparency_and_background_disposal() {
        let frames = vec![
            gif_frame(
                0,
                0,
                4,
                2,
                DisposalMethod::Keep,
                None,
                vec![1, 1, 1, 1, 2, 2, 2, 2],
            ),
            gif_frame(1, 0, 2, 1, DisposalMethod::Background, Some(3), vec![3, 4]),
            gif_frame(0, 1, 1, 1, DisposalMethod::Keep, None, vec![6]),
        ];
        let output = composite_gif_frames(4, 2, 0, None, &frames);
        assert_eq!(output[0], vec![1, 1, 1, 1, 2, 2, 2, 2]);
        // 透明索引 3 不覆盖画布，4 正常写入
        assert_eq!(output[1], vec![1, 1, 4, 1, 2, 2, 2, 2]);
        // 第三帧绘制前，把第二帧区域填充为处置色（透明索引 3）
        assert_eq!(output[2], vec![1, 3, 3, 1, 6, 2, 2, 2]);
    }

    #[test]
    fn gif_composite_restores_previous_frame() {
        let frames = vec![
            gif_frame(0, 0, 2, 2, DisposalMethod::Keep, None, vec![1, 1, 1, 1]),
            gif_frame(0, 0, 1, 1, DisposalMethod::Previous, None, vec![5]),
            gif_frame(1, 1, 1, 1, DisposalMethod::Keep, None, vec![7]),
        ];
        let output = composite_gif_frames(2, 2, 0, None, &frames);
        assert_eq!(output[0], vec![1, 1, 1, 1]);
        assert_eq!(output[1], vec![5, 1, 1, 1]);
        // 绘制第三帧前恢复第二帧区域，再写入 (1,1)
        assert_eq!(output[2], vec![1, 1, 1, 7]);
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
