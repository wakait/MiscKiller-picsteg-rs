//! OutGuess 0.2（Niels Provos）JPEG/PNM 隐写提取。
//!
//! 实现依据官方 `outguess-0.2` 源码逐字节复刻，不依赖闭源或第三方提取器：
//!
//! ## 载体位集合
//! - JPEG：OutGuess 通过 patched libjpeg 在解码每个 DCT 块时回调 `steg_use_bit`：按
//!   libjpeg 的 MCU 顺序（MCU 行 → MCU 列 → 扫描内分量 → 分量内块行/块列）遍历每个
//!   块的自然序系数 `k=0..63`，跳过值为 `0` 与 `+1` 的系数，其余系数取奇偶位
//!   （`coef & 1`）作为一个可用载体位。渐进式/多扫描 JPEG 不会走该回调，因此明确拒绝。
//! - PNM：官方 `bitmap_from_pnm` 直接把 `x*y*depth` 个图像字节的最低比特依次作为载体
//!   位（行优先；PPM 每像素 R,G,B），支持 P2/P3/P5/P6（官方仅按 `.ppm` 扩展名路由，
//!   PGM 内容需使用 `.ppm` 文件名才能被官方工具处理）。
//!
//! ## 迭代器与加密
//! - 迭代器：`ARC4(MD5("Seeding" || key))`，初始位置 `getword() % 32`，之后以
//!   `getword() % skipmod + 1` 前进；头部读完后用头部的 16-bit seed 对 ARC4 加盐。
//! - 载荷流：`ARC4(MD5("Encryption" || key))`，头部与载荷各自从同一初始状态起算。
//! - 头部：4 字节（可选 Golay 编码），内容为 `seed u16 LE` + 编码后载荷长度 `u16 LE`。
//! - 可选 `-e`：每 12 bit 数据编码为 23 bit 的 (23,12,7) Golay 码，可纠正 3 bit 错误。
//!
//! ## 能力边界
//! - JPEG 仅支持 baseline/extended sequential 单扫描（OutGuess 0.2 的 patched 解码
//!   回调只在该路径生效）；PNM 支持 P2/P3/P5/P6。
//! - 载荷没有魔数或校验和，错误口令通常因长度越界报错，但也可能解出随机字节；本工具
//!   与官方一致，不对"看起来像明文"做额外判定。
//! - 使用 `-e` 生成的样本必须显式指定 ECC 模式，否则头部长度/解码方式不同。
//! - OutGuess 0.2 的最后一个字节可能越过可用位末尾并读取未初始化堆内存；本工具以 0
//!   补齐，末字节可能与官方 GUI 不一致。

use anyhow::{Result, anyhow, bail, ensure};
use libjpeg_turbo_rs::{JpegCoefficients, read_coefficients};
use std::sync::OnceLock;

use crate::steghidecrack::ZIGZAG;

/// 未提供口令时官方使用的默认 key。
const DEFAULT_KEY: &str = "Default key";
/// 迭代器初始跳过模数。
const INIT_SKIPMOD: u32 = 32;
/// Golay 码字位数。
const GOLAY_CODEBITS: usize = 23;
/// Golay 数据位数。
const GOLAY_DATABITS: usize = 12;

/// OutGuess 提取结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutguessPayload {
    /// 隐藏的原始字节（OutGuess 不保存文件名）。
    pub data: Vec<u8>,
    /// 是否按 Golay ECC 模式解码。
    pub ecc: bool,
}

/// 从 JPEG 或 PNM 原始字节提取 OutGuess 0.2 载荷。
///
/// `password` 为 `-k` 指定的 key，缺省使用官方默认值 `Default key`；
/// `ecc` 对应官方 `-e`（Golay 纠错），必须与嵌入时一致。
pub fn extract(raw: &[u8], password: Option<&str>, ecc: bool) -> Result<OutguessPayload> {
    let bits = if raw.len() >= 2 && raw.starts_with(&[0xFF, 0xD8]) {
        let scan_order = analyze_jpeg(raw)?;
        let coefficients =
            read_coefficients(raw).map_err(|e| anyhow!("解析 JPEG DCT 系数失败：{e}"))?;
        collect_usable_bits(&coefficients, &scan_order)?
    } else if is_pnm(raw) {
        parse_pnm_bits(raw)?
    } else {
        bail!("OutGuess 仅支持 JPEG 或 PNM（P2/P3/P5/P6）输入");
    };
    ensure!(!bits.is_empty(), "载体中没有 OutGuess 可用的承载位");
    extract_from_bits(&bits, password, ecc)
}

/// 复刻官方 `-x` 的第二数据集 key 派生顺序：`key`、`key1`、`key2`、…、`keyN`。
///
/// 官方在 `-K key2 -x N` 时依次尝试 `key2`、`key2+"1"` … `key2+"N"`，取第一个能
/// 成功嵌入的 key；提取时按同一顺序尝试即可命中。
pub fn derived_keys(key: &str, derive: usize) -> Vec<String> {
    let mut keys = Vec::with_capacity(derive.saturating_add(1));
    keys.push(key.to_string());
    for index in 1..=derive {
        keys.push(format!("{key}{index}"));
    }
    keys
}

/// 用第二数据集 key 及其 `-x` 派生候选逐个尝试，返回命中的 key 与载荷。
///
/// 注意：OutGuess 载荷没有魔数/校验和，未使用 ECC 的错误 key 也可能偶然通过头部
/// 长度检查；候选顺序与官方一致，命中即返回。
pub fn extract_with_derived_keys(
    raw: &[u8],
    key: &str,
    derive: usize,
    ecc: bool,
) -> Result<(String, OutguessPayload)> {
    ensure!(derive <= 4096, "OutGuess key 派生次数过大（上限 4096）");
    let mut last_error = None;
    for candidate in derived_keys(key, derive) {
        match extract(raw, Some(&candidate), ecc) {
            Ok(payload) => return Ok((candidate, payload)),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow!("OutGuess 第二数据集提取失败")))
}

/// 从已提取的载体位序列还原头部与载荷（JPEG/PNM 共用）。
fn extract_from_bits(bits: &[u8], password: Option<&str>, ecc: bool) -> Result<OutguessPayload> {
    let key = password.unwrap_or(DEFAULT_KEY).as_bytes();
    let mut iterator = BitIterator::new(key);
    let header_len = if ecc { golay_encoded_len(4) } else { 4 };
    let mut header = read_bytes(bits, &mut iterator, header_len)?;
    let mut header_stream = Arc4::new(b"Encryption", key);
    for byte in &mut header {
        *byte ^= header_stream.next_byte();
    }
    let header = if ecc { golay_decode(&header)? } else { header };
    ensure!(
        header.len() == 4,
        "OutGuess 头部长度异常（{} 字节），口令或 ECC 模式可能不匹配",
        header.len()
    );

    let seed = u16::from_le_bytes([header[0], header[1]]);
    let payload_len = u16::from_le_bytes([header[2], header[3]]) as usize;
    ensure!(
        payload_len > 0,
        "OutGuess 头部载荷长度为 0（口令错误或数据损坏）"
    );
    ensure!(
        payload_len <= bits.len().div_ceil(8),
        "OutGuess 载荷长度 {payload_len} 超出载体容量（口令错误或数据损坏）"
    );

    iterator.seed(seed);
    let mut payload = Vec::with_capacity(payload_len);
    let mut remaining = payload_len;
    while remaining > 0 {
        iterator.adapt(bits.len(), remaining)?;
        payload.push(iterator.read_byte(bits)?);
        remaining -= 1;
    }

    // 官方把 `tas = as` 复制在头部解码之前，载荷的 XOR 流必须从初始状态重新起算。
    let mut payload_stream = Arc4::new(b"Encryption", key);
    for byte in &mut payload {
        *byte ^= payload_stream.next_byte();
    }
    let data = if ecc {
        golay_decode(&payload)?
    } else {
        payload
    };

    Ok(OutguessPayload { data, ecc })
}

/// 判断是否为 PNM 魔数（P2/P3/P5/P6）。
fn is_pnm(raw: &[u8]) -> bool {
    raw.len() >= 2 && raw[0] == b'P' && matches!(raw[1], b'2' | b'3' | b'5' | b'6')
}

/// 复刻官方 `read_pnm`：解析 P2/P3/P5/P6，返回每个图像字节的 LSB 位序列。
///
/// 官方 `bitmap_from_pnm` 不做阈值筛选，直接把 `x*y*depth` 个图像字节的最低位
/// 依次作为载体位（行优先，PPM 每像素 R,G,B）。
fn parse_pnm_bits(raw: &[u8]) -> Result<Vec<u8>> {
    ensure!(raw.len() >= 3, "PNM 文件过短");
    ensure!(is_pnm(raw), "OutGuess 仅支持 P2/P3/P5/P6 PNM");
    let kind = raw[1];
    ensure!(
        raw[2] == b'\n',
        "PNM 魔数行格式错误（应为 P2/P3/P5/P6 后紧跟换行）"
    );
    let mut position = 3usize;

    let (width, next) = read_pnm_int(raw, position, "宽度")?;
    let (height, next) = read_pnm_int(raw, next, "高度")?;
    let (maxval, next) = read_pnm_int(raw, next, "最大值")?;
    position = next;
    ensure!(width > 1 && height > 1, "PNM 宽高必须大于 1");
    ensure!((1..=255).contains(&maxval), "PNM 最大值必须在 1..=255");

    let depth = if matches!(kind, b'2' | b'5') { 1 } else { 3 };
    let samples = width
        .checked_mul(height)
        .and_then(|value| value.checked_mul(depth))
        .ok_or_else(|| anyhow!("PNM 尺寸溢出"))?;
    ensure!(
        samples > 0 && samples <= raw.len(),
        "PNM 像素数量异常（{samples}）"
    );

    // 官方在最大值之后固定 getc 消费一个字节（标准 PNM 为单个空白）。
    ensure!(position < raw.len(), "PNM 头部截断");
    position += 1;

    let mut pixels = Vec::with_capacity(samples);
    match kind {
        b'5' | b'6' => {
            ensure!(
                raw.len() - position >= samples,
                "PNM 像素数据截断（需要 {samples} 字节）"
            );
            pixels.extend_from_slice(&raw[position..position + samples]);
        }
        _ => {
            // ASCII PNM：逐样本读取，允许样本之间出现空白与 # 注释。
            let mut cursor = position;
            for _ in 0..samples {
                let (value, next) = read_pnm_int(raw, cursor, "像素值")?;
                ensure!(value <= maxval, "PNM 像素值 {value} 超出最大值 {maxval}");
                pixels.push(value as u8);
                cursor = next;
            }
        }
    }

    Ok(pixels.iter().map(|byte| byte & 1).collect())
}

/// 跳过 PNM 空白与 `#` 注释。
fn skip_pnm_white(raw: &[u8], mut position: usize) -> usize {
    loop {
        while position < raw.len() && raw[position].is_ascii_whitespace() {
            position += 1;
        }
        if position < raw.len() && raw[position] == b'#' {
            while position < raw.len() && raw[position] != b'\n' {
                position += 1;
            }
            continue;
        }
        return position;
    }
}

/// 读取一个十进制整数，返回数值与结束位置。
fn read_pnm_int(raw: &[u8], position: usize, what: &str) -> Result<(usize, usize)> {
    let start = skip_pnm_white(raw, position);
    ensure!(start < raw.len(), "PNM {what}缺失");
    let mut end = start;
    while end < raw.len() && raw[end].is_ascii_digit() {
        end += 1;
    }
    ensure!(end > start, "PNM {what}不是十进制整数");
    let text =
        std::str::from_utf8(&raw[start..end]).map_err(|_| anyhow!("PNM {what}不是合法 ASCII"))?;
    let value = text
        .parse::<usize>()
        .map_err(|_| anyhow!("PNM {what}数值溢出"))?;
    Ok((value, end))
}

/// 解析 JPEG 标记，校验 OutGuess 支持的编码类型并返回 SOS 扫描分量顺序。
fn analyze_jpeg(raw: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 2usize;
    let mut sof: Option<u8> = None;
    let mut scan_order: Option<Vec<u8>> = None;
    let mut sos_count = 0usize;

    while pos + 1 < raw.len() {
        if raw[pos] != 0xFF {
            pos += 1;
            continue;
        }
        let mut marker_pos = pos + 1;
        while marker_pos < raw.len() && raw[marker_pos] == 0xFF {
            marker_pos += 1;
        }
        ensure!(marker_pos < raw.len(), "JPEG 标记截断");
        let marker = raw[marker_pos];
        pos = marker_pos + 1;

        if marker == 0x00 {
            continue;
        }
        if marker == 0xD9 {
            break;
        }
        if marker == 0xD8 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }

        ensure!(pos + 2 <= raw.len(), "JPEG 段长度截断");
        let len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        ensure!(len >= 2 && pos + len <= raw.len(), "JPEG 段长度非法");
        let segment = &raw[pos + 2..pos + len];

        if is_sof_marker(marker) {
            sof = Some(marker);
        }
        if marker == 0xDA {
            sos_count += 1;
            ensure!(
                sos_count == 1,
                "OutGuess 0.2 仅支持单扫描 JPEG（发现多个 SOS）"
            );
            ensure!(!segment.is_empty(), "JPEG SOS 段过短");
            let components = segment[0] as usize;
            ensure!(
                components > 0 && segment.len() > components * 2,
                "JPEG SOS 组件表截断"
            );
            let mut order = Vec::with_capacity(components);
            for index in 0..components {
                order.push(segment[1 + index * 2]);
            }
            scan_order = Some(order);
            pos += len;
            // 跳过熵编码数据：FF00 为填充，FFD0-FFD7 为重启标记，其余 FFxx 是下一标记。
            while pos + 1 < raw.len() {
                if raw[pos] == 0xFF {
                    let next = raw[pos + 1];
                    if next == 0x00 || (0xD0..=0xD7).contains(&next) {
                        pos += 2;
                        continue;
                    }
                    break;
                }
                pos += 1;
            }
            continue;
        }

        pos += len;
    }

    match sof {
        Some(0xC0) | Some(0xC1) => {}
        Some(0xC2) | Some(0xC6) | Some(0xCA) | Some(0xCE) => {
            bail!("OutGuess 0.2 不支持渐进式 JPEG")
        }
        Some(0xC9) | Some(0xCB) | Some(0xCD) | Some(0xCF) => {
            bail!("OutGuess 0.2 不支持算术编码 JPEG")
        }
        Some(_) => bail!("OutGuess 0.2 不支持该 JPEG 帧类型"),
        None => bail!("JPEG 中未找到 SOF 头"),
    }
    ensure!(sos_count == 1, "OutGuess 0.2 仅支持单扫描 JPEG");
    let order = scan_order.ok_or_else(|| anyhow!("JPEG 中未找到 SOS 头"))?;
    ensure!(!order.is_empty(), "JPEG 扫描分量列表为空");
    Ok(order)
}

fn is_sof_marker(marker: u8) -> bool {
    matches!(
        marker,
        0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC5 | 0xC6 | 0xC7 | 0xC9 | 0xCA | 0xCB | 0xCD | 0xCE | 0xCF
    )
}

/// 按 OutGuess 的 MCU 顺序收集每个可用 DCT 系数的奇偶位。
fn collect_usable_bits(coefficients: &JpegCoefficients, scan_order: &[u8]) -> Result<Vec<u8>> {
    let width = coefficients.width as usize;
    let height = coefficients.height as usize;
    ensure!(width > 0 && height > 0, "JPEG 尺寸异常");

    let mut ordered = Vec::with_capacity(scan_order.len());
    for &id in scan_order {
        let component = coefficients
            .components
            .iter()
            .find(|component| component.component_id == id)
            .ok_or_else(|| anyhow!("JPEG SOS 引用了不存在的分量 id={id}"))?;
        ordered.push(component);
    }

    let max_h = ordered
        .iter()
        .map(|component| component.h_sampling as usize)
        .max()
        .unwrap_or(1)
        .max(1);
    let max_v = ordered
        .iter()
        .map(|component| component.v_sampling as usize)
        .max()
        .unwrap_or(1)
        .max(1);
    let mcus_x = width.div_ceil(max_h * 8);
    let mcus_y = height.div_ceil(max_v * 8);

    let inverse = zigzag_inverse();
    let mut bits = Vec::new();
    for mcu_y in 0..mcus_y {
        for mcu_x in 0..mcus_x {
            for component in &ordered {
                let h = component.h_sampling.max(1) as usize;
                let v = component.v_sampling.max(1) as usize;
                // libjpeg 的真实块数按图像尺寸计算；blocks_x/blocks_y 可能含 MCU 补齐块。
                let real_bx = (width * h).div_ceil(max_h * 8);
                let real_by = (height * v).div_ceil(max_v * 8);
                for block_y_offset in 0..v {
                    let block_y = mcu_y * v + block_y_offset;
                    if block_y >= real_by {
                        continue;
                    }
                    for block_x_offset in 0..h {
                        let block_x = mcu_x * h + block_x_offset;
                        if block_x >= real_bx {
                            continue;
                        }
                        let index = block_y * component.blocks_x + block_x;
                        let block = component
                            .blocks
                            .get(index)
                            .ok_or_else(|| anyhow!("JPEG 系数块索引越界（index={index}）"))?;
                        for natural in 0..64 {
                            let coefficient = block[inverse[natural]];
                            if coefficient == 0 || coefficient == 1 {
                                continue;
                            }
                            bits.push((coefficient as u16 & 1) as u8);
                        }
                    }
                }
            }
        }
    }
    Ok(bits)
}

/// 自然序索引 → libjpeg-turbo-rs 块的 zigzag 序索引。
fn zigzag_inverse() -> &'static [usize; 64] {
    static INVERSE: OnceLock<[usize; 64]> = OnceLock::new();
    INVERSE.get_or_init(|| {
        let mut inverse = [0usize; 64];
        for (zigzag_position, &natural_position) in ZIGZAG.iter().enumerate() {
            inverse[natural_position] = zigzag_position;
        }
        inverse
    })
}

/// 迭代器：按 OutGuess 规则在载体位序列上前进。
struct BitIterator {
    arc: Arc4,
    skipmod: u32,
    position: usize,
}

impl BitIterator {
    fn new(key: &[u8]) -> Self {
        let mut arc = Arc4::new(b"Seeding", key);
        let position = (arc.next_word() % INIT_SKIPMOD) as usize;
        Self {
            arc,
            skipmod: INIT_SKIPMOD,
            position,
        }
    }

    fn next(&mut self) {
        let step = (self.arc.next_word() % self.skipmod) as usize + 1;
        self.position += step;
    }

    fn read_byte(&mut self, bits: &[u8]) -> Result<u8> {
        let mut value = 0u8;
        for shift in 0..8 {
            // OutGuess 0.2 在最后一个字节可能把迭代器走到可用位末尾之外；官方从
            // 未初始化堆内存读取，行为未定义。这里以 0 补齐，保证输出确定、不 panic。
            let bit = bits.get(self.position).copied().unwrap_or(0);
            value |= bit << shift;
            self.next();
        }
        Ok(value)
    }

    /// 用头部读到的 seed 对迭代器 ARC4 加盐。
    fn seed(&mut self, seed: u16) {
        self.arc.add_random(&seed.to_le_bytes());
    }

    /// 复刻 `iterator_adapt`：按剩余载荷长度调整跳过模数。
    fn adapt(&mut self, bits_len: usize, remaining: usize) -> Result<()> {
        ensure!(remaining > 0, "OutGuess 载荷长度异常");
        ensure!(
            self.position < bits_len,
            "OutGuess 载荷越界（口令错误、ECC 模式不匹配或数据损坏）"
        );
        let unit = bits_len / 32;
        ensure!(unit > 0, "载体可用位数过少，无法复刻 OutGuess 迭代器");
        let available = bits_len - self.position;
        let adjust = if available > unit {
            2.0f32
        } else {
            2.0 - (unit - available) as f32 / unit as f32
        };
        let skipmod = adjust * available as f32 / (8 * remaining) as f32;
        ensure!(
            skipmod >= 1.0,
            "OutGuess 迭代器步长为 0（载体容量不足或数据损坏）"
        );
        self.skipmod = skipmod as u32;
        Ok(())
    }
}

/// 读取指定字节数，每个字节按 LSB-first 从迭代器位置取 8 个载体位。
fn read_bytes(bits: &[u8], iterator: &mut BitIterator, count: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(iterator.read_byte(bits)?);
    }
    Ok(out)
}

/// ARC4 流（OpenBSD 实现），密钥为 `MD5(label || key)`。
struct Arc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl Arc4 {
    fn new(label: &[u8], key: &[u8]) -> Self {
        let mut context = md5::Context::new();
        context.consume(label);
        context.consume(key);
        let digest = context.finalize();
        let mut arc = Self {
            state: [0u8; 256],
            i: 0,
            j: 0,
        };
        for (index, slot) in arc.state.iter_mut().enumerate() {
            *slot = index as u8;
        }
        arc.add_random(&digest[..]);
        arc
    }

    fn next_byte(&mut self) -> u8 {
        self.i = self.i.wrapping_add(1);
        let si = self.state[self.i as usize];
        self.j = self.j.wrapping_add(si);
        let sj = self.state[self.j as usize];
        self.state[self.i as usize] = sj;
        self.state[self.j as usize] = si;
        self.state[si.wrapping_add(sj) as usize]
    }

    fn next_word(&mut self) -> u32 {
        ((self.next_byte() as u32) << 24)
            | ((self.next_byte() as u32) << 16)
            | ((self.next_byte() as u32) << 8)
            | self.next_byte() as u32
    }

    /// 复刻 `arc4_addrandom`：在已有状态上做一轮 KSA 混合。
    fn add_random(&mut self, data: &[u8]) {
        debug_assert!(!data.is_empty());
        self.i = self.i.wrapping_sub(1);
        for index in 0..256 {
            self.i = self.i.wrapping_add(1);
            let si = self.state[self.i as usize];
            self.j = self
                .j
                .wrapping_add(si)
                .wrapping_add(data[index % data.len()]);
            self.state[self.i as usize] = self.state[self.j as usize];
            self.state[self.j as usize] = si;
        }
    }
}

/// (23,12,7) Golay 码的编码/解码表。
struct GolayTables {
    /// 编码表仅供测试构造样本使用；提取只依赖解码表。
    #[allow(dead_code)]
    encoding: [u32; 4096],
    decoding: [u32; 2048],
}

fn golay() -> &'static GolayTables {
    static TABLES: OnceLock<GolayTables> = OnceLock::new();
    TABLES.get_or_init(build_golay_tables)
}

fn build_golay_tables() -> GolayTables {
    let mut encoding = [0u32; 4096];
    for pattern in 0..4096u32 {
        let shifted = pattern << 11;
        encoding[pattern as usize] = shifted + get_syndrome(shifted);
    }

    let mut decoding = [0u32; 2048];
    decoding[0] = 0;
    // 1 bit 错误
    decoding[get_syndrome(1) as usize] = 1;
    let mut pattern = 1u32;
    for _ in 2..=23 {
        pattern <<= 1;
        decoding[get_syndrome(pattern) as usize] = pattern;
    }
    // 2 bit 错误
    for first in 0..23 {
        for second in (first + 1)..23 {
            let pattern = (1u32 << first) | (1u32 << second);
            decoding[get_syndrome(pattern) as usize] = pattern;
        }
    }
    // 3 bit 错误
    for first in 0..23 {
        for second in (first + 1)..23 {
            for third in (second + 1)..23 {
                let pattern = (1u32 << first) | (1u32 << second) | (1u32 << third);
                decoding[get_syndrome(pattern) as usize] = pattern;
            }
        }
    }

    GolayTables { encoding, decoding }
}

/// 复刻官方 `get_syndrome`：对生成多项式 `g(x)=0x0c75` 取余。
fn get_syndrome(mut pattern: u32) -> u32 {
    let mut aux = 0x0040_0000u32;
    if pattern >= 0x0000_0800 {
        while pattern & 0xffff_f800 != 0 {
            while aux & pattern == 0 {
                aux >>= 1;
            }
            pattern ^= (aux / 0x800) * 0x0c75;
        }
    }
    pattern
}

fn golay_decode_word(word: u32) -> u32 {
    let masked = word & 0x007f_ffff;
    masked ^ golay().decoding[get_syndrome(masked) as usize]
}

/// 官方 ECC 编码后的长度：先按 3 字节补齐（即使已整除也补 3），再 12→23 位扩展。
fn golay_encoded_len(len: usize) -> usize {
    let padded = len + (3 - len % 3);
    (padded * 8 / GOLAY_DATABITS * GOLAY_CODEBITS).div_ceil(8)
}

/// 复刻官方 `decode_data` 的 Golay 解码与自描述填充校验。
fn golay_decode(encoded: &[u8]) -> Result<Vec<u8>> {
    ensure!(!encoded.is_empty(), "Golay 编码数据为空");
    let encoded_len = encoded.len();
    let decoded_len = encoded_len * GOLAY_DATABITS / GOLAY_CODEBITS;
    ensure!(decoded_len > 0, "Golay 编码数据过短");

    let mut data = vec![0u8; decoded_len];
    let mut encoded_word = 0u32;
    let mut decoded_word = 0u32;
    let mut input_bits = 0u32;
    let mut output_bits = 0u32;
    let mut source = 0usize;
    let mut target = 0usize;

    while source < encoded_len && target < decoded_len {
        while output_bits < GOLAY_CODEBITS as u32 {
            ensure!(source < encoded_len, "Golay 编码数据不足");
            encoded_word |= (encoded[source] as u32) << output_bits;
            source += 1;
            output_bits += 8;
        }
        let corrected = golay_decode_word(encoded_word & 0x007f_ffff);
        decoded_word |= (corrected >> (GOLAY_CODEBITS - GOLAY_DATABITS)) << input_bits;
        input_bits += GOLAY_DATABITS as u32;
        encoded_word >>= GOLAY_CODEBITS;
        output_bits -= GOLAY_CODEBITS as u32;
        while input_bits >= 8 {
            ensure!(target < decoded_len, "Golay 解码溢出");
            data[target] = (decoded_word & 0xff) as u8;
            target += 1;
            decoded_word >>= 8;
            input_bits -= 8;
        }
    }
    ensure!(target == decoded_len, "Golay 解码长度异常");

    let padding = data[decoded_len - 1] as usize;
    ensure!(
        padding <= 2,
        "Golay 填充标记异常（口令错误、ECC 模式不匹配或数据损坏）"
    );
    for index in (0..=padding).rev() {
        ensure!(
            data[decoded_len - 1 - padding + index] == index as u8,
            "Golay 填充校验失败（口令错误、ECC 模式不匹配或数据损坏）"
        );
    }
    data.truncate(decoded_len - padding - 1);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn sample(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("samples/outguess")
            .join(name)
    }

    fn read_sample(name: &str) -> Vec<u8> {
        std::fs::read(sample(name)).expect("读取 OutGuess 样本")
    }

    #[test]
    fn extracts_key_sample() {
        let raw = read_sample("outguess_key.jpg");
        let payload = extract(&raw, Some("ctfkey"), false).expect("key 样本应可提取");
        assert!(!payload.ecc);
        assert_eq!(payload.data, b"OUTGUESS_SECRET_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_default_key_sample() {
        let raw = read_sample("outguess_default.jpg");
        let payload = extract(&raw, None, false).expect("默认 key 样本应可提取");
        assert_eq!(payload.data, b"OUTGUESS_DEFAULT_KEY_2026\n");
    }

    #[test]
    fn extracts_ecc_sample() {
        let raw = read_sample("outguess_ecc.jpg");
        let payload = extract(&raw, Some("ctfkey"), true).expect("ECC 样本应可提取");
        assert!(payload.ecc);
        assert_eq!(payload.data, b"OUTGUESS_ECC_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_binary_sample() {
        let raw = read_sample("outguess_binary.jpg");
        let payload = extract(&raw, Some("ctfkey"), false).expect("二进制样本应可提取");
        let expected: Vec<u8> = (1u8..=64).collect();
        assert_eq!(payload.data, expected);
    }

    #[test]
    fn usable_bitmap_matches_official_count() {
        let raw = read_sample("outguess_key.jpg");
        let scan_order = analyze_jpeg(&raw).expect("解析 JPEG");
        let coefficients = read_coefficients(&raw).expect("读取系数");
        let bits = collect_usable_bits(&coefficients, &scan_order).expect("收集位集合");
        assert_eq!(bits.len(), 46_769);
    }

    #[test]
    fn extracts_edge_dimension_sample() {
        let raw = read_sample("outguess_edge.jpg");
        let payload = extract(&raw, Some("edgekey2"), false).expect("奇数尺寸样本应可提取");
        assert_eq!(payload.data, b"OUTGUESS_EDGE_PAYLOAD_2026\n");
    }

    #[test]
    fn edge_usable_bitmap_matches_official_count() {
        let raw = read_sample("outguess_edge.jpg");
        let scan_order = analyze_jpeg(&raw).expect("解析 JPEG");
        let coefficients = read_coefficients(&raw).expect("读取系数");
        let bits = collect_usable_bits(&coefficients, &scan_order).expect("收集位集合");
        assert_eq!(bits.len(), 55_133);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let raw = read_sample("outguess_key.jpg");
        let err = extract(&raw, Some("wrong-key"), false)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("载荷长度") || err.contains("越界") || err.contains("头部"),
            "实际：{err}"
        );
    }

    #[test]
    fn non_jpeg_is_rejected() {
        let err = extract(b"not a jpeg", None, false).unwrap_err().to_string();
        assert!(err.contains("JPEG"), "实际：{err}");
    }

    /// 测试用 Golay 编码器：复刻官方 `encode_data` 的 12→23 位展开与自描述填充。
    fn encode_golay_for_test(data: &[u8]) -> Vec<u8> {
        let tables = golay();
        let original_len = data.len();
        let padded_len = original_len + (3 - original_len % 3);
        let mut padded = data.to_vec();
        for index in original_len..padded_len {
            padded.push((index - original_len) as u8);
        }
        let mut encoded = Vec::new();
        let mut code = 0u64;
        let mut length = 0u32;
        for chunk in padded.chunks(3) {
            let mut value = chunk[0] as u32 | ((chunk[1] as u32) << 8) | ((chunk[2] as u32) << 16);
            for _ in 0..2 {
                code |= (tables.encoding[(value & 0xfff) as usize] as u64) << length;
                length += GOLAY_CODEBITS as u32;
                value >>= 12;
                while length >= 8 {
                    encoded.push((code & 0xff) as u8);
                    code >>= 8;
                    length -= 8;
                }
            }
        }
        if length > 0 {
            encoded.push((code & 0xff) as u8);
        }
        encoded
    }

    #[test]
    fn golay_padding_is_validated() {
        let encoded = encode_golay_for_test(&[0x42, 0x43, 0x44]);
        let decoded = golay_decode(&encoded).expect("合法 Golay 数据应可解码");
        assert_eq!(decoded, vec![0x42, 0x43, 0x44]);
    }

    #[test]
    fn golay_corrects_three_errors() {
        let expected = vec![0x42u8, 0x43, 0x44, 0x45];
        let mut encoded = encode_golay_for_test(&expected);
        // 在三个不同码字中各翻转 1 bit，总计 3 bit 错误。
        encoded[0] ^= 1 << 0;
        encoded[3] ^= 1 << 0;
        encoded[6] ^= 1 << 0;
        let decoded = golay_decode(&encoded).expect("3 bit 错误应可纠正");
        assert_eq!(decoded, expected);
    }

    #[test]
    fn golay_lengths_match_official_samples() {
        assert_eq!(golay_encoded_len(4), 12);
        assert_eq!(golay_encoded_len(26), 52);
    }

    #[test]
    fn rejects_progressive_jpeg() {
        // 最小 SOI + SOF2 + SOS + EOI：只需通过标记解析即可触发渐进式拒绝。
        let mut data = vec![0xFF, 0xD8];
        data.extend_from_slice(&[
            0xFF, 0xC2, 0x00, 0x0B, 0x08, 0x00, 0x08, 0x00, 0x08, 0x01, 0x01, 0x11, 0x00,
        ]);
        data.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        data.extend_from_slice(&[0xFF, 0xD9]);
        let err = extract(&data, None, false).unwrap_err().to_string();
        assert!(err.contains("渐进式"), "实际：{err}");
    }

    #[test]
    fn extracts_pnm_sample() {
        let raw = read_sample("outguess_pnm.ppm");
        let payload = extract(&raw, Some("ctfkey"), false).expect("PNM 彩色样本应可提取");
        assert_eq!(payload.data, b"OUTGUESS_PNM_PAYLOAD_2026\n");
    }

    #[test]
    fn extracts_pnm_gray_sample() {
        let raw = read_sample("outguess_pnm_gray.ppm");
        let payload = extract(&raw, Some("ctfkey"), false).expect("PNM 灰度样本应可提取");
        assert_eq!(payload.data, b"OUTGUESS_PNM_GRAY_2026\n");
    }

    #[test]
    fn extracts_pnm_ecc_sample() {
        let raw = read_sample("outguess_pnm_ecc.ppm");
        let payload = extract(&raw, Some("ctfkey"), true).expect("PNM ECC 样本应可提取");
        assert!(payload.ecc);
        assert_eq!(payload.data, b"OUTGUESS_PNM_ECC_2026\n");
    }

    #[test]
    fn pnm_bitmaps_match_official_sha256() {
        use sha2::{Digest, Sha256};
        let cases = [
            (
                "outguess_pnm.ppm",
                "67bf6accfb52145425e3768252d58737736d606cfaca0458e311c146db9a55a9",
            ),
            (
                "outguess_pnm_gray.ppm",
                "323465dc0f906d4b31232c197764961087618c434f381e369e2606c9fda8ccde",
            ),
            (
                "outguess_pnm_ecc.ppm",
                "6c2029f600c9924fc274ee9a4a00bd6308e24937223c5b61defbe52ac3448bd6",
            ),
        ];
        for (name, expected) in cases {
            let bits = parse_pnm_bits(&read_sample(name)).expect("解析 PNM");
            let hex = Sha256::digest(&bits)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_eq!(hex, expected, "{name} 的 PNM 位序列与官方不一致");
        }
    }

    #[test]
    fn pnm_ascii_p3_parses_comments_and_samples() {
        let raw = b"P3\n# comment\n2 2\n255\n0 1 2 3 4 5 6 7 8 9 10 11\n";
        let bits = parse_pnm_bits(raw).expect("解析 P3");
        let expected: Vec<u8> = (0u8..12).map(|value| value & 1).collect();
        assert_eq!(bits, expected);
    }

    #[test]
    fn pnm_binary_p6_parses_pixels() {
        let mut raw = b"P6\n2 2\n255\n".to_vec();
        raw.extend(0u8..12);
        let bits = parse_pnm_bits(&raw).expect("解析 P6");
        let expected: Vec<u8> = (0u8..12).map(|value| value & 1).collect();
        assert_eq!(bits, expected);
    }

    #[test]
    fn extracts_second_dataset_from_two_dataset_sample() {
        let raw = read_sample("outguess_two.jpg");
        let first = extract(&raw, Some("ctfkey"), false).expect("主数据集应可提取");
        let second = extract(&raw, Some("secondkey"), true).expect("第二数据集应可提取");
        assert_eq!(first.data, b"OUTGUESS_SECRET_PAYLOAD_2026\n");
        assert_eq!(second.data, b"OUTGUESS_SECOND_DATASET_2026\n");
    }

    #[test]
    fn extracts_second_dataset_from_pnm_two_dataset_sample() {
        let raw = read_sample("outguess_pnm_two.ppm");
        let first = extract(&raw, Some("ctfkey"), false).expect("PNM 主数据集应可提取");
        let second = extract(&raw, Some("secondkey"), true).expect("PNM 第二数据集应可提取");
        assert_eq!(first.data, b"OUTGUESS_PNM_PAYLOAD_2026\n");
        assert_eq!(second.data, b"OUTGUESS_SECOND_DATASET_2026\n");
    }

    #[test]
    fn derived_key_search_finds_suffixed_second_key() {
        let raw = read_sample("outguess_two_derived.jpg");
        let (key, payload) =
            extract_with_derived_keys(&raw, "secondkey", 1, true).expect("派生 key 应命中");
        assert_eq!(key, "secondkey1");
        assert_eq!(payload.data, b"OUTGUESS_SECOND_DATASET_2026\n");
    }

    #[test]
    fn derived_keys_match_official_order() {
        assert_eq!(derived_keys("secondkey", 0), vec!["secondkey"]);
        assert_eq!(
            derived_keys("secondkey", 2),
            vec!["secondkey", "secondkey1", "secondkey2"]
        );
    }

    #[test]
    fn edge_bitmap_matches_official_sha256() {
        use sha2::{Digest, Sha256};
        let raw = read_sample("outguess_edge.jpg");
        let scan_order = analyze_jpeg(&raw).expect("解析 JPEG");
        let coefficients = read_coefficients(&raw).expect("读取系数");
        let bits = collect_usable_bits(&coefficients, &scan_order).expect("收集位集合");
        let digest = Sha256::digest(&bits);
        let hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(
            hex, "fdad136a840b07a337efcc6fa2f19d898d9b4d19939cfca02a2f8d13fc862b84",
            "边缘块的系数遍历顺序与官方 patched libjpeg 不一致"
        );
    }
}
