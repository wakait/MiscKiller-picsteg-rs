//! JPEG F5 隐写确定性提取（Andreas Westfeld 参考实现）。
//!
//! F5 与 JSteg 都工作于量化后 DCT 交流系数，但 F5 有三点本质差异：
//! 1. **系数收缩（shrinkage）**：嵌入时把非零系数绝对值减一（正数减、负数加），
//!    若因此变成 0 则该系数被丢弃，后续比特顺延到下一个可用系数；提取时只需
//!    跳过 0 值系数即可自然对齐，无需额外状态。
//! 2. **矩阵编码**：用 (1, 2^k-1, k) 码把 k 比特摊到 2^k-1 个系数上，只改其中
//!    至多一个，降低改动率。
//! 3. **口令置换**：用口令经 Java `sun.security.provider.SecureRandom`（SHA-1
//!    状态机）派生随机数，对全部系数做 Fisher-Yates 洗牌，再按洗牌顺序扫描。
//!
//! 本模块严格对照参考实现 `Extract.java` / `crypt/Permutation.java` /
//! `crypt/F5Random.java` / `ortega/HuffmanDecode.decode()` 逐行复刻：
//! - 系数按 **MCU 交错顺序** 展平（MCU 行 → MCU 列 → 分量 → 分量内块），
//!   与参考解码器 `buff[pos++] = ZZ[lp]` 完全一致；libjpeg-turbo-rs 给出的块
//!   也按 zigzag 序且包含边缘 dummy 块，可直接对齐。
//! - 洗牌索引的低 6 位按参考实现的 `deZigZag` 表重映射后再取系数（保留该
//!   历史行为，不"纠正"，否则与参考样本不兼容）。
//! - 头部 32 比特按 LSB-first 累积，再用同一 PRNG 后续输出的 4 个字节异或；
//!   高 8 位除以 32 得到 k，低 23 位为载荷长度。
//! - 载荷每 8 比特打包后用 PRNG 继续异或去填充。
//!
//! 参考实现的命令行默认口令是 `abc123`；本模块对 `password = None` 沿用该
//! 默认值（F5 参考算法本身没有"无口令顺序扫描"模式，无口令时仍会洗牌）。

use anyhow::{Result, anyhow, bail};
use libjpeg_turbo_rs::{ComponentCoefficients, JpegCoefficients, read_coefficients};
use sha1::{Digest, Sha1};

/// 参考实现 `Extract.java` / `F5Random.java` 的默认口令。
const DEFAULT_PASSWORD: &str = "abc123";

/// SHA-1 摘要长度（字节），即 Java `SecureRandom` 的 `DIGEST_SIZE`。
const DIGEST_SIZE: usize = 20;

/// 每个 8x8 块的系数个数。
const BLOCK_LEN: usize = 64;

/// 参考实现 `HuffmanDecode.deZigZag` 表：自然序（行优先）下标 → zigzag 下标。
///
/// 该表在 `Extract.java` 中被用于把洗牌索引的低 6 位重映射到系数数组下标。
/// 参考实现的历史行为如此，必须原样保留才能与 F5 样本兼容。
const DE_ZIGZAG: [usize; 64] = [
    0, 1, 5, 6, 14, 15, 27, 28, 2, 4, 7, 13, 16, 26, 29, 42, 3, 8, 12, 17, 25, 30, 41, 43, 9, 11,
    18, 24, 31, 40, 44, 53, 10, 19, 23, 32, 39, 45, 52, 54, 20, 22, 33, 38, 46, 51, 55, 60, 21, 34,
    37, 47, 50, 56, 59, 61, 35, 36, 48, 49, 57, 58, 62, 63,
];

/// F5 提取结果。
#[derive(Debug, Clone)]
pub struct F5Payload {
    /// 解出的载荷字节（已去除 F5 伪随机填充并做矩阵解码）。
    pub data: Vec<u8>,
    /// 矩阵编码参数 k，即每 2^k-1 个系数承载 k 比特；0 表示参考实现的默认码。
    pub k: usize,
    /// 为解出头部与载荷而实际消费的可用系数个数（非零 AC 系数）。
    pub used_coefficients: usize,
}

/// 从 JPEG 原始字节提取 F5 载荷。
///
/// `password` 为参考实现的口令；传 `None` 时使用默认口令 `abc123`（与参考
/// 命令行一致）。返回的 [`F5Payload`] 同时给出解码所用的 k 与消费系数数。
pub fn extract(raw: &[u8], password: Option<&str>) -> Result<F5Payload> {
    let password = password.unwrap_or(DEFAULT_PASSWORD);
    extract_with_password(raw, password.as_bytes())
}

/// 带显式口令字节的提取实现（便于单测与后续口令爆破复用）。
fn extract_with_password(raw: &[u8], password: &[u8]) -> Result<F5Payload> {
    let coefficients =
        read_coefficients(raw).map_err(|e| anyhow!("解析 JPEG DCT 系数失败：{e}"))?;
    let coeff = flatten_coefficients(&coefficients)?;
    if coeff.is_empty() {
        bail!("JPEG 未包含任何 DCT 系数");
    }

    let mut random = JavaSha1Random::new(password);
    let shuffled = permutation(coeff.len(), &mut random);
    let mut reader = BitReader::new(&coeff, &shuffled);

    // 1. 读取 32 比特长度字段（LSB-first），跳过 DC 与零系数。
    let mut file_length: i32 = 0;
    let mut available_bits: u32 = 0;
    while available_bits < 32 {
        let Some(bit) = reader.next_bit() else {
            bail!("系数耗尽，未能读满 32 比特 F5 头部");
        };
        file_length |= i32::from(bit) << available_bits;
        available_bits += 1;
    }

    // 2. 用同一 PRNG 随后的 4 个字节异或去除伪随机填充。
    //    Java 的 byte 有符号，`getNextByte() << shift` 会符号扩展，故这里按 i8
    //    转换后再移位，才能复刻参考实现真正参与异或的 32 位值。
    for shift in [0, 8, 16, 24] {
        file_length ^= i32::from(random.next_byte() as i8) << shift;
    }

    // 3. 解析头：bit31..24 存 k（%32），低 23 位是载荷长度。
    let mut k = file_length >> 24;
    k %= 32;
    if k < 0 {
        bail!("F5 头部矩阵编码参数非法（k={k}），样本可能不是 F5 或口令错误");
    }
    let n = (1i32.wrapping_shl((k & 31) as u32)).wrapping_sub(1);
    let file_length = (file_length & 0x007f_ffff) as usize;

    if file_length == 0 {
        bail!("F5 头部长度字段为 0，样本可能不是 F5 或口令错误");
    }
    // 每个系数恰好被洗牌序列访问一次，可用比特总数即非零 AC 系数个数。
    let usable_total = coeff
        .iter()
        .enumerate()
        .filter(|(index, value)| index % BLOCK_LEN != 0 && **value != 0)
        .count();
    let max_bytes = usable_total / 8;
    if file_length > max_bytes {
        bail!("F5 头部声明 {file_length} 字节，超过系数容量 {max_bytes} 字节，口令或算法不匹配");
    }
    if n < 0 || n as usize > usable_total {
        bail!("F5 矩阵编码参数异常（k={k}），口令或算法不匹配");
    }

    // 4. 矩阵解码 / 默认码解码，并逐字节异或去除填充。
    let mut data = Vec::with_capacity(file_length);
    let mut extracted_byte: u8 = 0;
    let mut pending_bits: u32 = 0;

    if n > 0 {
        let n = n as usize;
        while data.len() < file_length {
            let mut hash: i32 = 0;
            for code in 1..=n {
                let Some(bit) = reader.next_bit() else {
                    bail!("系数不足，F5 载荷不完整");
                };
                if bit == 1 {
                    hash ^= code as i32;
                }
            }
            for i in 0..k {
                let bit = ((hash >> i) & 1) as u8;
                extracted_byte |= bit << pending_bits;
                pending_bits += 1;
                if pending_bits == 8 {
                    extracted_byte ^= random.next_byte();
                    data.push(extracted_byte);
                    extracted_byte = 0;
                    pending_bits = 0;
                    if data.len() == file_length {
                        break;
                    }
                }
            }
        }
    } else {
        while data.len() < file_length {
            let Some(bit) = reader.next_bit() else {
                bail!("系数不足，F5 载荷不完整");
            };
            extracted_byte |= bit << pending_bits;
            pending_bits += 1;
            if pending_bits == 8 {
                extracted_byte ^= random.next_byte();
                data.push(extracted_byte);
                extracted_byte = 0;
                pending_bits = 0;
            }
        }
    }

    Ok(F5Payload {
        data,
        k: k as usize,
        used_coefficients: reader.consumed(),
    })
}

/// 把系数按参考解码器的 **MCU 交错顺序** 展平为一维数组（块内保持 zigzag 序）。
///
/// `HuffmanDecode.decode()` 的写入顺序为：MCU 行 → MCU 列 → 分量（SOF 顺序）
/// → 该分量的 `V` 行 × `H` 列块，每块 64 个 zigzag 系数。libjpeg-turbo-rs 的
/// `blocks_x/blocks_y` 已包含 MCU 边缘补齐的 dummy 块，故可直接使用。
fn flatten_coefficients(coefficients: &JpegCoefficients) -> Result<Vec<i16>> {
    let components: &[ComponentCoefficients] = &coefficients.components;
    let Some(first) = components.first() else {
        bail!("JPEG 未包含任何分量");
    };
    let first_h = usize::from(first.h_sampling);
    let first_v = usize::from(first.v_sampling);
    if first_h == 0 || first_v == 0 {
        bail!("JPEG 分量采样因子非法（为 0）");
    }
    if first.blocks_x % first_h != 0 || first.blocks_y % first_v != 0 {
        bail!("JPEG 分量块数与其采样因子不一致");
    }
    let mcus_x = first.blocks_x / first_h;
    let mcus_y = first.blocks_y / first_v;

    let total_coeffs: usize = components.iter().map(|c| c.blocks.len() * BLOCK_LEN).sum();
    let mut out = Vec::with_capacity(total_coeffs);

    for mcu_y in 0..mcus_y {
        for mcu_x in 0..mcus_x {
            for component in components {
                let h = usize::from(component.h_sampling);
                let v = usize::from(component.v_sampling);
                for block_y in 0..v {
                    for block_x in 0..h {
                        let y = mcu_y * v + block_y;
                        let x = mcu_x * h + block_x;
                        let index = y * component.blocks_x + x;
                        let block = component.blocks.get(index).ok_or_else(|| {
                            anyhow!(
                                "JPEG 分量块索引越界（{index} >= {}）",
                                component.blocks.len()
                            )
                        })?;
                        out.extend_from_slice(block);
                    }
                }
            }
        }
    }
    Ok(out)
}

/// 顺序读取可用系数比特的游标。
///
/// 对应参考实现中"洗牌索引 → 跳过 DC（低 6 位为 0）→ `deZigZag` 重映射 →
/// 跳过零值 → 取符号感知的最低位"这一整套扫描规则。
struct BitReader<'a> {
    coeff: &'a [i16],
    shuffled: &'a [usize],
    position: usize,
    consumed: usize,
}

impl<'a> BitReader<'a> {
    fn new(coeff: &'a [i16], shuffled: &'a [usize]) -> Self {
        Self {
            coeff,
            shuffled,
            position: 0,
            consumed: 0,
        }
    }

    /// 取下一个可用系数比特；系数耗尽返回 `None`。
    fn next_bit(&mut self) -> Option<u8> {
        while self.position < self.shuffled.len() {
            let shuffled_index = self.shuffled[self.position];
            self.position += 1;

            // 每个块的第 0 个系数是 DC，参考实现直接跳过。
            let offset = shuffled_index % BLOCK_LEN;
            if offset == 0 {
                continue;
            }
            let index = shuffled_index - offset + DE_ZIGZAG[offset];
            let coefficient = *self.coeff.get(index)?;
            if coefficient == 0 {
                continue;
            }
            self.consumed += 1;
            // F5 的符号约定：正数取最低位，负数取最低位的补。
            let bit = if coefficient > 0 {
                (coefficient & 1) as u8
            } else {
                1 - ((coefficient & 1) as u8)
            };
            return Some(bit);
        }
        None
    }

    fn consumed(&self) -> usize {
        self.consumed
    }
}

/// Java `sun.security.provider.SecureRandom` 的 SHA-1 状态机复刻。
///
/// 参考实现 `F5Random` 直接调用 `engineSetSeed(password)` 与
/// `engineNextBytes(1)`，因此必须逐字节复刻其行为：
/// - 初始 `state = SHA1(password)`；
/// - 每轮 `block = SHA1(state)`，随后 `state = (state + block + 1) mod 2^160`
///   （按小端字节序逐字节相加并进位）；
/// - 每轮产出 20 字节，按顺序逐字节返回，用完后进入下一轮。
struct JavaSha1Random {
    state: [u8; DIGEST_SIZE],
    block: [u8; DIGEST_SIZE],
    block_pos: usize,
}

impl JavaSha1Random {
    fn new(password: &[u8]) -> Self {
        let mut hasher = Sha1::new();
        hasher.update(password);
        let digest = hasher.finalize();
        let mut state = [0u8; DIGEST_SIZE];
        state.copy_from_slice(&digest);
        Self {
            state,
            block: [0u8; DIGEST_SIZE],
            // 0 表示当前块尚未生成。
            block_pos: DIGEST_SIZE,
        }
    }

    fn next_byte(&mut self) -> u8 {
        if self.block_pos >= DIGEST_SIZE {
            let mut hasher = Sha1::new();
            hasher.update(self.state);
            let digest = hasher.finalize();
            self.block.copy_from_slice(&digest);
            update_state(&mut self.state, &self.block);
            self.block_pos = 0;
        }
        let byte = self.block[self.block_pos];
        self.block_pos += 1;
        byte
    }

    /// `F5Random.getNextValue`：4 字节小端组成 Java `int`，取模后保证非负。
    ///
    /// 关键细节：Java 的 `byte` 是有符号的，`getNextByte()` 返回 `int` 时会做符号
    /// 扩展；若按无符号字节拼接，得到的 32 位整数与参考实现不同，洗牌结果会全错。
    fn next_value(&mut self, max_value: usize) -> usize {
        let b0 = i32::from(self.next_byte() as i8);
        let b1 = i32::from(self.next_byte() as i8) << 8;
        let b2 = i32::from(self.next_byte() as i8) << 16;
        let b3 = i32::from(self.next_byte() as i8) << 24;
        let mut value = b0 | b1 | b2 | b3;
        let modulus = max_value as i32;
        value %= modulus;
        if value < 0 {
            value += modulus;
        }
        value as usize
    }
}

/// `state(n + 1) = (state(n) + output(n) + 1) mod 2^160`，小端字节序逐字节进位。
///
/// 必须按 Java 的**有符号 byte** 语义计算：`state[i]` / `output[i]` 读成 `int`
/// 时做符号扩展，`(byte)v` 再截断低 8 位，进位 `v >> 8` 是算术右移（可能为负）。
/// 若按无符号字节实现，前 20 字节恰好相同，但从第二轮 SHA-1 块开始就会偏离。
fn update_state(state: &mut [u8; DIGEST_SIZE], output: &[u8; DIGEST_SIZE]) {
    let mut carry: i32 = 1;
    let mut changed = false;
    for i in 0..DIGEST_SIZE {
        let sum = i32::from(state[i] as i8) + i32::from(output[i] as i8) + carry;
        let byte = (sum & 0xff) as u8;
        changed |= state[i] != byte;
        state[i] = byte;
        carry = sum >> 8;
    }
    // 参考实现保证至少有一位变化。
    if !changed {
        state[0] = state[0].wrapping_add(1);
    }
}

/// 复刻 `crypt.Permutation` 的 Fisher-Yates 洗牌（从尾部开始）。
fn permutation(size: usize, random: &mut JavaSha1Random) -> Vec<usize> {
    let mut shuffled: Vec<usize> = (0..size).collect();
    let mut max_random = size;
    for _ in 0..size {
        let random_index = random.next_value(max_random);
        max_random -= 1;
        shuffled.swap(random_index, max_random);
    }
    shuffled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_random_matches_java_reference_vectors() {
        // 期望值由参考算法（Java sun.security.provider.SecureRandom）独立实现计算。
        let mut random = JavaSha1Random::new(b"abc123");
        let got: Vec<u8> = (0..8).map(|_| random.next_byte()).collect();
        assert_eq!(got, vec![102, 145, 72, 78, 166, 181, 13, 221]);

        let mut empty = JavaSha1Random::new(b"");
        let got: Vec<u8> = (0..8).map(|_| empty.next_byte()).collect();
        assert_eq!(got, vec![190, 27, 222, 192, 170, 116, 180, 220]);
    }

    #[test]
    fn permutation_matches_java_reference() {
        // 期望值由实际运行参考 `crypt.Permutation`（JDK 21）得到。
        let mut random = JavaSha1Random::new(b"abc123");
        assert_eq!(
            permutation(10, &mut random),
            vec![9, 5, 7, 4, 2, 3, 8, 1, 0, 6]
        );
    }

    #[test]
    fn de_zigzag_is_valid_permutation() {
        let mut sorted = DE_ZIGZAG;
        sorted.sort_unstable();
        assert_eq!(sorted.to_vec(), (0..64).collect::<Vec<_>>());
        assert_eq!(&DE_ZIGZAG[..8], &[0, 1, 5, 6, 14, 15, 27, 28]);
    }

    #[test]
    fn sign_aware_bit_matches_f5_semantics() {
        // 正系数取最低位；负系数取最低位的补（与 JSteg 的绝对值 LSB 不同）。
        // 按 `deZigZag` 的映射把值放到会被依次读到的位置。
        let mut coeff = vec![0i16; 64];
        for (offset, value) in [2i16, -2, 3, -3, 4, -4].into_iter().enumerate() {
            coeff[DE_ZIGZAG[offset + 1]] = value;
        }
        let shuffled: Vec<usize> = (0..coeff.len()).collect();
        let mut reader = BitReader::new(&coeff, &shuffled);
        // 0 号是 DC 被跳过；随后 2->0, -2->1, 3->1, -3->0, 4->0, -4->1
        let got: Vec<u8> = std::iter::from_fn(|| reader.next_bit()).collect();
        assert_eq!(got, vec![0, 1, 1, 0, 0, 1]);
    }

    #[test]
    fn bit_reader_skips_dc_and_zero() {
        let mut coeff = vec![0i16; 64];
        coeff[0] = 7; // DC，应跳过
        coeff[DE_ZIGZAG[5]] = 5; // 唯一可用 AC
        let shuffled: Vec<usize> = (0..coeff.len()).collect();
        let mut reader = BitReader::new(&coeff, &shuffled);
        assert_eq!(reader.next_bit(), Some(1));
        assert_eq!(reader.next_bit(), None);
        assert_eq!(reader.consumed(), 1);
    }

    #[test]
    fn real_f5_sample_extracts_payload() {
        // 真实样本由 matthewgao/F5 参考实现生成，口令 ctf123。
        // 参考实现 `java Extract -p ctf123` 的输出为：
        //   Length of embedded file: 37 bytes
        //   (1, 127, 7) code used
        // 即 k=7、载荷 37 字节。下面逐字节核对，确保与 Java 参考实现完全一致。
        let raw = include_bytes!("../samples/f5_embedded.jpg");
        let payload = extract(raw, Some("ctf123")).expect("使用正确口令应能提取真实 F5 样本");
        let expected = b"F5_SECRET_PAYLOAD_2026_CTF_FLAG_DATA\n";

        println!(
            "F5 样本：k={} used={} len={} text={:?}",
            payload.k,
            payload.used_coefficients,
            payload.data.len(),
            String::from_utf8_lossy(&payload.data)
        );

        assert_eq!(payload.k, 7, "参考实现输出 (1, 127, 7) code used");
        assert_eq!(payload.data, expected);
        assert_eq!(payload.used_coefficients, 5493);

        // 错误口令应因头部长度不合理而报错，避免把噪声误当载荷。
        assert!(extract(raw, None).is_err());
        assert!(extract(raw, Some("abc123")).is_err());
    }
}
