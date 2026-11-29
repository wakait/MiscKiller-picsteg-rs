//! steghide JPEG 口令字典爆破（对标 stegseek 的 magic 快速校验）。
//!
//! stegseek 的核心加速思路：**不做 AES 解密、不做完整提取**，仅用口令派生的 PRNG
//! 复现 steghide 的采样路径，校验嵌在量化 DCT 系数里的 24-bit magic。每个候选口令
//! 只需 1 次 MD5 + 至多 72 次 LCG/查表，开销极低，适合大字典。
//!
//! 算法常量与流程均以 stegseek 0.6 源码为权威依据（Cracker.cc / JpegFile.cc /
//! JpegSampleValue.h / PseudoRandomSource.h / EmbData.h）：
//! - 口令经 MD5 得 16 字节摘要，按 4 个小端 u32 异或折叠为 PRNG seed；
//! - PRNG 为 32 位 LCG（模 2^32，依赖 u32 溢出）：A=1367208549，C=1；
//! - 采样数组只含**非零** DCT 系数（含直流 DC，仅跳过值为 0 的系数），嵌入值取
//!   `|系数| % 2`；
//! - 每 3 个采样（SamplesPerVertex）聚成 1 个嵌入 bit，共校验 magic 的 24 bit。
//!
//! 与 [`crate::jsteg`] 的关键差异：JSteg 跳过 DC 且跳过 0/1/-1；steghide **不跳过
//! DC、不跳过 ±1，只跳过 0**，故本模块独立构建嵌入值数组。
//!
//! 口令爆破先用 24-bit magic 快速判负，命中后再由 [`extract_steghide`] 做完整提取复核，
//! 避免 RNG 碰撞导致的假阳性。完整提取复现 Selector 置换、EmbData 头部、AES-256-CBC
//! 解密、可选 zlib 解压与 mhash CRC32 校验；仅支持 JPEG，解压声明上限为 64 MiB。
//! 未加密载体仅依赖折叠后的 32-bit seed：有 CRC32 时只能确认 seed 等价候选，
//! 不能证明字典中的原始口令唯一；无 CRC32 时连 seed 等价性也无法证明。

use libjpeg_turbo_rs::read_coefficients;
use md5::compute as md5_compute;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

/// steghide EmbData::Magic，24 bit（值 0x73688D，按 bit0=LSB 在前逐位比对）。
const MAGIC: u32 = 0x73688D;
/// magic 的比特数（EmbData::NBitsMagic）。
const N_BITS_MAGIC: usize = 24;
/// 每个顶点采样数（JpegFile::SamplesPerVertex）。
const SAMPLES_PER_VERTEX: usize = 3;
/// 嵌入值模数（JpegFile::EmbValueModulus），JPEG 下为 2。
const EMB_VALUE_MODULUS: u32 = 2;
/// 每个 8x8 块的系数数（JpegFile::CoeffPerBlock）。
const COEFF_PER_BLOCK: usize = 64;
/// LCG 乘子（PseudoRandomSource::A）。
const LCG_A: u32 = 1_367_208_549;
/// LCG 增量（PseudoRandomSource::C）。
const LCG_C: u32 = 1;
/// 2^32，浮点归一化常数，与 stegseek 字面量一致。
const TWO_POW_32: f64 = 4_294_967_296.0;
/// JPEG 魔数 FF D8 FF。
const JPEG_SIG: [u8; 3] = [0xFF, 0xD8, 0xFF];

// ---- EmbData 头部字段常量（EmbData.h / EncryptionAlgorithm.h / EncryptionMode.h）----
const ENC_ALGO_NONE: u32 = 0;
const ENC_ALGO_RIJNDAEL128: u32 = 2;
const ENC_MODE_CBC: u32 = 1;
const ENC_ALGO_BITS: usize = 5; // EncryptionAlgorithm::IRep_size
const ENC_MODE_BITS: usize = 3; // EncryptionMode::IRep_size
const N_BITS_N_PLAIN: usize = 32;
const N_BITS_N_UNCOMPRESSED: usize = 32;
const N_BITS_CRC32: usize = 32;
const AES_BLOCK_BYTES: usize = 16;
const MAX_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// 标准 JPEG zigzag 扫描表：库给出的块按 zigzag 序排列，`block[k]` 对应自然序
/// （行优先）位置 `ZIGZAG[k]`。steghide/libjpeg 处理的是自然序块，故需据此映射回去。
const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// 口令爆破命中结果；完整明文由 [`extract_steghide`] 另行提取。
#[derive(Debug, Clone)]
pub struct SteghideHit {
    /// 通过完整提取复核的候选口令
    pub password: String,
    /// 命中前累计尝试的候选口令数
    pub tried: u64,
    /// 载体未加密
    pub unencrypted: bool,
    /// 载体是否提供 CRC32 校验值
    pub has_checksum: bool,
}

/// 把 16 字节 MD5 摘要按 4 个**小端** u32 异或折叠为 PRNG seed。
///
/// 对应 stegseek `Cracker::verifyMagic(string)` 中 mhash 输出 `UWORD32 hash[4]`
/// 后逐元素异或（x86 小端）。
fn fold_digest(digest: &[u8; 16]) -> u32 {
    let (chunks, _remainder) = digest.as_chunks::<4>();
    let mut seed = 0u32;
    for chunk in chunks {
        seed ^= u32::from_le_bytes(*chunk);
    }
    seed
}

/// 由口令字节计算 steghide PRNG seed：MD5 → 小端 u32 异或折叠。
fn md5_seed(passphrase: &[u8]) -> u32 {
    fold_digest(&md5_compute(passphrase).0)
}

/// LCG 单次迭代：`seed = seed * A + C (mod 2^32)`，依赖 u32 wrapping 溢出。
fn next_lcg(seed: u32) -> u32 {
    seed.wrapping_mul(LCG_A).wrapping_add(LCG_C)
}

/// 单个量化 DCT 系数到 steghide 嵌入值的纯函数映射：`|coef| % 2`。
/// 调用方负责只对非零系数取值（零系数不进入采样数组）。
fn coef_to_embvalue(coef: i16) -> u8 {
    (coef.unsigned_abs() % 2) as u8
}

/// 遍历全部 DCT 系数构建 steghide 嵌入值数组。
///
/// 线性化顺序为 分量 → 块 → 块内 64 系数（含 block[0] 直流 DC），与 libjpeg-turbo-rs
/// 的 `components[].blocks` 布局对应；**仅跳过值为 0 的系数**。返回数组长度即
/// stegseek 的 `numSamples`。
///
/// 注意：libjpeg-turbo-rs 的块按 **zigzag 序**给出，而 steghide/libjpeg 处理的是
/// **自然序（行优先）**块，故先用 [`ZIGZAG`] 把每个块映射回自然序，否则靠后系数的
/// 奇偶性会错位（magic 仅查前 72 个采样时不易暴露，完整提取必然失败）。
fn collect_embedded_values(jpeg: &[u8]) -> anyhow::Result<Vec<u8>> {
    let coefficients =
        read_coefficients(jpeg).map_err(|e| anyhow::anyhow!("解析 JPEG DCT 系数失败：{e}"))?;

    let mut embedded = Vec::new();
    for component in &coefficients.components {
        for block in &component.blocks {
            // zigzag 序 → 自然序：natural[ZIGZAG[k]] = block[k]
            let mut natural = [0i16; COEFF_PER_BLOCK];
            for (k, &v) in block.iter().enumerate() {
                natural[ZIGZAG[k]] = v;
            }
            for &coef in &natural {
                if coef != 0 {
                    embedded.push(coef_to_embvalue(coef));
                }
            }
        }
    }
    Ok(embedded)
}

/// 用指定 seed 复现 steghide 采样路径并校验 24-bit magic（忠实移植 stegseek
/// `Cracker::verifyMagic(UWORD32 seed)`）。载体过短或任一 magic bit 不符返回 false；
/// 采样索引发生碰撞时按 stegseek 策略视为通过（罕见，交给严格提取复核）。
fn verify_magic(seed: u32, embedded: &[u8]) -> bool {
    let num_samples = embedded.len();
    let embvalues_requested = N_BITS_MAGIC;

    // 载体太短，不足以容纳 magic 所需采样（stegseek 同样 return false）
    if SAMPLES_PER_VERTEX * embvalues_requested >= num_samples {
        return false;
    }

    // rngBuf 实际只用到前 SAMPLES_PER_VERTEX * embvalues_requested（=72）项
    let mut rng_buf: Vec<u32> = Vec::with_capacity(SAMPLES_PER_VERTEX * embvalues_requested);
    let mut state = seed;
    let mut sv_idx = 0usize;

    for i in 0..embvalues_requested {
        let mut ev: u32 = 0;
        for _ in 0..SAMPLES_PER_VERTEX {
            state = next_lcg(state);
            // 浮点归一化后截断为整数（C++ 浮点赋 UWORD32 即向零取整，值恒非负）
            let val_idx = sv_idx as u32
                + ((state as f64 / TWO_POW_32) * (num_samples - sv_idx) as f64) as u32;
            let val_idx = val_idx as usize;

            // stegseek 同款策略：碰撞仅作为快速预检放行，仍须由完整提取复核。
            if rng_buf.iter().take(sv_idx).any(|&v| v == val_idx as u32) {
                return true;
            }
            rng_buf.push(val_idx as u32);

            ev = (ev + embedded[val_idx] as u32) % EMB_VALUE_MODULUS;
            sv_idx += 1;
        }

        // JPEG 下 bitsPerEmbValue=1，每轮只比对 1 bit；magic 按 bit0=LSB 在前，
        // 故 bitsSeen 即外层迭代下标 i（stegseek: bitsSeen = i*bitsPerEmbValue + k）。
        let current_bit = ev & 1;
        let magic_bit = (MAGIC >> i) & 1;
        if current_bit != magic_bit && i < 25 {
            return false;
        }
    }
    true
}

/// 对单个候选口令执行 magic 校验。
fn try_passphrase(passphrase: &[u8], embedded: &[u8]) -> bool {
    verify_magic(md5_seed(passphrase), embedded)
}

/// steghide 字典爆破入口：读取 JPEG、构建嵌入值数组、逐行尝试字典口令。
///
/// magic 校验命中后必须通过提取复核；加密或带 CRC32 的载体可排除采样碰撞，
/// 未加密且无 CRC32 的载体只能确认结构解析成功。
pub fn crack_steghide(jpeg_path: &Path, wordlist: &Path) -> anyhow::Result<Option<SteghideHit>> {
    let raw =
        fs::read(jpeg_path).map_err(|e| anyhow::anyhow!("无法读取图片 {:?}: {e}", jpeg_path))?;
    if raw.len() < JPEG_SIG.len() || raw[0..3] != JPEG_SIG {
        anyhow::bail!("steghide magic 爆破仅支持 JPEG 输入（缺少 FF D8 FF 文件头）");
    }

    let embedded = collect_embedded_values(&raw)?;
    println!(
        "[i] 可用非零 DCT 系数（numSamples）= {}，magic 需采样 {} 个",
        embedded.len(),
        SAMPLES_PER_VERTEX * N_BITS_MAGIC
    );

    let file = fs::File::open(wordlist)
        .map_err(|e| anyhow::anyhow!("无法打开字典 {:?}: {e}", wordlist))?;
    let reader = BufReader::new(file);

    let mut tried: u64 = 0;
    for line in reader.lines() {
        let password = line?;
        let password = password.trim_end_matches('\r');
        if password.is_empty() {
            continue;
        }
        tried += 1;

        if try_passphrase(password.as_bytes(), &embedded) {
            let Ok(extracted) = extract_steghide(jpeg_path, password) else {
                continue;
            };
            if extracted.has_checksum && !extracted.checksum_ok {
                continue;
            }
            let verification = if extracted.encrypted {
                "候选通过加密载荷完整提取复核"
            } else if extracted.has_checksum {
                "候选通过 CRC 完整提取复核"
            } else {
                "候选仅通过结构解析复核（无加密、无校验和）"
            };
            println!("[+] {verification}！共尝试 {tried} 个密码");
            return Ok(Some(SteghideHit {
                password: password.to_string(),
                tried,
                unencrypted: !extracted.encrypted,
                has_checksum: extracted.has_checksum,
            }));
        }

        if tried.is_multiple_of(5000) {
            println!("[.] 已尝试 {tried} 个密码...");
        }
    }

    println!("[-] 字典耗尽（{tried} 个密码），未命中");
    Ok(None)
}

// ============================ Phase 2：完整提取 ============================

/// 完整提取结果（Phase 2）。
#[derive(Debug, Clone)]
pub struct SteghideExtract {
    /// 还原出的嵌入文件内容
    pub data: Vec<u8>,
    /// 嵌入时记录的原始文件名（已剥离目录）
    pub filename: String,
    /// 是否记录了 CRC32 校验值
    pub has_checksum: bool,
    /// CRC32 校验是否通过（无校验时为 true）
    pub checksum_ok: bool,
    /// 是否使用了压缩
    pub compressed: bool,
    /// 是否使用了加密
    pub encrypted: bool,
}

/// steghide Selector：由口令 seed 驱动的"随机组合的随机置换"（移植 Selector.cc）。
///
/// 增量 Fisher–Yates 风格，配合 `Y`/`Xreversed` 处理随机数碰撞，保证 `get(i)` 对
/// `i in 0..maximum` 返回 `0..maximum-1` 的一个排列。
struct Selector {
    x: Vec<u32>,
    y: Vec<u32>,
    x_reversed: HashMap<u32, u32>,
    state: u32,
    maximum: u32,
    num_in_array: u32,
}

impl Selector {
    fn new(maximum: u32, seed: u32) -> Self {
        Self {
            x: Vec::new(),
            y: Vec::new(),
            x_reversed: HashMap::new(),
            state: seed,
            maximum,
            num_in_array: 0,
        }
    }

    /// PseudoRandomSource::getValue(n)：LCG 推进后缩放到 `[0, n)`。
    fn get_value(&mut self, n: u32) -> u32 {
        self.state = next_lcg(self.state);
        ((n as f64) * (self.state as f64 / TWO_POW_32)) as u32
    }

    /// Selector::idxX：查找是否存在 `i < m` 使 `X[i] == v`。
    fn idx_x(&self, v: u32, m: u32) -> Option<u32> {
        self.x_reversed.get(&v).copied().filter(|&idx| idx < m)
    }

    /// Selector::setX（仅赋值，resize 统一在 calculate 入口处理，忠实原实现）。
    fn set_x(&mut self, i: u32, v: u32) {
        let i = i as usize;
        if i >= self.x.len() {
            self.x.resize(i + 1, 0);
            self.y.resize(i + 1, 0);
        }
        self.x[i] = v;
        self.x_reversed.insert(v, i as u32);
    }

    /// Selector::calculate：把 X/Y 计算到至少含下标 `m-1`。
    fn calculate(&mut self, m: u32) {
        let mut j = self.num_in_array;
        if m > self.num_in_array {
            self.num_in_array = m;
            if m as usize > self.x.len() {
                self.x.resize(m as usize, 0);
                self.y.resize(m as usize, 0);
            }
        }
        while j < m {
            // k 取自 {j, ..., Maximum-1}
            let k = j + self.get_value(self.maximum - j);
            if let Some(i) = self.idx_x(k, j) {
                // 碰撞：用 Y[i] 替代 k
                let yv = self.y[i as usize];
                self.set_x(j, yv);
                if self.x[j as usize] > j {
                    self.y[j as usize] = j;
                }
                if self.x[i as usize] > j {
                    self.y[i as usize] = j;
                    if let Some(l) = self.idx_x(self.y[i as usize], j) {
                        self.y[i as usize] = self.y[l as usize];
                    }
                }
            } else {
                self.set_x(j, k);
                self.y[j as usize] = j;
            }
            if self.x[j as usize] > j
                && let Some(i) = self.idx_x(self.y[j as usize], j)
            {
                self.y[j as usize] = self.y[i as usize];
            }
            j += 1;
        }
    }

    /// Selector::operator[]：返回第 i 个置换值（在 `0..maximum` 内）。
    fn get(&mut self, i: u32) -> u32 {
        assert!(i < self.maximum);
        self.calculate(i + 1);
        self.x[i as usize]
    }
}

/// 小端位读取器：第 i 个 bit 为字节 `i/8` 的 `i%8` 位（LSB-first，对应 BitString）。
struct BitReader<'a> {
    data: &'a [u8],
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }
    fn bit(&self, i: usize) -> u32 {
        ((self.data[i / 8] >> (i % 8)) & 1) as u32
    }
    /// 读取从位偏移 `start` 起的 `len` 个 bit（len <= 32），LSB-first 拼成 u32。
    fn value(&self, start: usize, len: usize) -> u32 {
        let mut v = 0u32;
        for i in 0..len {
            v |= self.bit(start + i) << i;
        }
        v
    }
}

/// 把 bit 向量按小端（bit i → 字节 i/8 的 bit i%8）打包为字节。
fn pack_bits_le(bits: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (i, &b) in bits.iter().enumerate() {
        out[i / 8] |= (b & 1) << (i % 8);
    }
    out
}

fn pack_byte_range_le(bytes: &[u8], start: usize, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len.div_ceil(8)];
    for i in 0..len {
        let bit = start + i;
        out[i / 8] |= ((bytes[bit / 8] >> (bit % 8)) & 1) << (i % 8);
    }
    out
}

/// mhash KEYGEN_MCRYPT（无 salt，MD5）密钥派生：
/// `key = MD5(pw) || MD5(pw || MD5(pw))`，mcrypt rijndael-128 取 32 字节 => AES-256。
fn derive_key(passphrase: &[u8]) -> [u8; 32] {
    let b1 = md5_compute(passphrase).0;
    let mut chain_input = passphrase.to_vec();
    chain_input.extend_from_slice(&b1);
    let b2 = md5_compute(&chain_input).0;
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&b1);
    key[16..].copy_from_slice(&b2);
    key
}

/// AES-256-CBC 解密（mcrypt 零填充，不剥离填充），`iv_ct` 为「16 字节 IV + 密文」。
fn aes256_cbc_decrypt(key: &[u8; 32], iv_ct: &[u8]) -> anyhow::Result<Vec<u8>> {
    use aes::Aes256;
    use aes::cipher::{BlockDecrypt, KeyInit};

    if iv_ct.len() < AES_BLOCK_BYTES
        || !(iv_ct.len() - AES_BLOCK_BYTES).is_multiple_of(AES_BLOCK_BYTES)
    {
        anyhow::bail!("加密区长度非法（IV+密文需为 16 字节对齐）");
    }
    let cipher = Aes256::new_from_slice(key).expect("AES-256 密钥恒为 32 字节");
    let iv = &iv_ct[..AES_BLOCK_BYTES];
    let ct = &iv_ct[AES_BLOCK_BYTES..];

    let mut plain = vec![0u8; ct.len()];
    let mut prev = iv.to_vec();
    for (i, block) in ct.chunks(AES_BLOCK_BYTES).enumerate() {
        let mut out = aes::cipher::generic_array::GenericArray::from([0u8; 16]);
        out.copy_from_slice(block);
        cipher.decrypt_block(&mut out);
        for k in 0..AES_BLOCK_BYTES {
            out[k] ^= prev[k];
        }
        plain[i * AES_BLOCK_BYTES..i * AES_BLOCK_BYTES + AES_BLOCK_BYTES].copy_from_slice(&out);
        prev = block.to_vec();
    }
    Ok(plain)
}

/// mhash CRC32（非反射，poly=0x04C11DB7，init/xorout=0xFFFFFFFF），即 CRC-32/BZIP2。
/// 经真实 libmhash 向量验证（"123456789" → 0xFC891918，"HELLO" → 0x73283245）。
fn mhash_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= (byte as u32) << 24;
        for _ in 0..8 {
            crc = if crc & 0x8000_0000 != 0 {
                (crc << 1) ^ 0x04C1_1DB7
            } else {
                crc << 1
            };
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// 用 Selector 从嵌入值数组复现完整 bit 流（每 3 个采样聚 1 bit），长度为 numSamples/3。
fn extract_bitstream(embedded: &[u8], passphrase: &[u8]) -> Vec<u8> {
    let num_samples = embedded.len() as u32;
    let mut selector = Selector::new(num_samples, md5_seed(passphrase));
    let max_vertices = embedded.len() / SAMPLES_PER_VERTEX;
    let mut bits = Vec::with_capacity(max_vertices);
    let mut sv_idx = 0usize;
    for _ in 0..max_vertices {
        let mut ev: u32 = 0;
        for _ in 0..SAMPLES_PER_VERTEX {
            let sample_pos = selector.get(sv_idx as u32) as usize;
            ev = (ev + embedded[sample_pos] as u32) % EMB_VALUE_MODULUS;
            sv_idx += 1;
        }
        bits.push((ev as u8) & 1);
    }
    bits
}

/// 解析已还原的 payload bit 流（compression flag 已由调用方剥离），按
/// checksum/CRC → 文件名('\\0' 结尾) → 数据 的顺序读取。
/// `n_payload_bits` 为有效 bit 数（尾部可能有填充 bit）。
fn parse_plain_payload(
    payload: &[u8],
    bit_offset: usize,
    n_payload_bits: usize,
    compressed: bool,
) -> anyhow::Result<SteghideExtract> {
    let Some(available_bits) = payload
        .len()
        .checked_mul(8)
        .and_then(|len| len.checked_sub(bit_offset))
    else {
        anyhow::bail!("明文长度异常：位偏移越界");
    };
    if n_payload_bits == 0 {
        anyhow::bail!("明文长度异常：缺少 checksum 标志");
    }
    if n_payload_bits > available_bits {
        anyhow::bail!("明文长度异常：payload 不完整");
    }
    let payload_end = bit_offset + n_payload_bits;
    let rd = BitReader::new(payload);
    let mut pos = bit_offset;

    let has_checksum = rd.bit(pos) == 1;
    pos += 1;

    let mut checksum_ok = true;
    let mut stored_crc: Option<u32> = None;
    if has_checksum {
        if pos + N_BITS_CRC32 > payload_end {
            anyhow::bail!("明文长度异常：CRC32 字段不完整");
        }
        stored_crc = Some(rd.value(pos, N_BITS_CRC32));
        pos += N_BITS_CRC32;
    }

    // 文件名：以 8-bit 0 结尾
    let mut filename = Vec::new();
    loop {
        if pos + 8 > payload_end {
            anyhow::bail!("明文长度异常：文件名未正常结束（口令错误或数据损坏）");
        }
        let c = rd.value(pos, 8) as u8;
        pos += 8;
        if c == 0 {
            break;
        }
        filename.push(c);
    }
    let filename = String::from_utf8_lossy(&filename).into_owned();

    // 数据：剩余整字节
    if !(payload_end - pos).is_multiple_of(8) {
        anyhow::bail!(
            "嵌入数据长度非法（非字节对齐）：剩余 {} bit",
            payload_end - pos
        );
    }
    let mut data = Vec::new();
    while pos + 8 <= payload_end {
        data.push(rd.value(pos, 8) as u8);
        pos += 8;
    }

    if let Some(crc) = stored_crc {
        checksum_ok = mhash_crc32(&data) == crc;
    }

    Ok(SteghideExtract {
        data,
        filename,
        has_checksum,
        checksum_ok,
        compressed,
        encrypted: false,
    })
}

fn validate_uncompressed_bits(n_uncompressed_bits: usize) -> anyhow::Result<()> {
    if n_uncompressed_bits == 0 || n_uncompressed_bits > MAX_UNCOMPRESSED_BYTES * 8 {
        anyhow::bail!("解压长度超出安全上限（最大 {MAX_UNCOMPRESSED_BYTES} 字节）");
    }
    Ok(())
}

fn decompress_zlib_limited(
    compressed: &[u8],
    n_uncompressed_bits: usize,
) -> anyhow::Result<Vec<u8>> {
    validate_uncompressed_bits(n_uncompressed_bits)?;
    let declared_bytes = n_uncompressed_bits.div_ceil(8);
    let mut decoder = flate2::read::ZlibDecoder::new(compressed);
    let mut uncompressed = Vec::new();
    decoder
        .by_ref()
        .take((declared_bytes + 1) as u64)
        .read_to_end(&mut uncompressed)
        .map_err(|e| anyhow::anyhow!("zlib 解压失败（口令错误或数据损坏）：{e}"))?;
    if uncompressed.len() != declared_bytes || uncompressed.len() * 8 < n_uncompressed_bits {
        anyhow::bail!(
            "解压长度异常：期望 {n_uncompressed_bits} bit，实际 {} bit",
            uncompressed.len() * 8
        );
    }
    Ok(uncompressed)
}

fn parse_compressed_plain(
    compressed: &[u8],
    n_uncompressed_bits: usize,
) -> anyhow::Result<SteghideExtract> {
    let uncompressed = decompress_zlib_limited(compressed, n_uncompressed_bits)?;
    parse_plain_payload(&uncompressed, 0, n_uncompressed_bits, true)
}

fn parse_plain_bits(
    bits: &[u8],
    start: usize,
    n_plain_bits: usize,
) -> anyhow::Result<SteghideExtract> {
    if n_plain_bits == 0 || start >= bits.len() {
        anyhow::bail!("明文长度异常：缺少 compression 标志");
    }
    let end = start
        .checked_add(n_plain_bits)
        .ok_or_else(|| anyhow::anyhow!("明文长度异常：溢出"))?;
    if end > bits.len() {
        anyhow::bail!("载体过短，明文区不完整");
    }
    let plain = pack_bits_le(&bits[start..end]);
    parse_plain_bytes(&plain, n_plain_bits)
}

fn parse_plain_bytes(bytes: &[u8], n_plain_bits: usize) -> anyhow::Result<SteghideExtract> {
    if n_plain_bits == 0 || n_plain_bits > bytes.len() * 8 {
        anyhow::bail!("明文长度异常：解密结果不完整");
    }
    let rd = BitReader::new(bytes);
    if rd.bit(0) == 0 {
        return parse_plain_payload(bytes, 1, n_plain_bits - 1, false);
    }
    if n_plain_bits < 1 + N_BITS_N_UNCOMPRESSED {
        anyhow::bail!("压缩明文头部不完整");
    }
    let n_uncompressed_bits = rd.value(1, N_BITS_N_UNCOMPRESSED) as usize;
    let compressed = pack_byte_range_le(
        bytes,
        1 + N_BITS_N_UNCOMPRESSED,
        n_plain_bits - 1 - N_BITS_N_UNCOMPRESSED,
    );
    parse_compressed_plain(&compressed, n_uncompressed_bits)
}

fn consume_format_version(bits: &[u8], start: usize) -> anyhow::Result<usize> {
    let mut p = start;
    while p < bits.len() && bits[p] == 1 {
        p += 1;
    }
    if p == bits.len() {
        anyhow::bail!("载体过短，格式版本缺少结束位");
    }
    let version = p - start;
    if version != 0 {
        anyhow::bail!("不支持的 steghide 格式版本 {version}");
    }
    Ok(p + 1)
}

/// steghide 完整提取入口：给定 JPEG 与口令，还原嵌入文件（Phase 2）。
///
/// 流程：反 zigzag 构建非零系数嵌入值 → Selector 复现 bit 流 → 解析头部
/// （magic/version/encinfo/NPlainBits）→ 必要时 AES-256-CBC 解密 → 必要时 zlib 解压
/// → 读 checksum/CRC/文件名/数据。
pub fn extract_steghide(jpeg_path: &Path, passphrase: &str) -> anyhow::Result<SteghideExtract> {
    let raw =
        fs::read(jpeg_path).map_err(|e| anyhow::anyhow!("无法读取图片 {:?}: {e}", jpeg_path))?;
    if raw.len() < JPEG_SIG.len() || raw[0..3] != JPEG_SIG {
        anyhow::bail!("steghide 提取仅支持 JPEG 输入（缺少 FF D8 FF 文件头）");
    }

    let embedded = collect_embedded_values(&raw)?;
    let bits = extract_bitstream(&embedded, passphrase.as_bytes());
    let stream_len = bits.len();

    // ---- 头部解析（位偏移）----
    if stream_len < N_BITS_MAGIC {
        anyhow::bail!("载体过短，不含 steghide 嵌入数据");
    }
    let magic = {
        let bytes = pack_bits_le(&bits[..N_BITS_MAGIC]);
        BitReader::new(&bytes).value(0, N_BITS_MAGIC)
    };
    if magic != MAGIC {
        anyhow::bail!(
            "magic 校验失败（0x{:06X}），口令错误或非 steghide 嵌入数据",
            magic
        );
    }
    let mut p = N_BITS_MAGIC;

    // version：unary，读到 0 结束；当前 steghide CodeVersion 仅支持 0。
    p = consume_format_version(&bits, p)?;

    if p + ENC_ALGO_BITS + ENC_MODE_BITS > stream_len {
        anyhow::bail!("载体过短，无法读取加密信息");
    }
    let enc_bytes = pack_bits_le(&bits[p..p + ENC_ALGO_BITS + ENC_MODE_BITS]);
    let enc_rd = BitReader::new(&enc_bytes);
    let enc_algo = enc_rd.value(0, ENC_ALGO_BITS);
    let enc_mode = enc_rd.value(ENC_ALGO_BITS, ENC_MODE_BITS);
    p += ENC_ALGO_BITS + ENC_MODE_BITS;
    if enc_algo != ENC_ALGO_NONE && enc_mode != ENC_MODE_CBC {
        anyhow::bail!("暂仅支持 CBC 加密模式，读到模式 id={enc_mode}");
    }

    if p + N_BITS_N_PLAIN > stream_len {
        anyhow::bail!("载体过短，无法读取明文长度");
    }
    let nplain_bytes = pack_bits_le(&bits[p..p + N_BITS_N_PLAIN]);
    let n_plain_bits = BitReader::new(&nplain_bytes).value(0, N_BITS_N_PLAIN) as usize;
    p += N_BITS_N_PLAIN;
    if n_plain_bits == 0 {
        anyhow::bail!("明文长度为 0，数据异常");
    }

    if enc_algo == ENC_ALGO_NONE {
        return parse_plain_bits(&bits, p, n_plain_bits);
    }
    if enc_algo != ENC_ALGO_RIJNDAEL128 {
        anyhow::bail!("暂仅支持默认 rijndael-128（AES）加密，读到算法 id={enc_algo}");
    }
    // mcrypt getEncryptedSize：16 字节 IV + ceil(n_plain_bits/128) 个块
    let blocks = n_plain_bits.div_ceil(128);
    let enc_total_bytes = AES_BLOCK_BYTES + blocks * AES_BLOCK_BYTES;
    let enc_total_bits = enc_total_bytes * 8;
    if p + enc_total_bits > stream_len {
        anyhow::bail!("载体过短，加密区不完整");
    }
    let iv_ct = pack_bits_le(&bits[p..p + enc_total_bits]);
    let key = derive_key(passphrase.as_bytes());
    let decrypted = aes256_cbc_decrypt(&key, &iv_ct)?;
    let mut extracted = parse_plain_bytes(&decrypted, n_plain_bits)?;
    extracted.encrypted = true;
    Ok(extracted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn format_version_accepts_only_zero() {
        assert_eq!(consume_format_version(&[0, 1, 0], 0).unwrap(), 1);
        for bits in [&[1, 0, 1][..], &[1, 1, 0][..]] {
            let error = consume_format_version(bits, 0).unwrap_err();
            assert!(error.to_string().contains("不支持的 steghide 格式版本"));
        }
        assert!(consume_format_version(&[1], 0).is_err());
    }

    #[test]
    fn fold_digest_uses_little_endian_xor() {
        // 4 个小端 u32：0x04030201 / 0x08070605 / 0x0C0B0A09 / 0x100F0E0D
        let digest: [u8; 16] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ];
        let expected = 0x0403_0201u32 ^ 0x0807_0605 ^ 0x0C0B_0A09 ^ 0x100F_0E0D;
        assert_eq!(fold_digest(&digest), expected);
    }

    #[test]
    fn md5_seed_is_deterministic() {
        // 同一口令两次结果一致，且不同口令通常不同
        let a = md5_seed(b"ctf123");
        let b = md5_seed(b"ctf123");
        let c = md5_seed(b"other-password");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn lcg_wrapping_sequence() {
        // 从 seed=0 出发的确定性序列（wrapping 算术）
        let s1 = next_lcg(0);
        assert_eq!(s1, 1);
        let s2 = next_lcg(s1);
        assert_eq!(s2, LCG_A.wrapping_add(1));
        let s3 = next_lcg(s2);
        assert_eq!(s3, s2.wrapping_mul(LCG_A).wrapping_add(1));
    }

    #[test]
    fn coef_embvalue_abs_mod_two() {
        assert_eq!(coef_to_embvalue(2), 0);
        assert_eq!(coef_to_embvalue(3), 1);
        assert_eq!(coef_to_embvalue(-2), 0);
        assert_eq!(coef_to_embvalue(-3), 1);
        assert_eq!(coef_to_embvalue(100), 0);
        assert_eq!(coef_to_embvalue(-101), 1);
    }

    #[test]
    fn verify_magic_rejects_wrong_seed() {
        // 构造一段确定性嵌入数组，多个错误 seed 都应被拒绝
        let embedded: Vec<u8> = (0..4096u32).map(|i| (i % 3) as u8).collect();
        let mut rejected = 0;
        for seed in [1u32, 2, 42, 999, 123_456, 0xDEAD_BEEF] {
            if !verify_magic(seed, &embedded) {
                rejected += 1;
            }
        }
        // 24-bit 约束下，6 个任意 seed 不应全部误判通过
        assert!(rejected >= 5, "错误 seed 误判通过过多: rejected={rejected}");
    }

    /// 测试辅助：用与生产代码同款 LCG/采样逻辑，正向构造一条使 `seed` 的 magic
    /// 校验通过的嵌入数组（先清零，再在每条采样路径上写入所需 bit）。
    fn build_embedded_for_seed(seed: u32, num_samples: usize) -> Vec<u8> {
        let mut embedded = vec![0u8; num_samples];
        let mut state = seed;
        let mut sv_idx = 0usize;

        for i in 0..N_BITS_MAGIC {
            let magic_bit = ((MAGIC >> i) & 1) as u8;
            for _ in 0..SAMPLES_PER_VERTEX {
                state = next_lcg(state);
                let val_idx = sv_idx as u32
                    + ((state as f64 / TWO_POW_32) * (num_samples - sv_idx) as f64) as u32;
                // 把该采样点设为目标 bit（三点之和模 2 即目标 bit）
                embedded[val_idx as usize] = magic_bit;
                sv_idx += 1;
            }
        }
        embedded
    }

    #[test]
    fn verify_magic_accepts_constructed_path() {
        let seed = 0xCAFE_BABEu32;
        let embedded = build_embedded_for_seed(seed, 5000);
        assert!(
            verify_magic(seed, &embedded),
            "正向构造的嵌入数组应使该 seed 通过 magic 校验"
        );
        // 另一无关 seed 不应通过
        assert!(!verify_magic(seed ^ 0x0000_0001, &embedded));
    }

    #[test]
    fn verify_magic_guards_short_carrier() {
        // 采样需求 72，数组过短必须直接拒绝，不能越界
        let tiny = vec![1u8; 10];
        assert!(!verify_magic(12345, &tiny));
        let boundary = vec![0u8; SAMPLES_PER_VERTEX * N_BITS_MAGIC]; // 恰好 72，>= 仍拒绝
        assert!(!verify_magic(12345, &boundary));
    }

    #[test]
    fn constructed_indices_stay_in_bounds() {
        // 正向构造时所有 val_idx 必须落在 num_samples 内
        let num_samples = 1000usize;
        let embedded = build_embedded_for_seed(777, num_samples);
        assert_eq!(embedded.len(), num_samples);
        // 能跑通 verify_magic 且不 panic 即证明索引全程合法
        let _ = verify_magic(777, &embedded);
    }

    // ---------------- Phase 2 纯函数测试 ----------------

    #[test]
    fn pack_bits_le_matches_lsb_first_layout() {
        // bit0=1,bit3=1 => 字节 0b00001001 = 0x09
        let bits = [1u8, 0, 0, 1, 0, 0, 0, 0, 1];
        let packed = pack_bits_le(&bits);
        assert_eq!(packed[0], 0x09);
        assert_eq!(packed.len(), 2); // 9 bit -> 2 字节
        assert_eq!(packed[1], 0x01);
    }

    #[test]
    fn bit_reader_lsb_first_value() {
        let bytes = [0x9Du8]; // 0b10011101，LSB-first
        let rd = BitReader::new(&bytes);
        assert_eq!(rd.bit(0), 1);
        assert_eq!(rd.bit(1), 0);
        assert_eq!(rd.bit(7), 1);
        // 读低 4 bit：位 0..3 = 1,0,1,1 => 1+4+8=13
        assert_eq!(rd.value(0, 4), 0x0D);
    }

    #[test]
    fn mhash_crc32_matches_libmhash_vectors() {
        // 真实 libmhash MHASH_CRC32 实测向量（非 zlib 变体）
        assert_eq!(mhash_crc32(b""), 0x0000_0000);
        assert_eq!(mhash_crc32(b"123456789"), 0xFC89_1918);
        assert_eq!(mhash_crc32(b"HELLO"), 0x7328_3245);
    }

    #[test]
    fn derive_key_is_chained_md5_32_bytes() {
        let pw = b"ctf123";
        let key = derive_key(pw);
        let b1 = md5_compute(pw).0;
        let mut chain = pw.to_vec();
        chain.extend_from_slice(&b1);
        let b2 = md5_compute(&chain).0;
        assert_eq!(&key[..16], &b1);
        assert_eq!(&key[16..], &b2);
        // 与真实 libmhash/mcrypt 对照得到的权威 32 字节密钥
        assert_eq!(
            key,
            [
                0xdb, 0xe4, 0x0f, 0x06, 0x27, 0xe6, 0xf4, 0xe1, 0x96, 0x7c, 0xd6, 0x7c, 0x83, 0x5a,
                0x11, 0x9b, 0xca, 0x79, 0x49, 0x3f, 0xd4, 0x47, 0x68, 0x24, 0x77, 0x03, 0x77, 0x4a,
                0x87, 0x09, 0xf1, 0x6a,
            ]
        );
    }

    #[test]
    fn selector_is_a_permutation() {
        // Selector(n, seed) 的输出必须是 0..n 的一个排列（无重复、无越界）
        let maximum = 500u32;
        let mut sel = Selector::new(maximum, 0x1234_5678);
        let mut seen = vec![false; maximum as usize];
        for i in 0..maximum {
            let v = sel.get(i);
            assert!(v < maximum, "值越界: {v} >= {maximum}");
            assert!(!seen[v as usize], "出现重复值 {v}");
            seen[v as usize] = true;
        }
        assert!(seen.iter().all(|&x| x));
    }

    #[test]
    fn selector_deterministic_and_seed_sensitive() {
        let mut a = Selector::new(300, 42);
        let mut b = Selector::new(300, 42);
        let va: Vec<u32> = (0..300).map(|i| a.get(i)).collect();
        let vb: Vec<u32> = (0..300).map(|i| b.get(i)).collect();
        assert_eq!(va, vb);
        let mut c = Selector::new(300, 43);
        let vc: Vec<u32> = (0..300).map(|i| c.get(i)).collect();
        assert_ne!(va, vc);
    }

    #[test]
    fn parse_payload_rejects_empty_input() {
        assert!(parse_plain_payload(&[], 0, 0, false).is_err());
    }

    #[test]
    fn parse_payload_rejects_truncated_checksum() {
        assert!(parse_plain_payload(&[1], 0, 1, false).is_err());
    }

    #[test]
    fn parse_payload_distinguishes_absent_checksum() {
        let mut payload = vec![0u8];
        payload.extend(pack_bits_to_test_bits("b\0A"));
        let bytes = pack_bits_le(&payload);
        let parsed = parse_plain_payload(&bytes, 0, payload.len(), false).unwrap();
        assert!(!parsed.has_checksum);
        assert!(parsed.checksum_ok);
    }

    #[test]
    fn parse_payload_reads_from_nonzero_bit_offset() {
        let mut payload = vec![0u8];
        payload.extend(pack_bits_to_test_bits("b\0A"));
        let mut storage = vec![1u8];
        storage.extend(payload.iter().copied());
        let bytes = pack_bits_le(&storage);
        let parsed = parse_plain_payload(&bytes, 1, payload.len(), false).unwrap();
        assert_eq!(parsed.filename, "b");
        assert_eq!(parsed.data, b"A");
    }

    fn pack_bits_to_test_bits(value: &str) -> Vec<u8> {
        let mut bits = Vec::new();
        for byte in value.bytes() {
            for k in 0..8 {
                bits.push((byte >> k) & 1);
            }
        }
        bits
    }

    #[test]
    fn uncompressed_limit_accepts_exact_boundary() {
        assert!(validate_uncompressed_bits(MAX_UNCOMPRESSED_BYTES * 8).is_ok());
        assert!(validate_uncompressed_bits(MAX_UNCOMPRESSED_BYTES * 8 + 1).is_err());
        assert!(validate_uncompressed_bits(0).is_err());
    }

    #[test]
    fn pack_byte_range_le_handles_unaligned_bits() {
        let bytes = [0b1101_0010u8, 0b0110_1001];
        assert_eq!(pack_byte_range_le(&bytes, 3, 9), &[0b0011_1010, 0x01]);
    }

    #[test]
    fn zlib_decode_rejects_oversized_declaration() {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"small").unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(decompress_zlib_limited(&compressed, (MAX_UNCOMPRESSED_BYTES + 1) * 8).is_err());
    }

    #[test]
    fn zlib_decode_rejects_output_exceeding_declaration() {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![0u8; 1024]).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(decompress_zlib_limited(&compressed, 8).is_err());
    }

    #[test]
    fn zlib_decode_roundtrip() {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"hello").unwrap();
        let compressed = encoder.finish().unwrap();
        assert_eq!(decompress_zlib_limited(&compressed, 40).unwrap(), b"hello");
    }

    #[test]
    fn zigzag_table_is_valid_permutation() {
        let mut sorted = ZIGZAG;
        sorted.sort_unstable();
        assert_eq!(sorted.to_vec(), (0..64usize).collect::<Vec<_>>());
        // 标准 JPEG zigzag 前几项
        assert_eq!(&ZIGZAG[..8], &[0, 1, 8, 16, 9, 2, 3, 10]);
    }
}
