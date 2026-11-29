//! wbStego4 隐写载荷提取（BMP/PNG，纯 Rust 零 C 依赖）。
//!
//! 本模块的格式结论来自对 wbStego4.3open 官方 Delphi 源码（BMPReplace.pas /
//! DataFile.pas）与样本的逐字节对照，而非猜测：
//!
//! ## 比特承载（24bpp BMP，`TBMPReplace.Encode24/Decode24`）
//! 载体像素区（imagedata，含 4 字节行填充）的**每个颜色字节**承载 1 个比特，
//! 取该字节的最低位（LSB）。秘密字节按 `j = 7..=0` 逐位写入，即先写出字节的
//! 最高位；提取时把先到的比特不断左移入当前字节（MSB-first 打包）。
//!
//! ## wbStego4 帧布局（提取出的字节流）
//! ```text
//! [0..3]  size : 3 字节小端长度，= 其后 field + body 的总字节数
//! [3..6]  field: 3 字节字段，取值有三类：
//!            · 7-bit ASCII 扩展名标记，如 b"txt"、b"ABC"、b"foo"、b"\\\"（'/' 为填充）
//!            · [0x00, 0xFF, hdr_len]：wbStego4 加密帧，hdr_len 为加密头长度，
//!              加密头首字节为算法编号（1=Blowfish, 2=Twofish, 3=CAST128, 4=Rijndael）
//!            · 高两位置位的 control byte：wbStego 2.x/3.x 遗留格式
//! [6..]   body : 长度 size-3 的实际载荷（无加密时即原始文件内容）
//! 帧末      追加 3 字节 0x0a,0x00,0x00（内层 size 字段，Decode 时不参与 body）
//! ```
//!
//! ## PNG 差异
//! PNG 没有 BMP 那种行填充，wbStego 写入解码后的 BGR 字节、跳过 alpha，
//! 因此提取时按像素取 B/G/R 三个通道（索引色等颜色类型先解码为 RGBA8 再取 BGR）。
//!
//! ## “even” 变体（Distribute data evenly）
//! 对应 `TDataFile.Distribute`：按 `spacing = avail/(inner+5)-1` 的 Bresenham 式
//! 浮点累加在帧中插入随机字节做均匀散布。实证逆散布选择保留位置时**不读取随机
//! 填充内容**，只依赖 spacing/error 状态序列；且内层 3 字节长度前缀不参与状态机。
//! 具体确定性实现与逐字节实证见 [`crate::wbstegoeven`]。逆散布得到的是完整内层帧，
//! 因此明文 even 与加密 even（Crypt/mix 后再散布、4.x 块加密后再散布）都会继续
//! 走下方对应的解密通路，加密 even 需提供口令。
//!
//! ## 4.x 块加密帧（`00 FF 01 <algo>`）
//! 算法编号 1=Blowfish、2=Twofish、3=CAST128、4=Rijndael，规格来自官方
//! `EncryptedDataFile.pas` 与内置 DCPCrypt 库源码，并已用官方样本逐字节验证：
//! - 密钥 = `SHA-1(口令)` 20 字节（`GenerateKey` + keySize=160bit）；
//! - CAST128 取前 16 字节（官方 keySize=128）；Twofish 右侧补零到 24 字节
//!   （DCPCrypt `Size<=192 → 192`）；Rijndael 补零到 24 字节（`Size<=24 → KC=6`，
//!   即 AES-192）；Blowfish 直接用 20 字节；
//! - `Init(Key, keySize, nil)` 无显式 IV：官方二进制以 DCP1COMPAT 编译，
//!   `CV := E(0xFF^block)`；整块标准 CBC，尾部不足一块时 `CV := E(CV)` 后异或；
//! - 加密前官方必先 `Prepend3CharExt`，故解密结果前 3 字节为扩展名标记。

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use cipher::{BlockDecrypt, BlockEncrypt, BlockSizeUser, KeyInit};
use sha1::{Digest, Sha1};

use crate::imageio::{Image, ImgFormat};

/// wbStego 加密算法编号（加密头首字节），与官方 ENCRYPTIONS 表一致。
pub const ENC_BLOWFISH: u8 = 1;
pub const ENC_TWOFISH: u8 = 2;
pub const ENC_CAST128: u8 = 3;
pub const ENC_RIJNDAEL: u8 = 4;
/// 提取结果：解析后的 wbStego4 帧。
#[derive(Debug, Clone)]
pub struct WbStegoPayload {
    /// 3 字节小端长度字段的解码值（field + body 的总字节数）
    pub size: usize,
    /// 3 字节字段的原始字节（扩展名标记或加密标记）
    pub field: [u8; 3],
    /// 实际载荷字节（frame 中 field 之后、长度 size-3 的部分）
    pub body: Vec<u8>,
    /// 加密帧解密后正文大部分不可打印，提示口令可能错误（格式本身无认证码）
    pub suspicious: bool,
}

/// 解密正文的“可打印比例”阈值：低于该值提示口令可能错误。
///
/// wbStego 4.x 加密帧没有校验和或认证码，3 字节扩展名标记对错误口令只有约
/// 97% 的排除率（首字节需字母/反斜杠、后两字节需可打印），因此补充正文可打印
/// 比例作为启发式提示。该信号只用于告警，不改变退出码：真实二进制载荷
/// （png/zip 等）本身可打印比例就低，无法据此硬性拒绝。
const SUSPICIOUS_PRINTABLE_RATIO: f64 = 0.5;

/// 判断正文是否“大部分不可打印”（长度不足 8 字节时不做判断）。
fn looks_binary(body: &[u8]) -> bool {
    if body.len() < 8 {
        return false;
    }
    let printable = body
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .count();
    (printable as f64) / (body.len() as f64) < SUSPICIOUS_PRINTABLE_RATIO
}

/// 把 LSB 比特流按 MSB-first（先到比特进高位）打包为字节，不足 8 位的尾部丢弃。
///
/// 这是 `TBMPReplace.Decode24` 中 `DByte := DByte + ((CBuffer[CPos] and 1) shl j)`
/// （j 从 7 递减到 0）的等价纯函数实现。
pub fn pack_bits_msb(bits: &[u8]) -> Vec<u8> {
    let (chunks, _remainder) = bits.as_chunks::<8>();
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let mut byte = 0u8;
        for (i, &bit) in chunk.iter().enumerate() {
            if bit != 0 {
                byte |= 1 << (7 - i);
            }
        }
        out.push(byte);
    }
    out
}

/// 读取 BMP 原始像素区（bottom-up、含 4 字节行填充，不做行翻转）。
///
/// wbStego 的 `TBMPReplace.Encode24` 直接在 ImgData 流上顺序写 LSB，
/// 而 [`crate::imageio`] 的 imagedata 为对齐 RGBA 已翻转为 top-down，
/// 因此这里按 BMP 文件头重新读取未翻转的原始字节。
fn read_bmp_raw(path: &Path) -> anyhow::Result<Vec<u8>> {
    let mut f = std::fs::File::open(path)?;
    let mut header = [0u8; 14];
    f.read_exact(&mut header)?;
    anyhow::ensure!(&header[0..2] == b"BM", "不是有效的 BMP 文件");
    let pixel_offset = u32::from_le_bytes([header[10], header[11], header[12], header[13]]) as u64;

    let mut dib = [0u8; 40];
    f.read_exact(&mut dib)?;
    let width = u32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]) as usize;
    let height = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]).unsigned_abs() as usize;
    let bpp = u16::from_le_bytes([dib[14], dib[15]]) as usize / 8;
    anyhow::ensure!(bpp > 0, "BMP 位深异常");

    let row_size = (width * bpp).div_ceil(4) * 4;
    let total = row_size * height;
    f.seek(SeekFrom::Start(pixel_offset))?;
    let mut buf = vec![0u8; total];
    f.read_exact(&mut buf)?;
    Ok(buf)
}

/// 收集 BMP 载体字节流的 LSB。
///
/// BMP 走原始 bottom-up 扫描线（含 4 字节行填充、不翻转），
/// 与 wbStego `Encode24` 的 ImgData 顺序及 zsteg `b1,*,lsb,bY` 路径一致，
/// 保证 17px 等带行填充样本可对齐。
fn bmp_carrier_bytes(img: &Image, path: &Path) -> anyhow::Result<Vec<u8>> {
    let _ = &img.imagedata; // 保留 Image 入参以备未来扩展
    read_bmp_raw(path)
}

/// 收集 PNG 载体字节流的 LSB：按像素取 B/G/R 三通道、跳过 alpha。
///
/// image crate 已把任意颜色类型（含本仓库样本的 4bit 索引色）解码为 RGBA8，
/// 这里逆序取 BGR 与 wbStego 写入 BMP 风格 BGR 字节的顺序保持一致。
fn png_carrier_bytes(img: &Image) -> Vec<u8> {
    let (chunks, _) = img.pixels.as_chunks::<4>();
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for px in chunks {
        out.push(px[2]); // B
        out.push(px[1]); // G
        out.push(px[0]); // R
    }
    out
}

/// 从已解码图像提取 wbStego4 字节流（LSB → MSB-first 打包），尚未解析帧。
pub fn extract_stream(img: &Image, path: &Path) -> anyhow::Result<Vec<u8>> {
    let carrier: Vec<u8> = match img.format {
        ImgFormat::Bmp => bmp_carrier_bytes(img, path)?,
        ImgFormat::Png => png_carrier_bytes(img),
        ImgFormat::Jpeg => Vec::new(),
    };
    let bits: Vec<u8> = carrier.iter().map(|b| b & 1).collect();
    Ok(pack_bits_msb(&bits))
}

/// 读取 3 字节小端无符号整数（wbStego 所有长度字段均为 3 字节 LE）。
fn read_size3(data: &[u8]) -> Option<usize> {
    if data.len() < 3 {
        return None;
    }
    Some(u32::from_le_bytes([data[0], data[1], data[2], 0]) as usize)
}

/// 判断 3 字节字段是否为 wbStego4 加密标记（`00 FF hdr_len`）。
fn is_encrypted_marker(field: [u8; 3]) -> bool {
    field[0] == 0x00 && field[1] == 0xFF
}

/// 判断帧是否为 even（均匀散布）变体：field 后两字节为 0 且 size 明显偏大。
///
/// 实测非 even 帧 field 为 ASCII 标记（如 `txt`/`ABC`），而 even 帧 field 为
/// `[inner_size, 0, 0]`（如 `16 00 00`），内层 size 被随机填充打散，无法直接解析。
fn looks_distributed(field: [u8; 3], size: usize, stream_len: usize) -> bool {
    field[1] == 0 && field[2] == 0 && field[0] != 0 && size * 100 > stream_len * 60
}

/// 加密算法编号的名称，用于错误提示（与官方 ENCRYPTIONS 表一致）。
fn algo_name(id: u8) -> Option<&'static str> {
    match id {
        ENC_BLOWFISH => Some("Blowfish"),
        ENC_TWOFISH => Some("Twofish"),
        ENC_CAST128 => Some("CAST128"),
        ENC_RIJNDAEL => Some("Rijndael(AES)"),
        _ => None,
    }
}

/// DCPCrypt 分组密码 CBC 解密（`TDCP_blockcipher64/128.DecryptCBC` 的等价实现）。
///
/// wbStego4.3open 官方二进制以 DCP1COMPAT 兼容模式编译（源码中该开关默认注释，
/// 但实测密文只有按 0xFF 初值才能还原）：`Init(Key, keySize, nil)` 无显式 IV 时
/// `IV := E(0xFF^block)`、`CV := IV`。整块按标准 CBC 解密；尾部不足一个块时先
/// `CV := E(CV)` 再与密文尾部异或（DCPCrypt 特有的无填充尾部处理）。
///
/// 该语义已用 samples/wbstego 的 Blowfish/Twofish/CAST128/Rijndael 四个官方样本
/// 逐字节验证。
fn dcp_cbc_decrypt<C: BlockEncrypt + BlockDecrypt + KeyInit>(
    key: &[u8],
    ciphertext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let cipher = C::new_from_slice(key).map_err(|_| anyhow::anyhow!("wbStego 密钥长度不合法"))?;
    let block = <C as BlockSizeUser>::block_size();

    // CV 初值 = E(0xFF^block)（DCP1COMPAT 语义）
    let mut cv = vec![0xFFu8; block];
    let mut buf = cipher::generic_array::GenericArray::clone_from_slice(&cv);
    cipher.encrypt_block(&mut buf);
    cv.copy_from_slice(&buf);

    let mut out = Vec::with_capacity(ciphertext.len());
    let mut pos = 0;
    while pos + block <= ciphertext.len() {
        let chunk = &ciphertext[pos..pos + block];
        let mut buf = cipher::generic_array::GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut buf);
        for i in 0..block {
            out.push(buf[i] ^ cv[i]);
        }
        cv.copy_from_slice(chunk);
        pos += block;
    }
    if pos < ciphertext.len() {
        let mut buf = cipher::generic_array::GenericArray::clone_from_slice(&cv);
        cipher.encrypt_block(&mut buf);
        cv.copy_from_slice(&buf);
        for i in 0..(ciphertext.len() - pos) {
            out.push(ciphertext[pos + i] ^ cv[i]);
        }
    }
    Ok(out)
}

/// 解密 wbStego4 块加密载荷（Algorithm 1..=4）。
///
/// 密钥为 `SHA-1(口令)` 共 20 字节（对应官方 `GenerateKey` + keySize=160bit）：
/// - Blowfish 直接用 20 字节；
/// - Twofish 右侧补零到 24 字节（DCPCrypt `Size<=192 → 192`）；
/// - CAST128 取前 16 字节（官方 keySize=128）；
/// - Rijndael 右侧补零到 24 字节（DCPCrypt `Size<=24 字节 → KC=6`，即 AES-192）。
pub fn decrypt_payload(
    algorithm: u8,
    password: &str,
    ciphertext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(!ciphertext.is_empty(), "wbStego 加密载荷为空");
    let key = Sha1::digest(password.as_bytes()).to_vec();
    match algorithm {
        ENC_BLOWFISH => dcp_cbc_decrypt::<blowfish::Blowfish>(&key, ciphertext),
        ENC_TWOFISH => {
            let mut k = key;
            k.resize(24, 0);
            dcp_cbc_decrypt::<twofish::Twofish>(&k, ciphertext)
        }
        ENC_CAST128 => dcp_cbc_decrypt::<cast5::Cast5>(&key[..16], ciphertext),
        ENC_RIJNDAEL => {
            let mut k = key;
            k.resize(24, 0);
            dcp_cbc_decrypt::<aes::Aes192>(&k, ciphertext)
        }
        other => anyhow::bail!("未知的 wbStego 加密算法编号 {other}"),
    }
}

// ============================ 口令字典爆破 ============================

/// 已知二进制扩展名对应的文件魔数（命中时作为强证据）。
///
/// wbStego 的扩展名标记取原文件名前 3 个字符（不足补 `/`），因此 `json`→`jso`、
/// `jpeg`→`jpe` 等四字符扩展名不会出现在此表，交给可打印比例判定。
fn known_magic(ext: &[u8; 3]) -> Option<&'static [u8]> {
    match ext {
        b"png" => Some(&[0x89, 0x50, 0x4E, 0x47]),
        b"jpg" => Some(&[0xFF, 0xD8, 0xFF]),
        b"gif" => Some(b"GIF8"),
        b"bmp" => Some(b"BM"),
        b"zip" => Some(b"PK\x03\x04"),
        b"rar" => Some(b"Rar!"),
        b"pdf" => Some(b"%PDF"),
        _ => None,
    }
}

/// 计算正文的可打印比例（图形字符与空白视为可打印）。
fn printable_ratio(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 1.0;
    }
    let printable = data
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        .count();
    (printable as f64) / (data.len() as f64)
}

/// 对解密结果做启发式判定，返回（扩展名标记，正文，是否强命中）。
///
/// 判据（wbStego 加密帧无认证码，只能启发式）：
/// 1. 前 3 字节必须是合法扩展名标记，否则直接拒绝（排除约 97% 错误口令）；
/// 2. 已知二进制扩展名且正文以对应魔数开头 → 强命中；
/// 3. 正文可打印比例 ≥ 0.95 → 强命中；
/// 4. 正文可打印比例 ≥ 0.5 → 弱命中（仍可能假阳性，调用方须提示）；
/// 5. 否则不命中。
fn evaluate_plaintext(plain: &[u8]) -> Option<([u8; 3], Vec<u8>, bool)> {
    if plain.len() < 3 {
        return None;
    }
    let ext = [plain[0], plain[1], plain[2]];
    if !is_plaintext_ext(ext) {
        return None;
    }
    let body = &plain[3..];
    if let Some(magic) = known_magic(&ext)
        && body.starts_with(magic)
    {
        return Some((ext, body.to_vec(), true));
    }
    let ratio = printable_ratio(body);
    if ratio >= 0.95 {
        Some((ext, body.to_vec(), true))
    } else if ratio >= 0.5 {
        Some((ext, body.to_vec(), false))
    } else {
        None
    }
}

/// 爆破命中结果。
#[derive(Debug, Clone)]
pub struct WbStegoCrackHit {
    /// 命中的口令
    pub password: String,
    /// 加密算法编号（1..=4）
    pub algorithm: u8,
    /// 解密后的扩展名标记
    pub ext: [u8; 3],
    /// 剥离扩展名后的正文
    pub body: Vec<u8>,
    /// 强命中：文件魔数匹配或正文高度可打印；弱命中仍有假阳性可能
    pub strong: bool,
    /// 命中前累计尝试的候选数
    pub tried: u64,
}

/// 从提取流中定位加密帧，返回（算法编号，密文切片范围）。
fn encrypted_frame(stream: &[u8]) -> anyhow::Result<(u8, &[u8])> {
    let start = locate_frame(stream)
        .ok_or_else(|| anyhow::anyhow!("未发现 wbStego 帧头，可能不是 wbStego 载体"))?;
    let d = &stream[start..];
    let size = read_size3(d).ok_or_else(|| anyhow::anyhow!("wbStego 长度字段不完整"))?;
    anyhow::ensure!(
        (3..1_000_000).contains(&size),
        "wbStego 长度字段异常（{size}）"
    );
    let field = [d[3], d[4], d[5]];
    anyhow::ensure!(
        is_encrypted_marker(field),
        "该 wbStego 帧未加密，无需字典爆破；可直接用 --wbstego-extract 提取"
    );
    anyhow::ensure!(field[2] == 1, "wbStego 加密头长度异常（{} 字节）", field[2]);
    let algo = *d
        .get(6)
        .ok_or_else(|| anyhow::anyhow!("wbStego 加密头不完整"))?;
    anyhow::ensure!(algo_name(algo).is_some(), "wbStego 未知加密算法编号 {algo}");
    let body_end = (3 + size).min(d.len());
    anyhow::ensure!(body_end >= 7, "wbStego 加密载荷长度异常");
    Ok((algo, &d[7..body_end]))
}

/// 口令字典爆破：逐行尝试字典口令解密加密帧。
///
/// 返回首个通过 [`evaluate_plaintext`] 的候选；弱命中时由调用方明确提示
/// “启发式结果”。字典耗尽返回 `Ok(None)`。
pub fn crack(img: &Image, path: &Path, wordlist: &Path) -> anyhow::Result<Option<WbStegoCrackHit>> {
    anyhow::ensure!(
        matches!(img.format, ImgFormat::Bmp | ImgFormat::Png),
        "wbStego 爆破仅支持 BMP/PNG 输入"
    );
    let stream = extract_stream(img, path)?;

    // 帧类型分派：2.x/3.x control-byte legacy 帧走独立的 BBS/mix 字典爆破；
    // even 均匀散布帧无口令即可还原，不属于口令爆破，提示改用 --wbstego-extract。
    if crate::wbstegolegacycrack::is_legacy_control_frame(&stream) {
        return crack_legacy(&stream, wordlist);
    }
    if crate::wbstegoeven::looks_like_even_frame(&stream) {
        anyhow::bail!(
            "该载体是 wbStego even（均匀散布）帧：无加密 even 请直接用 --wbstego-extract；\
             加密 even 请用 --wbstego-extract --wbstego-password <口令>（even 帧暂不支持字典爆破）"
        );
    }

    let (algo, ciphertext) = encrypted_frame(&stream)?;
    let name = algo_name(algo).unwrap_or("未知");
    println!(
        "[i] 检测到 wbStego 加密帧：算法={name}（id={algo}） 密文={} 字节",
        ciphertext.len()
    );

    let file = std::fs::File::open(wordlist)
        .map_err(|e| anyhow::anyhow!("无法打开字典 {:?}: {e}", wordlist))?;
    let reader = std::io::BufReader::new(file);
    let mut tried: u64 = 0;
    for line in std::io::BufRead::lines(reader) {
        let password = line?;
        let password = password.trim_end_matches('\r');
        if password.is_empty() {
            continue;
        }
        tried += 1;
        let Ok(plain) = decrypt_payload(algo, password, ciphertext) else {
            continue;
        };
        if let Some((ext, body, strong)) = evaluate_plaintext(&plain) {
            return Ok(Some(WbStegoCrackHit {
                password: password.to_string(),
                algorithm: algo,
                ext,
                body,
                strong,
                tried,
            }));
        }
        if tried.is_multiple_of(5000) {
            println!("[.] 已尝试 {tried} 个口令...");
        }
    }
    println!("[-] 字典耗尽（{tried} 个口令），未命中");
    Ok(None)
}

/// 2.x/3.x control-byte legacy 帧的字典爆破适配：读字典后委托
/// [`crate::wbstegolegacycrack::crack`]，并把命中结果映射为统一的
/// [`WbStegoCrackHit`]（`algorithm=0` 表示 legacy，无 4.x 算法编号）。
fn crack_legacy(stream: &[u8], wordlist: &Path) -> anyhow::Result<Option<WbStegoCrackHit>> {
    let file = std::fs::File::open(wordlist)
        .map_err(|e| anyhow::anyhow!("无法打开字典 {:?}: {e}", wordlist))?;
    let reader = std::io::BufReader::new(file);
    let candidates: Vec<String> = std::io::BufRead::lines(reader)
        .map_while(Result::ok)
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.is_empty())
        .collect();
    anyhow::ensure!(
        !candidates.is_empty(),
        "字典 {:?} 为空，无可尝试口令",
        wordlist
    );

    println!(
        "[i] 检测到 wbStego 2.x/3.x legacy control-byte 帧，字典爆破 {} 个候选...",
        candidates.len()
    );
    let Some(hit) = crate::wbstegolegacycrack::crack(stream, &candidates)? else {
        println!("[-] 字典耗尽（{} 个口令），未命中", candidates.len());
        return Ok(None);
    };
    Ok(Some(WbStegoCrackHit {
        password: hit.password,
        algorithm: 0,
        ext: hit.field,
        body: hit.body,
        strong: hit.strong,
        tried: hit.tried as u64,
    }))
}

/// 判断 field 是否为 7-bit ASCII 扩展名/标记（无通配符），与 zsteg valid_ext? 一致。
fn is_ascii_marker(field: [u8; 3]) -> bool {
    field
        .iter()
        .all(|&b| (0x20..=0x7e).contains(&b) && b != b'*' && b != b'?')
}

/// 判断 field 是否为常规无加密帧的扩展名标记。
///
/// wbStego 用 3 字节承载原始文件扩展名，不足用 `/` 填充（见官方
/// `Prepend3CharExt`），实测样本出现 `txt`/`ABC`/`foo`/`\\` 等。
/// 首字节只可能是字母（扩展名首字符）或反斜杠（无扩展名的填充）；
/// mix/enc 遗留帧首字节为控制位 0x40（`@`）/0x80，据此排除。
fn is_plaintext_ext(field: [u8; 3]) -> bool {
    (field[0].is_ascii_alphabetic() || field[0] == b'\\') && is_ascii_marker(field)
}

/// 在提取流中定位 wbStego4 帧起点。
///
/// BMP 的原始像素流从字节 0 即为帧头；PNG（调色板 BGR LSB 流）前导若干零字节，
/// 帧头出现在第一个合法 `[size3(LE)][field3]` 组合处。加密帧（`00 FF hdr_len`）、
/// ASCII 标记帧、2.x/3.x control-byte 与 even 帧都会被定位，具体分类由
/// [`parse_frame`] 完成。
fn locate_frame(stream: &[u8]) -> Option<usize> {
    // 字节 0 即合法帧头时直接返回（BMP 常规路径）
    if let Some(size) = read_size3(stream)
        && (3..1_000_000).contains(&size)
    {
        return Some(0);
    }
    // PNG 路径：跳过前导零，优先扫描 field 可识别（ASCII/加密）的帧；
    // 记录首个非零 field 候选作为兜底（供 even/control-byte 分类报错）
    let mut fallback: Option<usize> = None;
    let mut i = 1;
    while i + 6 <= stream.len() {
        if let Some(size) = read_size3(&stream[i..])
            && (3..1_000_000).contains(&size)
        {
            let field = [stream[i + 3], stream[i + 4], stream[i + 5]];
            if is_plaintext_ext(field) || is_encrypted_marker(field) {
                return Some(i);
            }
            if fallback.is_none() && field.iter().any(|&b| b != 0) {
                fallback = Some(i);
            }
        }
        i += 1;
    }
    fallback
}

/// 识别并还原 PNG 通道流中的反转布局帧。
///
/// wbStego4open 本身只支持 BMP，PNG 样本由 BMP 转换而来，其 BGR 通道 LSB 流
/// 与 BMP 蓝通道流一致，呈现反转帧布局：
/// ```text
/// [0a 00 00 00 00 00] [block(18)] [16 00 00] [ext(3)]
/// ```
/// 其中 `16 00 00 + ext` 是标准帧尾，block 为按 6 字节（一整行 16 像素）
/// 首尾交换后的载荷。识别依据是流中同时存在 `[size,0,0][ASCII ext]` 帧尾，
/// 且其前方为 block 与 `0a 00 00 00 00 00` 反转头。
fn parse_reversed_layout(stream: &[u8]) -> Option<WbStegoPayload> {
    // 扫描标准帧尾 [size3(LE)][ascii ext]
    for tail in (6..stream.len().saturating_sub(5)).rev() {
        let size = read_size3(&stream[tail..])?;
        if !(3..1_000_000).contains(&size) {
            continue;
        }
        let field = [stream[tail + 3], stream[tail + 4], stream[tail + 5]];
        if !is_plaintext_ext(field) {
            continue;
        }
        // 帧尾前应是 block；block 前是反转头 0a 00 00 00 00 00
        // block 长度 = size - 3 - 1（标准 body 去掉结尾换行）
        let body_len = size - 3;
        let block_len = body_len.saturating_sub(1);
        if block_len == 0 || block_len % 3 != 0 {
            continue;
        }
        let block_start = tail.checked_sub(block_len)?;
        // 反转头恰在 block 前
        let head = block_start.checked_sub(6)?;
        if stream[head..head + 6] != [0x0A, 0, 0, 0, 0, 0] {
            continue;
        }
        let block = &stream[block_start..tail];
        // 三段首尾交换（每段 block_len/3，对应一整行像素）
        let seg = block_len / 3;
        let mut body = Vec::with_capacity(body_len);
        body.extend_from_slice(&block[2 * seg..]);
        body.extend_from_slice(&block[seg..2 * seg]);
        body.extend_from_slice(&block[..seg]);
        body.push(b'\n'); // 标准 body 以换行结尾
        return Some(WbStegoPayload {
            size,
            field,
            body,
            suspicious: false,
        });
    }
    None
}

/// 解析 wbStego 帧。
///
/// 无加密帧直接还原；`00 FF 01 <算法>` 加密帧在提供 `password` 时按算法解密
/// （解密结果前 3 字节为扩展名标记）；2.x/3.x control-byte 帧在提供 `password`
/// 时交由 [`crate::wbstego_legacy`] 按 Crypt→Unmix→ExtractPassword 顺序解密；
/// even 均匀散布帧先逆散布，再对还原出的内层帧按上述规则递归解析（加密 even
/// 同样支持，需提供口令）。
pub fn parse_frame(stream: &[u8], password: Option<&str>) -> anyhow::Result<WbStegoPayload> {
    parse_frame_impl(stream, password, true)
}

/// [`parse_frame`] 的内部实现。
///
/// `allow_even` 仅最外层为 `true`：even 帧逆散布后会递归解析内层帧，此时禁止
/// 再次命中 even 分支，避免恶意构造的嵌套散布导致无限递归。
fn parse_frame_impl(
    stream: &[u8],
    password: Option<&str>,
    allow_even: bool,
) -> anyhow::Result<WbStegoPayload> {
    anyhow::ensure!(stream.len() >= 6, "wbStego 数据过短，未发现有效帧");

    // BMP 帧从字节 0 开始；PNG 帧前导零，需扫描定位
    let start = locate_frame(stream).ok_or_else(|| {
        anyhow::anyhow!(
            "未发现 wbStego 帧头（合法 size + ASCII/加密 field），可能不是 wbStego 载体"
        )
    })?;
    let d = &stream[start..];

    let size = read_size3(d).ok_or_else(|| anyhow::anyhow!("wbStego 长度字段不完整"))?;
    anyhow::ensure!(
        size >= 3,
        "wbStego 长度字段异常（{size}），可能不是 wbStego 载体"
    );
    anyhow::ensure!(
        size < 1_000_000,
        "wbStego 长度字段（{size}）超出上限，疑似误判或非 wbStego 载体"
    );

    let field = [d[3], d[4], d[5]];

    // 1. 加密帧：00 FF hdr_len，加密头紧随 field 之后（优先于其他判定）
    if is_encrypted_marker(field) {
        let hdr_len = field[2] as usize;
        anyhow::ensure!(
            hdr_len == 1,
            "wbStego 加密头长度异常（{hdr_len} 字节），暂不支持"
        );
        let algo = *d
            .get(6)
            .ok_or_else(|| anyhow::anyhow!("wbStego 加密头不完整"))?;
        let name =
            algo_name(algo).ok_or_else(|| anyhow::anyhow!("wbStego 未知加密算法编号 {algo}"))?;
        let password = password.ok_or_else(|| {
            anyhow::anyhow!(
                "wbStego 加密载荷（{name}）：需用 --wbstego-password <口令> 提供解密口令"
            )
        })?;
        let body_end = (3 + size).min(d.len());
        anyhow::ensure!(body_end >= 7, "wbStego 加密载荷长度异常");
        let plain = decrypt_payload(algo, password, &d[7..body_end])?;
        // 官方加密前必先 Prepend3CharExt：明文 = 3 字节扩展名标记 + 原始数据
        anyhow::ensure!(plain.len() >= 3, "wbStego 解密结果过短，口令可能错误");
        let ext = [plain[0], plain[1], plain[2]];
        anyhow::ensure!(
            is_plaintext_ext(ext),
            "wbStego 解密结果不是有效扩展名标记，口令可能错误或数据损坏"
        );
        let body = plain[3..].to_vec();
        let suspicious = looks_binary(&body);
        return Ok(WbStegoPayload {
            size,
            field: ext,
            body,
            suspicious,
        });
    }

    // 2. 常规无加密帧：field 为首字节字母开头的 7-bit ASCII 扩展名/标记。
    //    需先于 control-byte 判定，因为 ASCII 首字节也可能置位高位（如 b't'=0x74）
    if is_plaintext_ext(field) {
        let body_end = (3 + size).min(d.len());
        let body = d[6..body_end].to_vec();
        return Ok(WbStegoPayload {
            size,
            field,
            body,
            suspicious: false,
        });
    }

    // 3. wbStego 2.x/3.x control byte（field 首字节高两位置位且非 ASCII 标记；
    //    mix/enc 帧以 0x40/0x80 等控制字节开头）。该遗留格式的 Crypt/Unmix 均
    //    以口令派生，必须提供 --wbstego-password。
    if field[0] & 0xC0 != 0 {
        let password = password.ok_or_else(|| {
            anyhow::anyhow!(
                "wbStego 2.x/3.x control-byte 帧（controlbyte=0x{:02x}）需要口令：\
                 请用 --wbstego-password <口令> 提供",
                field[0]
            )
        })?;
        let legacy = crate::wbstego_legacy::decrypt_legacy(d, password)?;
        // 遗留帧的 size 含 control byte；对外仍报告定位到的同一 size 值
        let suspicious = looks_binary(&legacy.body);
        return Ok(WbStegoPayload {
            size,
            field: legacy.field,
            body: legacy.body,
            suspicious,
        });
    }

    // 4. even 均匀散布帧：field 为 [inner_size, 0, 0]，size 占流比例高。
    //    逆散布不依赖随机填充内容，只靠 spacing/error 状态序列（见 wbstegoeven 模块）。
    //    入参 data 需剥离外层 3 字节 size；avail 为完整 LSB 流长度（BMP 时 d 即整流）。
    if looks_distributed(field, size, d.len()) {
        anyhow::ensure!(
            allow_even,
            "wbStego even 帧嵌套（逆散布结果仍是 even 帧），数据异常"
        );
        let data_end = (3 + size).min(d.len());
        let recovered = crate::wbstegoeven::undistribute(&d[3..data_end], stream.len() - start)?;
        // 逆散布结果是完整内层帧 [inner_size3(LE)][field...]：明文帧 field 为扩展名
        // 标记，加密帧为 00 FF 头或 control byte。递归解析即可复用三条解密通路。
        anyhow::ensure!(
            recovered.len() >= 6,
            "even 逆散布结果过短（{} 字节），数据可能损坏",
            recovered.len()
        );
        return parse_frame_impl(&recovered, password, false);
    }

    anyhow::bail!(
        "wbStego 帧标记字段无法识别（0x{:02x}{:02x}{:02x}）",
        field[0],
        field[1],
        field[2]
    );
}

/// 提取并解析的一站式入口。
pub fn extract(img: &Image, path: &Path, password: Option<&str>) -> anyhow::Result<WbStegoPayload> {
    anyhow::ensure!(
        matches!(img.format, ImgFormat::Bmp | ImgFormat::Png),
        "wbStego 提取仅支持 BMP/PNG 输入"
    );
    let stream = extract_stream(img, path)?;
    // PNG（BMP 转换产物）的通道 LSB 流呈反转布局，优先尝试该还原路径
    if img.format == ImgFormat::Png
        && let Some(payload) = parse_reversed_layout(&stream)
    {
        return Ok(payload);
    }
    parse_frame(&stream, password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_msb_matches_delphi_decode24() {
        // 字节 0xA5 = 10100101，先到比特为 1,0,1,0,0,1,0,1
        let bits = vec![1, 0, 1, 0, 0, 1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 1];
        let packed = pack_bits_msb(&bits);
        assert_eq!(packed, vec![0xA5, 0xC1]);
    }

    #[test]
    fn pack_msb_drops_trailing_bits() {
        let bits = vec![1, 0, 1]; // 不足 8 位
        assert!(pack_bits_msb(&bits).is_empty());
    }

    #[test]
    fn size3_little_endian() {
        assert_eq!(read_size3(&[0x16, 0x00, 0x00]), Some(22));
        assert_eq!(read_size3(&[0x51, 0x00, 0x00]), Some(81));
        assert_eq!(read_size3(&[0x01, 0x02, 0x03]), Some(0x030201));
        assert_eq!(read_size3(&[0x01, 0x02]), None);
    }

    #[test]
    fn parses_plaintext_frame() {
        // 复刻 wbsteg_noenc 帧：22 00 00 | "txt" | 19 字节 body | 0a 00 00
        let body = b"SuperSecretMessage\n";
        let mut stream = vec![22u8, 0, 0];
        stream.extend_from_slice(b"txt");
        stream.extend_from_slice(body);
        stream.extend_from_slice(&[0x0A, 0, 0]);
        let payload = parse_frame(&stream, None).expect("应成功解析无加密帧");
        assert_eq!(payload.size, 22);
        assert_eq!(&payload.field, b"txt");
        assert_eq!(payload.body, body);
    }

    #[test]
    fn parses_custom_ext_marker() {
        // 复刻 wbsteg_noenc_ext_ABC：field 为任意 7-bit ASCII 标记
        let body = b"SuperSecretMessage\n";
        let mut stream = vec![22u8, 0, 0];
        stream.extend_from_slice(b"ABC");
        stream.extend_from_slice(body);
        let payload = parse_frame(&stream, None).unwrap();
        assert_eq!(&payload.field, b"ABC");
        assert_eq!(payload.body, body);
    }

    #[test]
    fn encrypted_frame_requires_password() {
        // 00 FF 01 | algo=1(Blowfish) | 密文：未提供口令时应明确提示
        let stream = vec![0x1A, 0, 0, 0x00, 0xFF, 0x01, 0x01, 0x0D, 0x43, 0xF5];
        let err = parse_frame(&stream, None).unwrap_err().to_string();
        assert!(err.contains("加密"), "错误应提示加密，实际：{err}");
        assert!(err.contains("Blowfish"));
        assert!(err.contains("--wbstego-password"), "应提示口令参数：{err}");
    }

    #[test]
    fn encrypted_frame_wrong_password_is_not_silent() {
        // 同一帧用错误口令解密：应被扩展名标记校验拒绝，或标记 suspicious 告警。
        // （wbStego 加密帧无认证码，3 字节标记对错误口令只有约 97% 排除率）
        let stream = vec![0x1A, 0, 0, 0x00, 0xFF, 0x01, 0x01, 0x0D, 0x43, 0xF5];
        match parse_frame(&stream, Some("wrong-password")) {
            Err(err) => {
                let msg = err.to_string();
                assert!(
                    msg.contains("口令可能错误") || msg.contains("扩展名标记"),
                    "实际：{msg}"
                );
            }
            Ok(payload) => assert!(
                payload.suspicious,
                "错误口令若未被拒绝，必须标记可疑：field={:?} body={:?}",
                payload.field, payload.body
            ),
        }
    }

    #[test]
    fn undistributes_plaintext_even_frame() {
        // 用真实无加密 even BMP 的 LSB 流验证 parse_frame 端到端还原（与命令行同通路）。
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("samples/wbstego/wbsteg_noenc_even.bmp");
        let img = crate::imageio::Image::load(&path).expect("加载 even 样本");
        let stream = extract_stream(&img, &path).expect("提取 LSB 流");
        let payload = parse_frame(&stream, None).expect("无加密 even 帧应可还原");
        assert_eq!(&payload.field, b"txt");
        assert_eq!(&payload.body, b"SuperSecretMessage\n");
    }

    #[test]
    fn decrypts_mix_even_frame_with_password() {
        // 加密 even（先 mix 再散布）：逆散布后按 legacy control-byte 通路解密。
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("samples/wbstego/wbsteg_mix_pass_1_even.bmp");
        let img = crate::imageio::Image::load(&path).expect("加载 mix even 样本");
        let stream = extract_stream(&img, &path).expect("提取 LSB 流");
        let payload = parse_frame(&stream, Some("1")).expect("mix even 帧应可解密");
        assert_eq!(&payload.field, b"txt");
        assert_eq!(&payload.body, b"SuperSecretMessage\n");
    }

    #[test]
    fn decrypts_rijndael_even_frame_with_password() {
        // 加密 even（4.x Rijndael 后再散布）：逆散布后按 00 FF 加密帧通路解密。
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("samples/wbstego/wbsteg_rijndael_pass_pass_even.bmp");
        let img = crate::imageio::Image::load(&path).expect("加载 Rijndael even 样本");
        let stream = extract_stream(&img, &path).expect("提取 LSB 流");
        let payload = parse_frame(&stream, Some("pass")).expect("Rijndael even 帧应可解密");
        assert_eq!(&payload.field, b"txt");
        assert_eq!(&payload.body, b"SuperSecretMessage\n");
    }

    #[test]
    fn encrypted_even_frame_requires_password() {
        // 加密 even 帧缺少口令时必须明确要求 --wbstego-password，而非输出乱码。
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("samples/wbstego/wbsteg_mix_pass_1_even.bmp");
        let img = crate::imageio::Image::load(&path).expect("加载加密 even 样本");
        let stream = extract_stream(&img, &path).expect("提取 LSB 流");
        let err = parse_frame(&stream, None).unwrap_err().to_string();
        assert!(
            err.contains("口令") || err.contains("password"),
            "实际：{err}"
        );
    }

    #[test]
    fn rejects_legacy_control_byte() {
        // control byte 高两位置位（0x80）
        let stream = vec![10u8, 0, 0, 0x80, 0x00, 0x00, 1, 2, 3, 4];
        let err = parse_frame(&stream, None).unwrap_err().to_string();
        assert!(err.contains("2.x/3.x"), "实际：{err}");
    }

    #[test]
    fn parses_reversed_layout_png_frame() {
        // 复刻 PNG BGR 通道流的反转布局：
        // 66 字节前导零 + [0a 00 00 00 00 00] + block(18) + [16 00 00] + txt
        let target = b"SuperSecretMessage"; // 18 字节
        // block = target 三段（每段 6 字节）首尾交换
        let block = [&target[12..], &target[6..12], &target[..6]].concat();
        let mut stream = vec![0u8; 66];
        stream.extend_from_slice(&[0x0A, 0, 0, 0, 0, 0]);
        stream.extend_from_slice(&block);
        stream.extend_from_slice(&[0x16, 0, 0]);
        stream.extend_from_slice(b"txt");
        let payload = parse_reversed_layout(&stream).expect("应识别反转布局");
        assert_eq!(payload.size, 22);
        assert_eq!(&payload.field, b"txt");
        // 还原后补换行，与 BMP 标准 body 对齐
        assert_eq!(payload.body, b"SuperSecretMessage\n");
    }

    #[test]
    fn reversed_layout_ignores_non_matching_stream() {
        // 普通标准帧不应被反转布局误识别
        let body = b"SuperSecretMessage\n";
        let mut stream = vec![22u8, 0, 0];
        stream.extend_from_slice(b"txt");
        stream.extend_from_slice(body);
        assert!(parse_reversed_layout(&stream).is_none());
    }

    #[test]
    fn rejects_garbage_and_oversized_length() {
        assert!(parse_frame(&[1, 2], None).is_err());
        let big = vec![0xFF, 0xFF, 0xFF, 0, 0, 0, 1, 2, 3];
        assert!(parse_frame(&big, None).is_err());
        let zero = vec![0, 0, 0, b't', b'x', b't', 1, 2];
        assert!(parse_frame(&zero, None).is_err());
    }

    #[test]
    fn bgr_png_carrier_order() {
        // 2 个 RGBA 像素：(R,G,B,A)
        let pixels = vec![
            10, 20, 30, 40, // px0
            11, 21, 31, 41, // px1
        ];
        let img = Image {
            format: ImgFormat::Png,
            width: 2,
            height: 1,
            pixels,
            imagedata: Vec::new(),
            metadata: Default::default(),
            chunks: Vec::new(),
            extradata: Vec::new(),
        };
        let carrier = png_carrier_bytes(&img);
        // BGR 顺序、跳过 alpha
        assert_eq!(carrier, vec![30, 20, 10, 31, 21, 11]);
    }
}
