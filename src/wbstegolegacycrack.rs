//! wbStego 2.x/3.x control-byte legacy 帧的口令字典爆破。
//!
//! 本模块在 [`crate::wbstego_legacy::decrypt_legacy`] 的单口令解密能力之上做字典
//! 枚举，自身不实现任何密码学原语。帧布局（`[size3][control][ext3][body]`，
//! control bit7=Crypt / bit6=Mix / bit0=transmit，解密序 Crypt→Unmix→
//! ExtractPassword）与 [`crate::wbstego_legacy`] 完全一致。
//!
//! ## 为什么需要启发式
//! legacy 帧没有任何校验和或认证码：错误口令经 XOR/逆混合后**总会产出字节**，
//! [`crate::wbstego_legacy::decrypt_legacy`] 通常不会报错。因此命中判定完全依赖
//! 对输出 `field`（3 字节扩展名标记）与 `body` 的启发式检查，必须保守：
//!
//! 1. `field` 必须是合法明文扩展名标记（首字节为 ASCII 字母或反斜杠，其余为
//!    不含通配符的 7-bit ASCII），否则直接排除。该条件可过滤绝大多数错误口令；
//! 2. `field` 命中已知二进制扩展名（png/jpg/gif/bmp/zip/rar/pdf）且 `body`
//!    以对应文件魔数开头 → 强命中；
//! 3. `body` 可打印比例 ≥ [`STRONG_PRINTABLE_RATIO`]（0.95）→ 强命中；
//! 4. `body` 可打印比例 ≥ [`WEAK_PRINTABLE_RATIO`]（0.5）→ 弱命中
//!    （`strong=false`，仍有假阳性可能，调用方须明确提示）；
//! 5. 其余情况不命中。
//!
//! 枚举策略：强命中立即返回；弱命中只记录**第一个**候选并继续枚举，字典耗尽
//! 后若无强命中才返回该弱命中；全部不命中返回 `Ok(None)`。
//!
//! ## 伪弱命中守卫（裸控制字节）
//! 仅有可打印比例并不够：实测 `wbsteg_enc_pass_pass.bmp` 用标注口令 `pass`
//! 解出的 field 恰好是合法 ASCII 标记 `ui$`、正文可打印比例约 0.74，纯比例
//! 口径会把它误判为弱命中。其正文夹杂 `0x02/0x13/0x15` 等低位裸控制字节，
//! 而真实文本/常规载荷只可能出现 `\t`/`\n`/`\r` 这类空白控制符。因此比例
//! 判定前先做裸控制字节守卫（魔数强命中路径除外，二进制格式本就含控制字节）。
//!
//! ## 已知边界与不兼容结论
//! - 启发式只能证明“输出像明文”，不能证明口令唯一正确；二进制载荷（可打印
//!   比例天然偏低）可能被漏报，随机乱码也可能偶然构成弱命中，故弱命中必须标注。
//! - 真实样本 `wbsteg_enc_pass_pass.bmp`（control 0x80，标注口令 pass）已实证
//!   **不是** wbStego 4.3open 的 MLKBBS 密钥流生成：反推密钥流尾部 13 字节恒为
//!   0x41，任何 BBS 变体都不可能产生如此长程常量。任何口令都解不出可读明文，
//!   本模块对其只会得到 `None`，不会伪造命中（见单元测试）。
//! - 4.x 块加密帧（`00 FF` 头）不属于本模块，[`crate::wbstego_legacy::decrypt_legacy`]
//!   会直接报错，枚举时跳过该候选；帧类型预判可用 [`is_legacy_control_frame`]。

// 模块当前仅由测试与后续主流程接线引用，保留 allow(dead_code) 避免警告噪音。
#![allow(dead_code)]

use crate::wbstego_legacy::decrypt_legacy;

/// 强命中的正文可打印比例阈值（与 [`crate::wbstego`] 的 4.x 爆破判定一致）。
const STRONG_PRINTABLE_RATIO: f64 = 0.95;

/// 弱命中的正文可打印比例下限；低于该值视为乱码，不命中。
const WEAK_PRINTABLE_RATIO: f64 = 0.5;

/// 字典爆破命中结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyCrackHit {
    /// 命中的字典口令。
    pub password: String,
    /// 解密得到的 3 字节扩展名标记。
    pub field: [u8; 3],
    /// 扩展名标记之后的正文。
    pub body: Vec<u8>,
    /// 强命中（魔数匹配或正文高度可打印）为 true；弱命中为 false。
    pub strong: bool,
    /// 命中时累计已尝试的候选数（含命中候选，从 1 起计）。
    pub tried: usize,
}

/// 判断 3 字节字段是否为合法 7-bit ASCII 标记（不含通配符 `*`/`?`）。
fn is_ascii_marker(field: [u8; 3]) -> bool {
    field
        .iter()
        .all(|&b| (0x20..=0x7e).contains(&b) && b != b'*' && b != b'?')
}

/// 首字节为字母或反斜杠、且整体为 7-bit ASCII 时视为明文扩展名标记。
///
/// 与 [`crate::wbstego_legacy`] / [`crate::wbstego`] 内部同名判定保持同一口径。
fn is_plaintext_ext(field: [u8; 3]) -> bool {
    (field[0].is_ascii_alphabetic() || field[0] == b'\\') && is_ascii_marker(field)
}

/// 已知二进制扩展名对应的文件魔数（命中时作为强证据）。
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

/// 计算正文的可打印比例（图形字符与空格/换行/回车/制表符视为可打印）。
///
/// 空正文按 1.0 处理，与 [`crate::wbstego`] 的口径保持一致。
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

/// 裸控制字节守卫：正文若含有 `\t`/`\n`/`\r` 之外的 ASCII 控制字节（<0x20），
/// 则不可能是正常文本，直接否决比例判定。
///
/// 这是针对 `wbsteg_enc_pass_pass.bmp` 类伪弱命中的保守防线：错误口令的 XOR
/// 产物常夹杂 0x00..0x1F 裸控制字节，而真实文本不会（DEL=0x7F 同样视为异常）。
fn contains_bare_control(data: &[u8]) -> bool {
    data.iter()
        .any(|&b| b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') || b == 0x7F)
}

/// 对单候选的解密结果做启发式分级。
///
/// 返回 `None` 表示不构成命中；返回 `Some(true)` 为强命中、`Some(false)` 为弱命中。
fn classify(field: [u8; 3], body: &[u8]) -> Option<bool> {
    if !is_plaintext_ext(field) {
        return None;
    }
    // 魔数强命中优先：已知二进制格式本就允许控制字节，不走文本守卫。
    if let Some(magic) = known_magic(&field)
        && body.starts_with(magic)
    {
        return Some(true);
    }
    if contains_bare_control(body) {
        return None;
    }
    let ratio = printable_ratio(body);
    if ratio >= STRONG_PRINTABLE_RATIO {
        Some(true)
    } else if ratio >= WEAK_PRINTABLE_RATIO {
        Some(false)
    } else {
        None
    }
}

/// 预判提取流是否为 wbStego 2.x/3.x control-byte legacy 帧。
///
/// 供主流程在帧类型分派时使用：长度字段合法、首帧既不是 4.x `00 FF` 加密头、
/// 也不是明文 ASCII 扩展名标记，且首字节高两位（bit7/bit6）至少置一。
/// 注意 ASCII 字母（如 `t`=0x74）bit6 也为 1，故必须先排除明文标记再判控制位。
pub fn is_legacy_control_frame(stream: &[u8]) -> bool {
    if stream.len() < 4 {
        return false;
    }
    let size = u32::from_le_bytes([stream[0], stream[1], stream[2], 0]) as usize;
    if size < 1 || 3 + size > stream.len() {
        return false;
    }
    let frame = &stream[3..3 + size];
    let head = [
        frame[0],
        frame.get(1).copied().unwrap_or(0),
        frame.get(2).copied().unwrap_or(0),
    ];
    // 4.x 块加密帧（00 FF hdr_len）不属于 legacy。
    if head[0] == 0x00 && head[1] == 0xFF {
        return false;
    }
    // 明文扩展名帧（含无 control byte 的 legacy 明文帧）不属于 control-byte 帧。
    if is_plaintext_ext(head) {
        return false;
    }
    frame[0] & 0xC0 != 0
}

/// 对 legacy 帧执行口令字典爆破。
///
/// 逐候选调用 [`decrypt_legacy`]：解密报错（如口令派生 BBS 模数为 0、帧结构
/// 异常）的候选直接跳过；通过 [`classify`] 启发式的候选按“强命中优先”规则返回。
/// 字典为空或全部不命中时返回 `Ok(None)`。本函数为纯函数，不做任何 I/O。
pub fn crack(stream: &[u8], wordlist: &[String]) -> anyhow::Result<Option<LegacyCrackHit>> {
    let mut weak_hit: Option<LegacyCrackHit> = None;

    for (index, candidate) in wordlist.iter().enumerate() {
        let tried = index + 1;
        let Ok(payload) = decrypt_legacy(stream, candidate) else {
            continue;
        };
        let Some(strong) = classify(payload.field, &payload.body) else {
            continue;
        };
        let hit = LegacyCrackHit {
            password: candidate.clone(),
            field: payload.field,
            body: payload.body,
            strong,
            tried,
        };
        if strong {
            return Ok(Some(hit));
        }
        // 弱命中仅保留第一个候选，继续枚举寻找强命中。
        weak_hit.get_or_insert(hit);
    }

    Ok(weak_hit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn sample(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("samples/wbstego")
            .join(name)
    }

    /// 读取 BMP 原始像素区并还原 LSB 字节流（MSB-first 打包，24bpp、含行填充）。
    /// 与 wbstego_legacy.rs 测试中的 bmp_stream 同口径。
    fn bmp_stream(name: &str) -> Vec<u8> {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(sample(name)).expect("样本应存在");
        let mut header = [0u8; 14];
        f.read_exact(&mut header).unwrap();
        assert_eq!(&header[0..2], b"BM");
        let off = u32::from_le_bytes([header[10], header[11], header[12], header[13]]) as u64;
        let mut dib = [0u8; 40];
        f.read_exact(&mut dib).unwrap();
        let width = u32::from_le_bytes([dib[4], dib[5], dib[6], dib[7]]) as usize;
        let height = i32::from_le_bytes([dib[8], dib[9], dib[10], dib[11]]).unsigned_abs() as usize;
        let bpp = u16::from_le_bytes([dib[14], dib[15]]) as usize / 8;
        let row = (width * bpp).div_ceil(4) * 4;
        f.seek(SeekFrom::Start(off)).unwrap();
        let mut raw = vec![0u8; row * height];
        f.read_exact(&mut raw).unwrap();
        let bits: Vec<u8> = raw.iter().map(|b| b & 1).collect();
        let mut out = Vec::with_capacity(bits.len() / 8);
        for chunk in bits.as_chunks::<8>().0 {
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

    /// 构造无 control byte 的明文 legacy 帧（`[size3][ext3][body]`），
    /// 用于弱命中/阈值边界测试；decrypt_legacy 的明文分支与 control 分支
    /// 产出同一套 field/body，启发式分级路径完全共用。
    fn plaintext_frame(field: &[u8; 3], body: &[u8]) -> Vec<u8> {
        let size = (3u32 + body.len() as u32).to_le_bytes();
        let mut stream = vec![size[0], size[1], size[2]];
        stream.extend_from_slice(field);
        stream.extend_from_slice(body);
        stream
    }

    /// 三个 mix 真实样本共用的断言：正确口令在干扰项之后被命中，且为强命中。
    fn assert_mix_sample_cracked(name: &str, password: &str, expected_tried: usize) {
        let stream = bmp_stream(name);
        assert!(
            is_legacy_control_frame(&stream),
            "{name} 应识别为 control-byte 帧"
        );
        let wordlist: Vec<String> = ["wrong-one", "wrong-two", password, "post-noise"]
            .into_iter()
            .map(String::from)
            .collect();
        let hit = crack(&stream, &wordlist)
            .expect("爆破不应报错")
            .unwrap_or_else(|| panic!("{name} 应命中口令 {password:?}"));
        assert_eq!(hit.password, password, "{name}: 命中口令错误");
        assert_eq!(&hit.field, b"txt", "{name}: field 应为 txt");
        assert_eq!(hit.body, b"SuperSecretMessage\n", "{name}: 正文不匹配");
        assert!(hit.strong, "{name}: 真实样本应为强命中");
        assert_eq!(hit.tried, expected_tried, "{name}: tried 计数错误");
    }

    #[test]
    fn crack_mix_sample_pass_1() {
        assert_mix_sample_cracked("wbsteg_mix_pass_1.bmp", "1", 3);
    }

    #[test]
    fn crack_mix_sample_foobar() {
        assert_mix_sample_cracked("wbsteg_mix_pass_foobar.bmp", "foobar", 3);
    }

    #[test]
    fn crack_mix_sample_pass() {
        assert_mix_sample_cracked("wbsteg_mix_pass_pass.bmp", "pass", 3);
    }

    #[test]
    fn crack_all_wrong_passwords_returns_none() {
        let stream = bmp_stream("wbsteg_mix_pass_pass.bmp");
        let wordlist: Vec<String> = ["wrong", "hello", "nopass", "xyz", ""]
            .into_iter()
            .map(String::from)
            .collect();
        let hit = crack(&stream, &wordlist).expect("爆破不应报错");
        assert!(hit.is_none(), "全错误口令不得产生命中: {hit:?}");
    }

    #[test]
    fn crack_empty_wordlist_returns_none() {
        let stream = bmp_stream("wbsteg_mix_pass_1.bmp");
        let hit = crack(&stream, &[]).expect("空字典不应报错");
        assert!(hit.is_none());
    }

    #[test]
    fn crack_encrypted_incompatible_sample_never_falsely_hits() {
        // wbsteg_enc_pass_pass.bmp 非 4.3open MLKBBS 生成（见模块文档），
        // 即使字典含标注口令 pass，也必须返回 None，绝不伪造可读明文。
        let stream = bmp_stream("wbsteg_enc_pass_pass.bmp");
        assert!(is_legacy_control_frame(&stream));
        let wordlist: Vec<String> = [
            "pass", "1", "foobar", "password", "admin", "test", "wb", "stego",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let hit = crack(&stream, &wordlist).expect("爆破不应报错");
        assert!(hit.is_none(), "不兼容加密样本不得产生伪命中: {hit:?}");
        // 直接验证守卫成因：pass 解出的 field=ui$ 是合法 ASCII 标记、正文可打印比例
        // 约 0.74（单看比例会落入弱命中），但正文含 0x02/0x13/0x15 等裸控制字节，
        // classify 必须将其否决。
        let payload = decrypt_legacy(&stream, "pass").unwrap();
        assert_eq!(&payload.field, b"ui$");
        assert!(printable_ratio(&payload.body) >= WEAK_PRINTABLE_RATIO);
        assert!(contains_bare_control(&payload.body));
        assert_eq!(classify(payload.field, &payload.body), None);
    }

    #[test]
    fn crack_weak_hit_is_flagged_not_strong() {
        // 20 字节正文：12 可打印 + 8 个高位不可打印字节（避开裸控制字节，
        // 以专门验证比例区间而非控制字节守卫），比例 0.6，落在 [0.5, 0.95) 弱命中区间。
        let body = [
            b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', 0x80, 0x81,
            0x90, 0xA0, 0xB0, 0xC0, 0xFE, 0xFF,
        ];
        let stream = plaintext_frame(b"txt", &body);
        assert!(
            !is_legacy_control_frame(&stream),
            "明文帧不应被判为 control 帧"
        );
        let wordlist = vec![String::from("whatever")];
        let hit = crack(&stream, &wordlist)
            .expect("爆破不应报错")
            .expect("0.6 可打印比例应构成弱命中");
        assert!(!hit.strong, "弱命中必须 strong=false");
        assert_eq!(hit.password, "whatever");
        assert_eq!(&hit.field, b"txt");
        assert_eq!(hit.body, body);
        assert_eq!(hit.tried, 1);
    }

    #[test]
    fn crack_below_weak_threshold_returns_none() {
        // 20 字节正文：4 可打印 + 16 个高位不可打印字节，比例 0.2 < 0.5，不得命中。
        let mut body = vec![0x80u8; 16];
        body.extend_from_slice(b"abcd");
        let stream = plaintext_frame(b"txt", &body);
        let wordlist = vec![String::from("whatever")];
        let hit = crack(&stream, &wordlist).expect("爆破不应报错");
        assert!(hit.is_none(), "低可打印比例乱码不得命中: {hit:?}");
    }

    #[test]
    fn crack_known_magic_is_strong_hit() {
        // field=png 且 body 以 PNG 魔数开头：即使后续为二进制，也按魔数强命中。
        let body = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF];
        let stream = plaintext_frame(b"png", &body);
        let wordlist = vec![String::from("pw")];
        let hit = crack(&stream, &wordlist).unwrap().expect("魔数应强命中");
        assert!(hit.strong);
        assert_eq!(&hit.field, b"png");
        assert_eq!(hit.body, body);
    }

    #[test]
    fn classify_boundaries_and_guard() {
        // 全可打印正文 → 强命中
        assert_eq!(classify(*b"txt", b"SuperSecretMessage\n"), Some(true));
        // 4 字节中 2 个高位不可打印、无裸控制字节，比例 0.5 恰好达到弱命中下限
        assert_eq!(classify(*b"txt", &[b'a', b'b', 0x80, 0xFF]), Some(false));
        // 可打印比例不足 0.5 → 不命中
        assert_eq!(classify(*b"txt", &[b'a', 0x80, 0x90, 0xFF]), None);
        // 即使可打印比例达标，含裸控制字节也必须否决（enc 样本伪命中场景的回归守卫）
        assert_eq!(classify(*b"txt", &[b'a', 0x02, b'b', 0x13]), None);
        assert_eq!(classify(*b"txt", &[0x00u8; 8]), None);
        // \t/\n/\r 是合法文本空白，不触发守卫
        assert_eq!(classify(*b"txt", b"line1\nline2\t\r"), Some(true));
        // 非法扩展名标记直接拒绝
        assert_eq!(classify([0x80, 0x00, 0x01], b"all printable here"), None);
        // 魔数路径不受裸控制字节守卫影响
        assert_eq!(
            classify(*b"png", &[0x89, b'P', b'N', b'G', 0x00, 0x01]),
            Some(true)
        );
    }

    #[test]
    fn crack_keeps_first_weak_hit_when_no_strong_follows() {
        // 合成弱命中帧（0.6 可打印、无裸控制字节）：两个候选均弱命中，
        // 应保留字典中的第一个候选并标注 strong=false。
        let body = [
            b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j', b'k', b'l', 0x80, 0x81,
            0x90, 0xA0, 0xB0, 0xC0, 0xFE, 0xFF,
        ];
        let stream = plaintext_frame(b"txt", &body);
        let wordlist = vec![String::from("first-weak"), String::from("second-weak")];
        let hit = crack(&stream, &wordlist).unwrap().expect("应弱命中");
        assert!(!hit.strong);
        assert_eq!(hit.password, "first-weak");
        assert_eq!(hit.tried, 1);
    }

    #[test]
    fn legacy_control_frame_detection() {
        // 真实 mix/enc control-byte 帧 → true
        assert!(is_legacy_control_frame(&bmp_stream(
            "wbsteg_mix_pass_pass.bmp"
        )));
        assert!(is_legacy_control_frame(&bmp_stream(
            "wbsteg_enc_pass_pass.bmp"
        )));
        // 无 control byte 的明文帧 → false
        let plain = plaintext_frame(b"txt", b"SuperSecretMessage\n");
        assert!(!is_legacy_control_frame(&plain));
        // 4.x 加密头 00 FF → false
        let v4 = vec![4u8, 0, 0, 0x00, 0xFF, 0x01, 0x01];
        assert!(!is_legacy_control_frame(&v4));
        // 过短/长度越界 → false
        assert!(!is_legacy_control_frame(&[0x40, 0x00]));
        assert!(!is_legacy_control_frame(&[0xFF, 0xFF, 0xFF, 0x40]));
    }
}
