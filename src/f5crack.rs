#![allow(dead_code)]

//! JPEG F5 隐写口令字典爆破（纯函数式，零 IO 耦合）。
//!
//! 本模块在 [`crate::f5::extract`] 已有的确定性提取之上做逐候选口令尝试：
//! - F5 的口令只用于派生 Fisher-Yates 置换与头部/载荷的伪随机填充，错误口令会让
//!   解出的头部长度、矩阵编码参数 k 或系数预算失去合理性，[`crate::f5::extract`]
//!   内部已对这些情况 `bail!`（头部长度越界、k 非法、系数耗尽等），因此错误口令
//!   通常直接返回 `Err`，这里统一吞掉并继续下一个候选。
//! - 极少数情况下错误口令可能在结构上侥幸通过头部强校验，故在 `Ok` 之后再做一次
//!   轻量的可打印/合理性复核（载荷非空且全部落在可打印 ASCII 或常见空白字符内），
//!   过滤纯噪声导致的碰撞，不做任何文件格式猜测以免误杀真实二进制载荷。
//!
//! 边界约定：
//! - 字典为空、全部候选失败时返回 `Ok(None)`；
//! - 输入不是合法 JPEG（含非 JPEG、截断 JPEG）时，每个候选的提取都会失败，
//!   最终同样返回 `Ok(None)`，调用方无需为坏输入单独处理 `Err`；
//! - 命中即短路返回，`F5CrackHit::tried` 记录命中时（含命中候选）已尝试的个数。

use crate::f5;

/// F5 字典爆破命中结果。
#[derive(Debug, Clone)]
pub struct F5CrackHit {
    /// 命中的候选口令。
    pub password: String,
    /// 命中载荷的矩阵编码参数 k。
    pub k: usize,
    /// 解出载荷实际消费的非零 AC 系数个数。
    pub used_coefficients: usize,
    /// 解出的载荷字节。
    pub data: Vec<u8>,
    /// 命中时（含命中候选）已尝试的口令数。
    pub tried: usize,
}

/// 对提取成功的载荷做轻量合理性复核，过滤结构校验碰撞产生的纯噪声。
///
/// 要求载荷非空，且每个字节是可打印 ASCII（`0x20..=0x7E`）或常见空白
/// （`\t` / `\n` / `\r`）。F5 常见 CTF 载荷均为文本，该约束足以排除绝大多数
/// 随机碰撞，同时不会误伤带换行的文本载荷。
fn plausible(data: &[u8]) -> bool {
    !data.is_empty()
        && data
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))
}

/// 对 JPEG 原始字节执行 F5 口令字典爆破。
///
/// 逐候选调用 [`f5::extract`]：错误口令产生的 `Err` 被吞掉并继续；`Ok` 且通过
/// [`plausible`] 复核即判定命中并短路返回；字典耗尽仍未命中返回 `Ok(None)`。
/// 本函数不读取文件、不打印日志，字典与样本字节均由调用方提供。
pub fn crack(raw: &[u8], wordlist: &[String]) -> anyhow::Result<Option<F5CrackHit>> {
    for (index, candidate) in wordlist.iter().enumerate() {
        let Ok(payload) = f5::extract(raw, Some(candidate)) else {
            continue;
        };
        if !plausible(&payload.data) {
            continue;
        }
        return Ok(Some(F5CrackHit {
            password: candidate.clone(),
            k: payload.k,
            used_coefficients: payload.used_coefficients,
            data: payload.data,
            tried: index + 1,
        }));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与 `src/f5.rs` 测试相同的样本定位方式：编译期内嵌真实 F5 样本（口令 ctf123）。
    fn real_sample() -> &'static [u8] {
        include_bytes!("../samples/f5_embedded.jpg")
    }

    fn expected_payload() -> &'static [u8] {
        b"F5_SECRET_PAYLOAD_2026_CTF_FLAG_DATA\n"
    }

    #[test]
    fn real_sample_hits_with_distractors() {
        let wordlist: Vec<String> = [
            "wrong", "password", "123456", "abc123", "admin", "ctf123", "letmein",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let hit = crack(real_sample(), &wordlist)
            .expect("爆破过程本身不应报错")
            .expect("真实样本必须在字典中命中 ctf123");

        assert_eq!(hit.password, "ctf123");
        assert_eq!(hit.k, 7, "参考实现输出 (1, 127, 7) code used");
        assert_eq!(hit.used_coefficients, 5493);
        assert_eq!(hit.data, expected_payload());
        assert_eq!(hit.data.len(), 37);
        // ctf123 位于字典第 6 位（1-based），tried 必须包含命中候选。
        assert_eq!(hit.tried, 6);
    }

    #[test]
    fn all_wrong_passwords_return_none() {
        let wordlist: Vec<String> = ["abc123", "wrong", "password", "123456", "admin"]
            .into_iter()
            .map(String::from)
            .collect();
        let hit = crack(real_sample(), &wordlist).expect("爆破过程本身不应报错");
        assert!(hit.is_none(), "全错误口令字典不应命中");
    }

    #[test]
    fn empty_wordlist_returns_none() {
        let hit = crack(real_sample(), &[]).expect("空字典不应报错");
        assert!(hit.is_none());
    }

    #[test]
    fn non_jpeg_and_truncated_jpeg_return_none() {
        // 非 JPEG：所有候选提取都失败，明确返回 None 而非 Err。
        let not_jpeg: Vec<u8> = b"this is definitely not a jpeg file".to_vec();
        let wordlist: Vec<String> = ["ctf123", "abc123"].into_iter().map(String::from).collect();
        assert!(crack(&not_jpeg, &wordlist).unwrap().is_none());

        // 截断 JPEG：保留 SOI/文件头但砍掉绝大部分熵数据，提取必然失败。
        let sample = real_sample();
        let truncated = &sample[..sample.len().min(64)];
        assert!(truncated.len() < sample.len(), "测试前提：样本确实被截断");
        assert!(crack(truncated, &wordlist).unwrap().is_none());
    }

    #[test]
    fn hit_at_first_position() {
        let wordlist: Vec<String> = ["ctf123", "nope1", "nope2"]
            .into_iter()
            .map(String::from)
            .collect();
        let hit = crack(real_sample(), &wordlist).unwrap().unwrap();
        assert_eq!(hit.password, "ctf123");
        assert_eq!(hit.tried, 1);
        assert_eq!(hit.data, expected_payload());
    }

    #[test]
    fn hit_at_last_position() {
        let wordlist: Vec<String> = ["nope1", "nope2", "nope3", "ctf123"]
            .into_iter()
            .map(String::from)
            .collect();
        let hit = crack(real_sample(), &wordlist).unwrap().unwrap();
        assert_eq!(hit.password, "ctf123");
        assert_eq!(hit.tried, 4);
        assert_eq!(hit.k, 7);
        assert_eq!(hit.data, expected_payload());
    }

    #[test]
    fn plausible_rejects_noise_and_accepts_text() {
        assert!(!plausible(&[]), "空载荷不合理");
        assert!(
            !plausible(&[0x00, 0x01, 0xfe, 0xff]),
            "随机二进制噪声不合理"
        );
        assert!(plausible(b"plain ascii text"));
        assert!(plausible(b"with\ttab and\nnewline\r"));
        assert!(plausible(expected_payload()));
    }
}
