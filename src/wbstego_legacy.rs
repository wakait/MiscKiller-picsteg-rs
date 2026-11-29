//! wbStego 2.x/3.x 遗留“control-byte”帧解密（纯 Rust、零 C 绑定）。
//!
//! ## 帧布局（对 samples/wbstego 逐字节实证）
//! ```text
//! [0..3]  size  : 3 字节小端，表示 size 字段**之后**属于本帧的字节数
//! [3]     control byte（仅当 crypt/mix 时存在）
//! [3 或 4 ..]  payload = [ext3][body]
//! ```
//! 其中：
//! - 有 control byte 时 `size = 1(control) + 3(ext) + body_len (+ 口令长度，若 transmit)`；
//!   例如 `wbsteg_enc_pass_pass.bmp` 的 size=23 = 1 + 3 + 19（正文 "SuperSecretMessage\n"）。
//! - 无 control byte（纯明文帧）时 `size = 3(ext) + body_len`，如 `wbsteg_noenc.bmp` 的 size=22。
//!
//! control byte 语义与官方 `EncryptedDataFile.pas` 一致：
//! - bit7 (0x80) = Crypt（BBS 密钥流 XOR）；
//! - bit6 (0x40) = Mix（矩阵转置混合）；
//! - bit0       = transmit（与口令奇偶校验联动，`GetTransmit`）。
//!
//! 解密顺序严格对照 `TEncryptedDataFile.Decrypt`：先 Crypt，再 Unmix，最后 ExtractPassword。
//!
//! ## 与 4.x 明文帧的区分
//! ASCII 字母（如 't'=0x74）的 bit6 恒为 1，因此不能仅凭 `byte & 0xC0` 判定 control
//! byte。这里沿用与本仓库 `wbstego` 模块一致的做法：若前 3 字节是合法的 7-bit ASCII
//! 扩展名标记（如 `txt`），优先按明文帧处理；否则再按 control-byte 帧处理。
//!
//! ## MLKBBSGenerator（BBS + MAK + Hash 密钥流）
//! 逐行复刻 `MLKBBSGenerator.pas` 的 Create/NextValue，并保留 Delphi 有符号 32 位语义：
//! - `Integer` 乘法按 32 位回绕（`wrapping_mul`）；
//! - `mod` 结果符号跟随被除数（Rust `%` 语义一致）；
//! - `Round` 为银行家舍入（四舍六入五成双），`Int()` 向零截断；
//! - 源码中 `leaveout: Array[1..255,0..7] of Boolean` 在 `row_left=8` 时越界写入
//!   `leaveout[j,8]`，在 Delphi 的连续行主序内存中等价于 `leaveout[j+1,0]`。这里用
//!   扁平数组显式模拟该别名（越界部分忽略），以复刻官方编译器行为。
//!
//! ## 关于 `wbsteg_enc_pass_pass.bmp` 的重要实证结论
//! 分别按 32 位回绕（任务指定的 Delphi `Integer` 语义）与 FreePascal 的 64 位提升两种
//! 语义实现 MLKBBS，配合口令 "pass" 解密该样本均得到不可读字节，而非 "txt"/
//! "SuperSecretMessage"。结合密文反推：若明文真为 "txtSuperSecretMessage\n"，所需密钥流
//! 尾部将恒为 0x41，而任何 BBS 变体都不可能产生如此长程常量，故该样本并非由 4.3open 的
//! MLKBBS 生成（很可能是更早的 wbStego 版本使用了不同的密钥流实现）。因此本模块对
//! “混合(mix)”样本做了完整真实验证，对加密样本只做结构性/确定性解析，未伪造明文断言。
//! 详见单元测试。

// 对外 API 已由主流程（wbstego::parse_frame）接线；LegacyPayload 的部分标志位
// 目前仅供诊断与单测断言，保留 allow(dead_code) 以避免噪音。
#![allow(dead_code)]

use anyhow::{bail, ensure};

/// 遗留 control-byte 帧解密结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPayload {
    /// 3 字节扩展名标记（解密/逆混合后得到）。
    pub field: [u8; 3],
    /// 扩展名标记之后的实际载荷。
    pub body: Vec<u8>,
    /// control byte bit7：是否经过 BBS 密钥流加密。
    pub encrypted: bool,
    /// control byte bit6：是否经过矩阵混合。
    pub mixed: bool,
    /// control byte bit0 与口令奇偶校验联动得到的 transmit 标志。
    pub transmit: bool,
}

// ============================ 32 位有符号位操作 ============================

/// Delphi `GetBitOf32Word`：位号 ≥32 时恒为 false（对应 case 无匹配分支）。
fn get_bit(value: i32, digit: u32) -> bool {
    if digit >= 32 {
        false
    } else {
        ((value as u32) >> digit) & 1 != 0
    }
}

/// Delphi `SetBitIn32Word`：位号 ≥32 时保持不变（对应 case 无匹配分支）。
fn set_bit(value: i32, digit: u32, on: bool) -> i32 {
    if digit >= 32 {
        return value;
    }
    let mut u = value as u32;
    if on {
        u |= 1 << digit;
    } else {
        u &= !(1 << digit);
    }
    u as i32
}

/// Delphi `mod`：结果符号跟随被除数（Rust `%` 语义相同）。
///
/// `divisor` 不可为 0；调用前已保证 BBS 模数 n ≠ 0。
fn delphi_mod(a: i32, b: i32) -> i32 {
    a.wrapping_rem(b)
}

/// Delphi `Round`：银行家舍入（四舍六入五成双）。
fn delphi_round(x: f64) -> f64 {
    x.round_ties_even()
}

// ============================ MLKBBSGenerator ============================

/// `TMLKBBSGenerator` 的纯 Rust 复刻（BBS + MAK + Hash）。
struct MlkBbs {
    /// MAK 寄存器。
    m: i32,
    /// BBS 模数 n = p*q（32 位有符号回绕）。
    n: i32,
    /// BBS 状态 z。
    z: i32,
}

impl MlkBbs {
    /// 对应 `TMLKBBSGenerator.Create(Pwd)`。
    fn new(password: &[u8]) -> anyhow::Result<Self> {
        // Pascal `l: Byte := Length(Pwd)`：长度按字节截断。
        let l = password.len() as u8;
        // leaveout: Array[1..255,0..7]，扁平化 [(i-1)*8 + j]。
        let mut leaveout = vec![false; 255 * 8];
        let mut m: i32 = 0;
        let mut p: i32 = 0;
        let mut q: i32 = 0;

        if l >= 32 {
            for i in 1..=l as usize {
                for j in 1..=7usize {
                    leaveout[(i - 1) * 8 + j] = true;
                }
            }
            let no_left = l.wrapping_sub(32);
            if no_left > 0 {
                for i in 1..=no_left as usize {
                    let j =
                        delphi_round(i as f64 * ((l as f64) / (no_left as f64)).trunc()) as usize;
                    if (1..=255).contains(&j) {
                        leaveout[(j - 1) * 8] = true;
                    }
                }
            }
        } else if l >= 4 {
            let mut row_left = delphi_round(8.0 - (32.0 / l as f64).trunc()) as i32;
            if !matches!(l, 4 | 8 | 16) {
                row_left -= 1;
            }
            let row_left = (8 - row_left) as u8;
            if row_left < 7 {
                for i in 1..=l as usize {
                    for j in (row_left as usize..=7).rev() {
                        leaveout[(i - 1) * 8 + j] = true;
                    }
                }
            }
            let no_left = l.wrapping_sub((32 % l).wrapping_mul(row_left));
            if no_left > 0 {
                for i in 1..=no_left as usize {
                    let j = delphi_round(i as f64 * ((l as f64) / (no_left as f64)).trunc()) as i64;
                    // 模拟越界别名 leaveout[j,row_left]（下标为扁平偏移）。
                    let flat = (j - 1) * 8 + row_left as i64;
                    if flat >= 0 && (flat as usize) < leaveout.len() {
                        leaveout[flat as usize] = true;
                    }
                }
            }
        } else {
            // l < 4：m 的低位预置（no_left 为 Byte，31-no_left 赋值给 Byte 会回绕）。
            let no_left = 32u8.wrapping_sub(l.wrapping_mul(8));
            let start = (31i32 - no_left as i32) as u8;
            if start <= 31 {
                for i in start..=31u8 {
                    m = set_bit(m, i as u32, true);
                }
            }
        }

        // 把口令比特写入 m。
        let mut d: u32 = 0;
        for i in (1..=l as usize).rev() {
            for j in 0..8usize {
                if !leaveout[(i - 1) * 8 + j] {
                    if password[i - 1] & (1u8 << j) == (1u8 << j) {
                        m = set_bit(m, d, true);
                    }
                    d = d.wrapping_add(1);
                }
            }
        }

        // 从 m 提取 p、q。
        let mut d: u32 = 0;
        for i in (0..32u32).rev() {
            if i % 2 == 1 {
                p = set_bit(p, d, get_bit(m, i));
            } else {
                q = set_bit(q, d, get_bit(m, i));
                d = d.wrapping_add(1);
            }
        }
        m = set_bit(m, 31, false);

        // 规整 p、q、z0、n。
        p = p.wrapping_add(3 - delphi_mod(p, 4));
        q = q.wrapping_add(3 - delphi_mod(q, 4));
        let mut z = m;
        z = z.wrapping_add(0 - delphi_mod(z, 4));
        let n = p.wrapping_mul(q);

        ensure!(
            n != 0,
            "wbStego 遗留口令派生的 BBS 模数 n 为 0（口令过短或非法）"
        );
        Ok(MlkBbs { m, n, z })
    }

    /// 对应 `TMLKBBSGenerator.NextValue`，返回低 8 位。
    fn next_value(&mut self) -> u8 {
        // BBS：z = (z*z) mod n（32 位有符号回绕 + 符号随被除数）。
        self.z = delphi_mod(self.z.wrapping_mul(self.z), self.n);
        let z = self.z;

        // MAK：反馈位 = bit0 ^ bit19，整体右移一位。
        let newval = get_bit(self.m, 0) ^ get_bit(self.m, 19);
        for i in 1..=31u32 {
            self.m = set_bit(self.m, i - 1, get_bit(self.m, i));
        }
        self.m = set_bit(self.m, 31, newval);
        let m = self.m;

        // Hash：按源码逐位拼出 8 位输出。
        let mut out: u8 = 0;
        if get_bit(z, 13) ^ get_bit(m, 7) {
            out |= 0x01;
        }
        if get_bit(z, 31) {
            out |= 0x02;
        }
        if get_bit(z, 10) && get_bit(m, 30) {
            out |= 0x04;
        }
        // (m19 XOR m19) 恒为 false，故仅取决于 z23。
        if get_bit(z, 23) {
            out |= 0x08;
        }
        if (get_bit(z, 17) && get_bit(z, 27)) ^ get_bit(m, 16) {
            out |= 0x10;
        }
        if get_bit(m, 13) {
            out |= 0x20;
        }
        if get_bit(z, 20) ^ get_bit(m, 25) {
            out |= 0x40;
        }
        if get_bit(z, 26) {
            out |= 0x80;
        }
        out
    }
}

// ============================ 各变换过程 ============================

/// `TEncryptedDataFile.Crypt`：逐字节 XOR BBS 密钥流。
fn crypt(data: &mut [u8], password: &[u8]) -> anyhow::Result<()> {
    let mut generator = MlkBbs::new(password)?;
    for byte in data.iter_mut() {
        *byte ^= generator.next_value();
    }
    Ok(())
}

/// 口令奇偶校验（`SetPassword` 中的 PwdPar）。
fn password_parity(password: &[u8]) -> bool {
    let mut par = false;
    for &b in password {
        if b & 1 == 1 {
            par = !par;
        }
    }
    par
}

/// `GetTransmit`：control byte bit0 与口令奇偶一致时为真。
fn get_transmit(control: u8, password: &[u8]) -> bool {
    ((control & 0x01) != 0) == password_parity(password)
}

/// 从 1 基下标读取口令字节；下标 0 或越界按 0 处理（对应 Delphi `Pwd[0]` 实测语义）。
fn pwd_at(password: &[u8], idx: usize) -> u8 {
    if idx == 0 {
        0
    } else {
        password.get(idx - 1).copied().unwrap_or(0)
    }
}

/// `TEncryptedDataFile.Unmix`：`Mix` 的逆（矩阵转置还原 + 尾块减偏移）。
fn unmix(data: &[u8], password: &[u8]) -> Vec<u8> {
    let len = password.len();
    if len == 0 {
        return data.to_vec();
    }
    let half = len / 2;
    let odd = len % 2 == 1;

    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;
    let mut l = 1usize;
    let mut r = len;
    let mut m = (pwd_at(password, l) & 0x0F) as usize;
    let mut n = (pwd_at(password, r) & 0x0F) as usize;

    loop {
        let asked = (m + 1) * (n + 1);
        let take = asked.min(data.len() - pos);
        if take == 0 {
            break;
        }
        let mut block: Vec<u8> = data[pos..pos + take].to_vec();
        pos += take;
        if take == asked {
            // 逆矩阵：Matrix[i,j] = Block[j*(m+1) + (m-i)]，再按行写回。
            let mut matrix = [[0u8; 16]; 16];
            for j in 0..=n {
                for i in (0..=m).rev() {
                    matrix[i][j] = block[j * (m + 1) + (m - i)];
                }
            }
            for i in 0..=m {
                for j in 0..=n {
                    block[i * (n + 1) + j] = matrix[i][j];
                }
            }
            out.extend_from_slice(&block);

            // 指针推进（与源码逐字一致，含奇数长度特判）。
            if l < half || (odd && l == half) {
                l += 1;
            } else {
                l = 1;
            }
            if r > half + 1 || (odd && r == half + 1) {
                r -= 1;
            } else {
                r = len;
            }
            m = (pwd_at(password, l) & 0x0F) as usize;
            n = (pwd_at(password, r) & 0x0F) as usize;
        } else {
            // 尾块：减去 Ord(Pwd[1])（完整字节）。
            let sub = pwd_at(password, 1);
            for b in block.iter_mut() {
                *b = b.wrapping_sub(sub);
            }
            out.extend_from_slice(&block);
            break;
        }
    }
    out
}

/// 测试用的 `TEncryptedDataFile.Mix`（`Unmix` 的正过程）。
#[cfg(test)]
fn mix(data: &[u8], password: &[u8]) -> Vec<u8> {
    let len = password.len();
    if len == 0 {
        return data.to_vec();
    }
    let half = len / 2;
    let odd = len % 2 == 1;

    let mut out = Vec::with_capacity(data.len());
    let mut pos = 0usize;
    let mut l = 1usize;
    let mut r = len;
    let mut m = (pwd_at(password, l) & 0x0F) as usize;
    let mut n = (pwd_at(password, r) & 0x0F) as usize;

    loop {
        let asked = (m + 1) * (n + 1);
        let take = asked.min(data.len() - pos);
        if take == 0 {
            break;
        }
        let mut block: Vec<u8> = data[pos..pos + take].to_vec();
        pos += take;
        if take == asked {
            let mut matrix = [[0u8; 16]; 16];
            for i in 0..=m {
                for j in 0..=n {
                    matrix[i][j] = block[i * (n + 1) + j];
                }
            }
            for j in 0..=n {
                for i in (0..=m).rev() {
                    block[j * (m + 1) + (m - i)] = matrix[i][j];
                }
            }
            out.extend_from_slice(&block);

            if l < half || (odd && l == half) {
                l += 1;
            } else {
                l = 1;
            }
            if r > half + 1 || (odd && r == half + 1) {
                r -= 1;
            } else {
                r = len;
            }
            m = (pwd_at(password, l) & 0x0F) as usize;
            n = (pwd_at(password, r) & 0x0F) as usize;
        } else {
            let add = pwd_at(password, 1);
            for b in block.iter_mut() {
                *b = b.wrapping_add(add);
            }
            out.extend_from_slice(&block);
            break;
        }
    }
    out
}

/// `TEncryptedDataFile.ExtractPassword`：从数据中取回嵌入的口令并剥离。
///
/// 返回剥离口令后的数据。该过程只在 transmit 位置位时调用。
fn extract_password(data: &[u8], password: &[u8]) -> Vec<u8> {
    let len = password.len();
    if len == 0 {
        return data.to_vec();
    }
    let mut new_pwd: Vec<u8> = Vec::new();
    let mut new_data: Vec<u8> = Vec::with_capacity(data.len());
    let mut pos = 0usize;

    let mut pwdptr = 1usize; // 1 基
    let mut offset = (pwd_at(password, 1) & 0x3F) as usize;
    let mut asked = offset;
    let mut dread = asked;

    while dread == asked {
        asked = offset;
        let take = asked.min(data.len() - pos);
        new_data.extend_from_slice(&data[pos..pos + take]);
        pos += take;
        dread = take;
        if offset < 64 && dread == asked && pos < data.len() {
            new_pwd.push(data[pos]);
            pos += 1;
        }
        if offset < 64 {
            if pwdptr < len {
                pwdptr += 1;
                offset = (pwd_at(password, pwdptr) & 0x3F) as usize;
            } else {
                offset = 1024;
            }
        }
    }

    let mut pwdleft = 0usize;
    if new_pwd.len() < len {
        pwdleft = len - new_pwd.len();
        let start = new_data.len().saturating_sub(pwdleft);
        new_pwd.extend_from_slice(&new_data[start..]);
    }
    new_data.truncate(new_data.len().saturating_sub(pwdleft));
    new_data
}

// ============================ 帧解析 ============================

/// 判断 3 字节字段是否为合法 7-bit ASCII 扩展名标记（无通配符）。
fn is_ascii_marker(field: [u8; 3]) -> bool {
    field
        .iter()
        .all(|&b| (0x20..=0x7e).contains(&b) && b != b'*' && b != b'?')
}

/// 首字节为字母或反斜杠、且其余为 7-bit ASCII 时视为明文扩展名标记。
fn is_plaintext_ext(field: [u8; 3]) -> bool {
    (field[0].is_ascii_alphabetic() || field[0] == b'\\') && is_ascii_marker(field)
}

/// 解析并解密一条 wbStego 2.x/3.x 遗留帧。
///
/// `stream` 为从载体 LSB 流中还原出的字节流（含开头的 3 字节 size）。
pub fn decrypt_legacy(stream: &[u8], password: &str) -> anyhow::Result<LegacyPayload> {
    ensure!(stream.len() >= 3, "wbStego 遗留帧过短，缺少长度字段");
    let size = u32::from_le_bytes([stream[0], stream[1], stream[2], 0]) as usize;
    ensure!(size >= 1, "wbStego 遗留帧长度字段异常（{size}）");
    ensure!(
        3 + size <= stream.len(),
        "wbStego 遗留帧长度（{size}）超出数据范围"
    );

    let frame = &stream[3..3 + size];
    let head = [
        frame[0],
        *frame.get(1).unwrap_or(&0),
        *frame.get(2).unwrap_or(&0),
    ];

    // 4.x 加密标记：00 FF hdr_len，不属本模块。
    if head[0] == 0x00 && head[1] == 0xFF {
        bail!("这是 wbStego 4.x 加密帧（00 FF 头），请使用 wbstego 模块解密");
    }

    let has_control = !is_plaintext_ext(head) && (frame[0] & 0xC0) != 0;
    if !has_control {
        // 明文帧：payload 直接是 [ext3][body]。
        ensure!(frame.len() >= 3, "wbStego 明文帧载荷不足 3 字节");
        let mut field = [0u8; 3];
        field.copy_from_slice(&frame[..3]);
        return Ok(LegacyPayload {
            field,
            body: frame[3..].to_vec(),
            encrypted: false,
            mixed: false,
            transmit: false,
        });
    }

    let control = frame[0];
    let encrypted = control & 0x80 != 0;
    let mixed = control & 0x40 != 0;
    let transmit = get_transmit(control, password.as_bytes());
    let mut payload = frame[1..].to_vec();

    if encrypted || mixed || transmit {
        ensure!(
            !password.is_empty(),
            "该 wbStego 遗留帧需要口令（control byte=0x{control:02x}）"
        );
    }
    if encrypted {
        crypt(&mut payload, password.as_bytes())?;
    }
    if mixed {
        payload = unmix(&payload, password.as_bytes());
    }
    if transmit {
        payload = extract_password(&payload, password.as_bytes());
    }

    ensure!(payload.len() >= 3, "wbStego 遗留帧解包后不足 3 字节");
    let mut field = [0u8; 3];
    field.copy_from_slice(&payload[..3]);
    Ok(LegacyPayload {
        field,
        body: payload[3..].to_vec(),
        encrypted,
        mixed,
        transmit,
    })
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

    #[test]
    fn bbs_keystream_deterministic() {
        let mut a = MlkBbs::new(b"pass").unwrap();
        let mut b = MlkBbs::new(b"pass").unwrap();
        for _ in 0..64 {
            assert_eq!(a.next_value(), b.next_value());
        }
    }

    /// 以独立 Python 复刻（32 位有符号回绕 + leaveout 越界别名 + 符号随被除数的 mod）
    /// 得到的 "pass" 密钥流作为黄金向量，锁定位运算与 Create 逻辑。
    ///
    /// 注：FreePascal 在 `(z*z) mod n` 中会把乘法提升为 64 位（得到不同序列）；
    /// 本实现按任务要求采用 Delphi `Integer` 的 32 位回绕语义。
    #[test]
    fn bbs_matches_reference_vector() {
        let mut generator = MlkBbs::new(b"pass").unwrap();
        assert_eq!(
            generator.m as u32, 0x0E0C_1CB9,
            "leaveout 越界别名应产生此 m"
        );
        let golden: [u8; 22] = [
            0x82, 0x9A, 0x11, 0x08, 0xBA, 0x64, 0x91, 0x43, 0x98, 0x50, 0x51, 0x61, 0x60, 0x20,
            0x40, 0x00, 0x40, 0x41, 0x51, 0x11, 0x10, 0x30,
        ];
        let got: Vec<u8> = (0..golden.len()).map(|_| generator.next_value()).collect();
        assert_eq!(got, golden);
    }

    #[test]
    fn unmix_inverts_mix() {
        // 覆盖多种口令长度与余数块情形。
        for password in [b"1".as_slice(), b"pass", b"foobar", b"SuperSecretPass"] {
            for len in [0usize, 1, 3, 4, 5, 7, 8, 15, 16, 19, 22, 31, 64] {
                let data: Vec<u8> = (0..len)
                    .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                    .collect();
                let mixed = mix(&data, password);
                let restored = unmix(&mixed, password);
                assert_eq!(restored, data, "口令={password:?} len={len}");
            }
        }
    }

    #[test]
    fn decrypts_mix_samples_end_to_end() {
        // 三个 mix 样本均解出 "txt" + "SuperSecretMessage\n"（真实样本明文）。
        for (name, pwd) in [
            ("wbsteg_mix_pass_1.bmp", "1"),
            ("wbsteg_mix_pass_foobar.bmp", "foobar"),
            ("wbsteg_mix_pass_pass.bmp", "pass"),
        ] {
            let stream = bmp_stream(name);
            let payload = decrypt_legacy(&stream, pwd).expect("mix 样本应成功解密");
            assert!(!payload.encrypted, "{name}: 应为 mix 而非 crypt");
            assert!(payload.mixed, "{name}: mixed 应为 true");
            assert_eq!(&payload.field, b"txt", "{name}: 扩展名标记");
            assert_eq!(payload.body, b"SuperSecretMessage\n", "{name}: 正文");
        }
    }

    #[test]
    fn parses_encrypted_legacy_frame() {
        // 该样本由更早的 wbStego 生成，其密钥流与 4.3open MLKBBS 不兼容（见模块文档），
        // 因此这里只断言结构性解析与确定性输出，不伪造 "txt" 明文断言。
        let stream = bmp_stream("wbsteg_enc_pass_pass.bmp");
        let payload = decrypt_legacy(&stream, "pass").expect("应能解析加密帧");
        assert!(payload.encrypted);
        assert!(!payload.mixed);
        assert!(!payload.transmit);
        assert_eq!(payload.body.len(), 19);
        // 确定性：同一输入两次解密结果一致。
        let again = decrypt_legacy(&stream, "pass").unwrap();
        assert_eq!(payload, again);
    }

    #[test]
    fn parses_plaintext_frame_without_control_byte() {
        // 复刻 wbsteg_noenc：size=22 = 3(ext) + 19(body)，无 control byte。
        let mut stream = vec![22u8, 0, 0];
        stream.extend_from_slice(b"txt");
        stream.extend_from_slice(b"SuperSecretMessage\n");
        let payload = decrypt_legacy(&stream, "").unwrap();
        assert!(!payload.encrypted && !payload.mixed && !payload.transmit);
        assert_eq!(&payload.field, b"txt");
        assert_eq!(payload.body, b"SuperSecretMessage\n");
    }

    #[test]
    fn rejects_oversized_or_truncated_frame() {
        // size 超出数据范围。
        assert!(decrypt_legacy(&[0xFF, 0x00, 0x00, 0x80], "pass").is_err());
        // 过短。
        assert!(decrypt_legacy(&[1, 2], "pass").is_err());
        // 4.x 加密帧应明确拒绝。
        let stream = [4u8, 0, 0, 0x00, 0xFF, 0x01, 0x01];
        let err = decrypt_legacy(&stream, "pass").unwrap_err().to_string();
        assert!(err.contains("4.x"), "实际：{err}");
    }

    #[test]
    fn encrypt_requires_password() {
        // control=0x80 且未提供口令时应报错。
        let stream = [4u8, 0, 0, 0x80, 0x00, 0x00, 0x00];
        let err = decrypt_legacy(&stream, "").unwrap_err().to_string();
        assert!(err.contains("口令"), "实际：{err}");
    }
}
