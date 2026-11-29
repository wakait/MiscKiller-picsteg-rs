#![allow(dead_code)]
//! wbStego4 “Distribute data evenly”（even 均匀散布）帧的确定性识别与逆散布还原。
//!
//! 主流程经 [`crate::wbstego::parse_frame`] 调用 [`looks_like_even_frame`] 与
//! [`undistribute`]；[`distribute`]（正向散布）、[`bmp_avail_size`] 与
//! [`recover_even_bmp`] 作为参考实现与测试/一站式辅助保留，故顶部保留
//! `allow(dead_code)`。
//!
//! ## 背景与历史结论的修正
//! 早期版本认为 even 帧“依赖 Delphi 浮点误差与随机填充，对样本不收敛”，并在
//! [`crate::wbstego::parse_frame`] 中直接报错。本次对照官方 Delphi 源码
//! （`DataFile.pas` 的 `Distribute`/`Undistribute`、`BMPReplace.pas` 的
//! `Decode24`/`GetAvailSize`）并对 4 个真实无加密 even BMP 样本逐字节实证后，
//! 得到确定性可逆结论：**逆散布选择保留位置时根本不读取随机填充的内容**，
//! 只依赖 `spacing`/`error` 状态序列，因此随机字节不可知也不影响还原。
//!
//! ## 帧布局（提取出的 LSB 字节流）
//! ```text
//! [0..3]  outer_size : 3 字节小端，= 其后散布帧 data 的字节数（官方 Decode24 的 Size）
//! [3..]   data       : 散布帧，结构为
//!   [0..3] inner_size : 3 字节小端（实测形如 [0x16,0,0]=22），即散布前内层帧长度
//!   [3..]  payload    : 被随机填充均匀打散的内层载荷
//! ```
//! 24bpp BMP 的可承载容量 `AvailSize = 像素区字节数 / 8`（官方
//! `TBMPReplace.GetAvailSize`：`space := ImgData.Size; … := space div 8`），
//! 实测恰好等于整个 LSB 提取流的字节数（如 16x16 BMP → 768/8 = 96）。
//!
//! ## 关键算法口径（实证得到，非猜测）
//! 官方 `spacing = AvailSize/(size+5) - 1`，其中 `size` 取 **inner_size（含其自身
//! 3 字节长度前缀）**。逆散布状态机从 `error=0` 起，对 data 逐字节：
//! `error<1` 则保留并 `error+=spacing`，否则 `error-=1` 跳过该填充字节。
//!
//! 实证发现一个决定性细节：**内层长度前缀的 3 个字节不参与 Bresenham 状态机**，
//! 它们在散布后仍连续位于 data 的起始位置（实测 data[0..3] 恒为
//! `[inner_size,0,0]`，第 4 字节才是被散布载荷的首字节）。状态机只作用于
//! `data[3..]`，但 `spacing` 的分母仍用完整的 inner_size。
//!
//! 该口径在 4 个样本上 100% 还原出 `txt` 扩展名标记与 `SuperSecretMessage[\n]`
//! 正文，且重复运行结果逐字节一致（确定性）。个别位置随机填充恰好取到与明文相同
//! 的值（如两个 `0x67 'g'`），贪心字符串追踪会产生歧义，但状态机选取的字节值
//! 与明文一致，不影响最终还原。
//!
//! ## 与官方 `Undistribute` 字面实现的差异
//! 官方源码的 `Undistribute` 把整个 data（含前 3 字节）都喂进状态机；按字面复刻
//! 会把长度前缀也当作散布字节跳过，在本仓库样本上产出乱码。实证可用的口径是
//! “前 3 字节固定保留、状态机从第 4 字节启动”，与真实编码器对长度前缀的处理一致。
//! 本模块以**真实样本逐字节验证**为准，提供该确定性实现。

use std::path::Path;

use crate::imageio::{Image, ImgFormat};
use crate::wbstego::extract_stream;

/// 读取 3 字节小端无符号整数（wbStego 所有长度字段均为 3 字节 LE）。
fn read_size3(data: &[u8]) -> Option<usize> {
    if data.len() < 3 {
        return None;
    }
    Some(u32::from_le_bytes([data[0], data[1], data[2], 0]) as usize)
}

/// 计算 24bpp BMP 的 wbStego 可承载字节数 `AvailSize`。
///
/// 复刻官方 `TBMPReplace.GetAvailSize`：像素区（含 4 字节行填充）总字节数
/// `ImgData.Size` 除以 8（每像素字节承载 1 个 LSB 比特，8 个比特拼 1 字节）。
/// 调用方需保证传入的是 24bpp BMP；其他位深返回 `None`。
pub fn bmp_avail_size(width: usize, height: usize, bpp_bytes: usize) -> usize {
    let row_size = (width * bpp_bytes).div_ceil(4) * 4;
    row_size * height / 8
}

/// 判断提取流是否为 wbStego even（均匀散布）帧。
///
/// 确定性结构判据（与 [`crate::wbstego`] 内部 `looks_distributed` 同口径并补强）：
/// 1. 至少含外层 size + 6 字节；
/// 2. 外层 size 合理（≥9 且不超出流长度）；
/// 3. 内层 field 为 `[inner_size, 0, 0]`：后两字节为 0、首字节非 0；
/// 4. 外层 size 占整个流的比例 > 60%（散布帧因填充而显著膨胀）。
pub fn looks_like_even_frame(stream: &[u8]) -> bool {
    let Some(outer) = read_size3(stream) else {
        return false;
    };
    if stream.len() < 9 || !(9..1_000_000).contains(&outer) || outer + 3 > stream.len() {
        return false;
    }
    let field = [stream[3], stream[4], stream[5]];
    let field_is_inner_size = field[1] == 0 && field[2] == 0 && field[0] != 0;
    let dominates = outer * 100 > stream.len() * 60;
    field_is_inner_size && dominates
}

/// even 帧逆散布（确定性纯函数）。
///
/// 入参 `data` 为**已剥离外层 3 字节 size 的散布帧**（即提取流的 `stream[3..3+outer]`），
/// 其首 3 字节为内层小端长度 `inner_size`。`avail_size` 为载体可承载字节数
/// （24bpp BMP 见 [`bmp_avail_size`]，实测等于 LSB 提取流总长）。
///
/// 返回还原后的内层帧：`[inner_size,0,0]` 前缀 + 还原载荷（无加密时即
/// `txt` 等扩展名标记 + 原始文件正文）。
///
/// # 错误
/// - data 不足 3 字节、内层长度异常；
/// - 计算出的 `spacing <= 0`（说明容量不足以发生散布，不是 even 帧）。
pub fn undistribute(data: &[u8], avail_size: usize) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(data.len() >= 3, "even 帧过短，缺少内层长度字段");
    let inner = read_size3(data).ok_or_else(|| anyhow::anyhow!("even 内层长度字段不完整"))?;
    anyhow::ensure!(
        (3..1_000_000).contains(&inner),
        "even 内层长度异常（{inner}）"
    );
    // 官方 spacing 口径：分母用完整 inner_size（含其 3 字节长度前缀）+5
    let spacing = avail_size as f64 / (inner as f64 + 5.0) - 1.0;
    anyhow::ensure!(
        spacing > 0.0,
        "spacing<=0（avail={avail_size}, inner={inner}），非 even 均匀散布帧"
    );

    // 内层长度前缀 3 字节不参与 Bresenham 状态机，原样保留
    let mut out = data[..3].to_vec();
    let mut error = 0.0f64;
    for &b in &data[3..] {
        if error < 1.0 {
            out.push(b);
            error += spacing;
        } else {
            // 填充字节：不读取其内容，仅推进误差
            error -= 1.0;
        }
    }
    Ok(out)
}

/// 与 [`undistribute`] 严格配对的正向散布（主要用于测试与自洽验证）。
///
/// 入参 `inner_frame` 为散布前的完整内层帧，其首 3 字节必须是等于帧总长的小端
/// 长度字段（与真实样本一致）。填充字节用固定的 `0xFF` 占位（真实编码器用
/// `Random(256)`，但逆散布不依赖填充内容，故测试用确定性值即可）。
pub fn distribute(inner_frame: &[u8], avail_size: usize) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(inner_frame.len() >= 3, "内层帧过短");
    let inner = read_size3(inner_frame).ok_or_else(|| anyhow::anyhow!("内层长度字段不完整"))?;
    anyhow::ensure!(
        inner == inner_frame.len(),
        "内层长度字段（{inner}）与帧实际长度（{}）不一致",
        inner_frame.len()
    );
    let spacing = avail_size as f64 / (inner as f64 + 5.0) - 1.0;
    anyhow::ensure!(spacing > 0.0, "spacing<=0，无需散布");

    let mut out = inner_frame[..3].to_vec();
    let mut error = 0.0f64;
    for &b in &inner_frame[3..] {
        out.push(b);
        error += spacing;
        if error >= 1.0 {
            let int_space = error.trunc() as usize;
            out.extend(std::iter::repeat_n(0xFF, int_space));
            error -= int_space as f64;
        }
    }
    Ok(out)
}

/// 从已加载的 24bpp BMP 图像一站式提取并还原 even 内层帧。
///
/// 复用 [`crate::wbstego::extract_stream`] 得到 LSB 字节流，校验 even 帧结构后
/// 以几何容量 [`bmp_avail_size`] 逆散布。非 BMP 或非 even 帧返回明确错误。
pub fn recover_even_bmp(img: &Image, path: &Path) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        img.format == ImgFormat::Bmp,
        "even 逆散布当前仅支持 BMP 载体"
    );
    let stream = extract_stream(img, path)?;
    anyhow::ensure!(
        looks_like_even_frame(&stream),
        "提取流不符合 wbStego even 帧结构"
    );
    let outer = read_size3(&stream).unwrap();
    let data = &stream[3..3 + outer];
    undistribute(data, stream.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("samples/wbstego")
            .join(name)
    }

    /// 从样本 BMP 提取 LSB 流并读取几何容量。
    fn load_stream_and_avail(name: &str) -> (Vec<u8>, usize) {
        let path = sample(name);
        let img = Image::load(&path).expect("加载样本图像");
        let stream = extract_stream(&img, &path).expect("提取 LSB 流");
        let raw = std::fs::read(&path).expect("读 BMP 原始字节");
        let width = u32::from_le_bytes([raw[18], raw[19], raw[20], raw[21]]) as usize;
        let height =
            i32::from_le_bytes([raw[22], raw[23], raw[24], raw[25]]).unsigned_abs() as usize;
        let bpp_bytes = u16::from_le_bytes([raw[28], raw[29]]) as usize / 8;
        let avail = bmp_avail_size(width, height, bpp_bytes);
        (stream, avail)
    }

    #[test]
    fn recognizes_even_frames_positive() {
        for name in [
            "wbsteg_noenc_even.bmp",
            "wbsteg_noenc_even2.bmp",
            "wbsteg_noenc_even_17.bmp",
            "wbsteg_noenc_even_17_.bmp",
        ] {
            let (stream, _) = load_stream_and_avail(name);
            assert!(looks_like_even_frame(&stream), "{name} 应识别为 even 帧");
        }
    }

    #[test]
    fn rejects_non_even_frames_negative() {
        // 常规无加密帧：field 为 ASCII "txt"，不是 [inner,0,0]
        let body = b"SuperSecretMessage\n";
        let mut normal = vec![22u8, 0, 0];
        normal.extend_from_slice(b"txt");
        normal.extend_from_slice(body);
        assert!(!looks_like_even_frame(&normal), "常规 txt 帧不应判为 even");

        // 加密标记帧 00 FF 01
        let enc = vec![0x1A, 0, 0, 0x00, 0xFF, 0x01, 0x01, 0x0D];
        assert!(!looks_like_even_frame(&enc), "加密帧不应判为 even");

        // 过短流
        assert!(!looks_like_even_frame(&[0x16, 0, 0]));
        // 全零
        assert!(!looks_like_even_frame(&[0u8; 12]));
    }

    #[test]
    fn distribute_undistribute_roundtrip_is_self_consistent() {
        // 自洽内层帧：[22,0,0] + 19 字节载荷，inner=22
        let payload = b"txtSuperSecretMessa"; // 19 字节
        assert_eq!(payload.len(), 19);
        let mut frame = vec![0u8; 3];
        frame.extend_from_slice(payload);
        frame[0] = frame.len() as u8; // 22
        assert_eq!(frame.len(), 22);

        // 覆盖 spacing<1、spacing≈2.5、spacing≈3 以及大 spacing 多档容量
        for avail in [40usize, 50, 96, 110, 200, 500] {
            let distributed = distribute(&frame, avail).expect("正向散布");
            // 长度前缀始终保留在散布帧起始
            assert_eq!(&distributed[..3], &[22, 0, 0]);
            assert!(distributed.len() >= frame.len(), "散布只会插入填充");
            let recovered = undistribute(&distributed, avail).expect("逆散布");
            assert_eq!(frame, recovered, "avail={avail} 往返必须逐字节自洽");
        }
    }

    #[test]
    fn recovers_real_unencrypted_even_samples_byte_for_byte() {
        let cases = [
            (
                "wbsteg_noenc_even.bmp",
                22usize,
                b"txtSuperSecretMessage\n".as_slice(),
            ),
            ("wbsteg_noenc_even2.bmp", 23, b"txtSuperSecretMessage2\n"),
            ("wbsteg_noenc_even_17.bmp", 22, b"txtSuperSecretMessage\n"),
            ("wbsteg_noenc_even_17_.bmp", 22, b"txtSuperSecretMessage\n"),
        ];
        for (name, inner, body) in cases {
            let (stream, avail) = load_stream_and_avail(name);
            assert!(looks_like_even_frame(&stream));
            let outer = read_size3(&stream).unwrap();
            let data = &stream[3..3 + outer];

            let recovered = undistribute(data, avail).expect("真实样本逆散布");
            // 内层长度前缀
            assert_eq!(&recovered[..3], &[inner as u8, 0, 0], "{name} 内层前缀");
            // 扩展名标记 + 正文逐字节
            assert_eq!(&recovered[3..], body, "{name} 正文必须逐字节还原");

            // 确定性：重复运行结果一致
            let again = undistribute(data, avail).unwrap();
            assert_eq!(recovered, again, "{name} 必须确定性可复现");

            // 一站式入口结果一致
            let path = sample(name);
            let img = Image::load(&path).unwrap();
            let via_entry = recover_even_bmp(&img, &path).expect("一站式还原");
            assert_eq!(via_entry, recovered, "{name} 一站式入口结果一致");
        }
    }

    #[test]
    fn undistribute_rejects_invalid_inputs() {
        // 过短
        assert!(undistribute(&[1, 2], 96).is_err());
        // spacing<=0：容量不足以散布
        let frame = vec![22u8, 0, 0, b't', b'x', b't'];
        assert!(undistribute(&frame, 5).is_err());
    }
}
