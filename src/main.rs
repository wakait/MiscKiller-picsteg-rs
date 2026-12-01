use clap::{ArgAction, Parser, ValueEnum};
use colored::*;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static OUTPUT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

mod opts;
use opts::{Options, decode_param_string, merge_cli_into_options};
mod bitplane;
mod carve;
mod checker;
mod chisq;
mod crack;
mod extractor;
mod filetype;
mod hexdump;
mod imageio;
mod jpegsteg;
mod jsteg;
mod metadata;
mod pngaudit;
mod pngcrack;
mod result;
use result::DetectResult;
mod camouflage;
mod f5;
mod f5crack;
mod outguess;
mod steghidecrack;
mod stegpy;
mod strings;
mod wbstego;
mod wbstego_legacy;
mod wbstegoeven;
mod wbstegolegacycrack;

#[derive(Copy, Clone, Eq, PartialEq, Debug, ValueEnum)]
enum BitOrder {
    Lsb,
    Msb,
}

#[derive(Parser, Debug)]
#[command(
    name = "misc_killer_picsteg_rs",
    version,
    about = "检测 PNG/BMP 图片中的隐写隐藏数据，并提供 CTF 图片隐写分析能力",
    disable_help_flag = true,
    disable_version_flag = true,
    help_template = "{about}\n\n用法：\n  {usage}\n\n参数：\n{positionals}\n\n选项：\n{options}"
)]
struct Cli {
    /// 显示帮助信息
    #[arg(short = 'h', long = "help", action = ArgAction::Help)]
    help: Option<bool>,

    /// 显示版本号
    #[arg(short = 'V', long = "version", action = ArgAction::Version)]
    version: Option<bool>,

    /// 尝试所有已知的扫描方法
    #[arg(short = 'a', long = "all", action = ArgAction::SetTrue)]
    all: bool,

    /// 提取指定载荷，参数示例：'1b,rgb,lsb'
    #[arg(short = 'E', long = "extract")]
    extract: Option<String>,

    /// 像素遍历顺序：ALL、xy、yx、XY、YX、xY、Xy、bY 等（默认自动）
    #[arg(short = 'o', long = "order")]
    order: Option<String>,

    /// 通道（R/G/B/A）或任意组合，多个用逗号分隔
    #[arg(short = 'c', long = "channels")]
    channels: Option<String>,

    /// 使用的位数，如 1、'1,3,5'、区间 '1-8'，也支持掩码 '0x88'
    #[arg(short = 'b', long = "bits")]
    bits: Option<String>,

    /// 最低有效位优先
    #[arg(long = "lsb", action = ArgAction::SetTrue)]
    lsb: bool,

    /// 最高有效位优先
    #[arg(long = "msb", action = ArgAction::SetTrue)]
    msb: bool,

    /// 仅分析/提取质数位置的字节或像素
    #[arg(short = 'P', long = "prime", action = ArgAction::SetTrue)]
    prime: bool,

    /// 在结果前补 N 个零比特
    #[arg(long = "shift")]
    shift: Option<usize>,

    /// 步长
    #[arg(long = "step")]
    step: Option<usize>,

    /// 反转比特（对每字节异或 0xff）
    #[arg(long = "invert", action = ArgAction::SetTrue)]
    invert: bool,

    /// 按像素对齐隐藏数据
    #[arg(long = "pixel-align", action = ArgAction::SetTrue)]
    pixel_align: bool,

    /// 限制检查的字节数，0 表示不限制（默认 256）
    #[arg(short = 'l', long = "limit")]
    limit: Option<usize>,

    /// 启用内置文件类型识别（默认开启，无需系统 file 命令）
    #[arg(long = "file", action = ArgAction::Set, default_value_t = true)]
    file_cmd: bool,

    /// 关闭 ASCII 字符串发现（默认开启）
    #[arg(long = "no-strings", action = ArgAction::SetTrue)]
    no_strings: bool,

    /// 字符串发现模式：first、all、longest、none（默认 first）
    #[arg(short = 's', long = "strings")]
    strings: Option<String>,

    /// 字符串最小长度（默认 8）
    #[arg(short = 'n', long = "min-str-len")]
    min_str_len: Option<usize>,

    /// 详细输出（可重复使用以提升详细度）
    #[arg(short = 'v', long = "verbose", action = ArgAction::Count)]
    verbose: u8,

    /// 静默警告信息（可重复使用）
    #[arg(short = 'q', long = "quiet", action = ArgAction::Count)]
    quiet: u8,

    /// 强制开启或关闭彩色输出（默认自动）
    #[arg(short = 'C', long = "color")]
    color: Option<bool>,

    /// 输入图片文件名
    input: PathBuf,

    /// 可选的参数字符串快捷方式，如 "2b,b,lsb,xy"
    param_string: Option<String>,

    /// 启用 OpenStego 字典爆破模式
    #[arg(long = "crack", action = ArgAction::SetTrue)]
    crack: bool,

    /// 启用 steghide 口令字典爆破（magic 快速校验 + 完整提取复核，输出候选口令，支持 JPEG/24-bit BMP）
    #[arg(long = "steghide-crack", action = ArgAction::SetTrue)]
    steghide_crack: bool,

    /// 用已知口令完整提取 steghide 嵌入文件（Selector+AES+zlib，还原明文，支持 JPEG/24-bit BMP）
    #[arg(long = "steghide-extract", action = ArgAction::SetTrue)]
    steghide_extract: bool,

    /// steghide 提取所用口令（配合 --steghide-extract）
    #[arg(long = "steghide-password")]
    steghide_password: Option<String>,

    /// 爆破字典文件，每行一个候选密码（配合 --crack / --steghide-crack / --wbstego-crack / --f5-crack）
    #[arg(long = "wordlist")]
    wordlist: Option<PathBuf>,

    /// 明文输出路径（--crack 解密明文；--steghide-extract 提取的嵌入文件）
    #[arg(long = "crack-out")]
    crack_out: Option<PathBuf>,

    /// 对整个文件原始字节扫描明文字符串（ASCII/UTF-16LE），独立于 LSB 分析
    #[arg(long = "strings-scan", action = ArgAction::SetTrue)]
    strings_scan: bool,

    /// strings 扫描的最小长度（默认 4）
    #[arg(long = "strings-min", default_value_t = 4)]
    strings_min: usize,

    /// 仅输出图片元数据（PNG 文本块 / JPEG EXIF、XMP、COM 注释等）
    #[arg(long = "meta", action = ArgAction::SetTrue)]
    meta: bool,

    /// 爆破 PNG IHDR 真实宽高（CRC32 校验），输出候选尺寸
    #[arg(long = "ihdr-brute", action = ArgAction::SetTrue)]
    ihdr_brute: bool,

    /// 爆破 IHDR 宽高的候选上限（默认 65535）
    #[arg(long = "ihdr-max", default_value_t = 65535)]
    ihdr_max: u32,

    /// 将爆破出的真实尺寸写回并保存修复后的 PNG 到该路径（配合 --ihdr-brute）
    #[arg(long = "fix-ihdr-out")]
    fix_ihdr_out: Option<PathBuf>,

    /// 扫描并报告文件内嵌入/追加的其他文件（foremost/binwalk 类 magic 雕刻）
    #[arg(long = "carve", action = ArgAction::SetTrue)]
    carve: bool,

    /// 将雕刻出的文件导出到该目录（配合 --carve）
    #[arg(long = "carve-out-dir")]
    carve_out_dir: Option<PathBuf>,

    /// JPEG JSteg（DCT 域 LSB）隐写检测与载荷提取（仅 JPEG）
    #[arg(long = "jsteg", action = ArgAction::SetTrue)]
    jsteg: bool,

    /// 将 JSteg 提取的原始字节写入该文件（配合 --jsteg）
    #[arg(long = "jsteg-out")]
    jsteg_out: Option<PathBuf>,

    /// wbStego 隐写载荷提取（BMP/PNG；4.x 块加密与 2.x/3.x legacy 帧需配合 --wbstego-password）
    #[arg(long = "wbstego-extract", action = ArgAction::SetTrue)]
    wbstego_extract: bool,

    /// wbStego4 加密帧口令字典爆破（配合 --wordlist；启发式判定，命中后可用 --wbstego-out 写出正文）
    #[arg(long = "wbstego-crack", action = ArgAction::SetTrue)]
    wbstego_crack: bool,

    /// wbStego 解密口令（配合 --wbstego-extract；4.x 支持 Blowfish/Twofish/CAST128/Rijndael，2.x/3.x 支持 BBS 密钥流与 mix 混合）
    #[arg(long = "wbstego-password")]
    wbstego_password: Option<String>,

    /// 将 wbStego 提取的载荷写入该文件（配合 --wbstego-extract）
    #[arg(long = "wbstego-out")]
    wbstego_out: Option<PathBuf>,

    /// Camouflage 隐写检测与隐藏文件还原（PNG IEND 后附加数据，内置密钥，无需口令）
    #[arg(long = "camouflage", action = ArgAction::SetTrue)]
    camouflage: bool,

    /// 将 Camouflage 还原出的隐藏文件写入该路径（配合 --camouflage）
    #[arg(long = "camouflage-out")]
    camouflage_out: Option<PathBuf>,

    /// F5 JPEG 隐写确定性提取（矩阵编码 + shrinkage，默认口令 abc123）
    #[arg(long = "f5", action = ArgAction::SetTrue)]
    f5: bool,

    /// F5 提取口令（配合 --f5；缺省使用参考实现默认口令 abc123）
    #[arg(long = "f5-password")]
    f5_password: Option<String>,

    /// 将 F5 提取的载荷写入该文件（配合 --f5）
    #[arg(long = "f5-out")]
    f5_out: Option<PathBuf>,

    /// F5 口令字典爆破（配合 --wordlist；命中后可用 --f5-out 写出载荷）
    #[arg(long = "f5-crack", action = ArgAction::SetTrue)]
    f5_crack: bool,

    /// stegpy 图像/音频隐写提取（PNG/BMP/JPEG/GIF/WebP/WAV，自动识别 1/2/4 位承载）
    #[arg(long = "stegpy", action = ArgAction::SetTrue)]
    stegpy: bool,

    /// stegpy 解密口令（配合 --stegpy；加密样本必须提供）
    #[arg(long = "stegpy-password")]
    stegpy_password: Option<String>,

    /// 将 stegpy 提取的隐藏文件写入该路径（配合 --stegpy）
    #[arg(long = "stegpy-out")]
    stegpy_out: Option<PathBuf>,

    /// OutGuess 0.2 JPEG/PNM 隐写提取（可用 key；-e 样本加 --outguess-ecc）
    #[arg(long = "outguess", action = ArgAction::SetTrue)]
    outguess: bool,

    /// OutGuess 提取 key（缺省为官方默认值 "Default key"）
    #[arg(long = "outguess-password")]
    outguess_password: Option<String>,

    /// 按 -e Golay 纠错模式解码（样本用 outguess -e 生成时必须指定）
    #[arg(long = "outguess-ecc", action = ArgAction::SetTrue)]
    outguess_ecc: bool,

    /// 将 OutGuess 提取的载荷写入该路径（配合 --outguess）
    #[arg(long = "outguess-out")]
    outguess_out: Option<PathBuf>,

    /// 第二数据集 key（官方 -K）；提供时提取第二数据集，与 --outguess-password 同用则两者都提取
    #[arg(long = "outguess-second-key")]
    outguess_second_key: Option<String>,

    /// 第二数据集使用 -E Golay 纠错（官方 -E；第二数据集通常必须使用）
    #[arg(long = "outguess-second-ecc", action = ArgAction::SetTrue)]
    outguess_second_ecc: bool,

    /// 第二数据集 key 派生次数（官方 -x：依次尝试 key、key1..keyN，上限 4096）
    #[arg(long = "outguess-derive", default_value_t = 0)]
    outguess_derive: usize,

    /// 将第二数据集载荷写入该路径（配合 --outguess-second-key）
    #[arg(long = "outguess-second-out")]
    outguess_second_out: Option<PathBuf>,

    /// JPEG DCT 域隐写盲检测（F5/steghide 启发式评分，仅 JPEG）
    #[arg(long = "jpeg-stego", action = ArgAction::SetTrue)]
    jpeg_stego: bool,

    /// 将盲检测完整报告写入该文本文件（配合 --jpeg-stego）
    #[arg(long = "stego-out")]
    stego_out: Option<PathBuf>,

    /// LSB 卡方（chi-square）统计攻击，判断位图是否存在 LSB 隐写（仅 PNG/BMP）
    #[arg(long = "chi-square", action = ArgAction::SetTrue)]
    chi_square: bool,

    /// 卡方攻击分析的通道，r/g/b/a 任意组合（逗号分隔）或 all，默认 rgb
    #[arg(long = "chi-channel", default_value = "rgb")]
    chi_channel: String,

    /// 卡方攻击分块曲线的块数（沿扫描线前缀累计，默认 20）
    #[arg(long = "chi-blocks", default_value_t = 20)]
    chi_blocks: usize,

    /// 导出各通道位平面（bit plane）为黑白 PNG（仅 PNG/BMP），需配合 --bitplane-out
    #[arg(long = "bitplanes", action = ArgAction::SetTrue)]
    bitplanes: bool,

    /// 位平面导出目录（配合 --bitplanes，不存在会自动创建）
    #[arg(long = "bitplane-out")]
    bitplane_out: Option<PathBuf>,

    /// 要导出的位平面：all（bit0-7）、单个 0-7 或逗号列表，默认 all；通道复用 --chi-channel
    #[arg(long = "bp-bits", default_value = "all")]
    bp_bits: String,

    /// PNG 结构完整性审计（CRC/块顺序/IHDR 合法性/IEND 后追加数据，仅 PNG）
    #[arg(long = "png-audit", action = ArgAction::SetTrue)]
    png_audit: bool,

    /// 一键 CTF 流水线：元数据→明文→文件雕刻→(PNG)宽高 CRC→LSB 分析
    #[arg(long = "analyze", action = ArgAction::SetTrue)]
    analyze: bool,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    if let Some(force) = cli.color {
        colored::control::set_override(force);
    }

    // 口令爆破模式：独立于原有检测/提取流程
    if cli.crack {
        return run_crack(&cli);
    }

    // steghide JPEG 口令 magic 爆破模式
    if cli.steghide_crack {
        return run_steghide_crack(&cli);
    }

    // steghide JPEG 完整提取模式
    if cli.steghide_extract {
        return run_steghide_extract(&cli);
    }

    // 一键 CTF 流水线（内部有序调用各分析模块）
    if cli.analyze {
        return run_analyze(&cli);
    }

    // 元数据检查模式（exiftool 类）
    if cli.meta {
        return run_meta(&cli);
    }

    // 全文件明文字符串扫描模式（strings 类）
    if cli.strings_scan {
        return run_strings_scan(&cli);
    }

    // PNG IHDR 宽高 CRC 爆破
    if cli.ihdr_brute {
        return run_ihdr_brute(&cli);
    }

    // JPEG JSteg（DCT 域 LSB）检测与提取
    if cli.jsteg {
        return run_jsteg(&cli);
    }

    // wbStego4 载荷提取（BMP/PNG 像素 LSB，独立模式）
    if cli.wbstego_extract {
        return run_wbstego_extract(&cli);
    }

    // wbStego4 加密帧口令字典爆破
    if cli.wbstego_crack {
        return run_wbstego_crack(&cli);
    }

    // Camouflage 附加数据检测与隐藏文件还原
    if cli.camouflage {
        return run_camouflage(&cli);
    }

    // F5 JPEG 隐写确定性提取
    if cli.f5 {
        return run_f5(&cli);
    }

    // F5 口令字典爆破
    if cli.f5_crack {
        return run_f5_crack(&cli);
    }

    // stegpy 图像隐写提取
    if cli.stegpy {
        return run_stegpy(&cli);
    }

    // OutGuess 0.2 JPEG 隐写提取
    if cli.outguess {
        return run_outguess(&cli);
    }

    // JPEG DCT 域隐写盲检测（F5/steghide）
    if cli.jpeg_stego {
        return run_jpeg_stego(&cli);
    }

    // PNG/BMP LSB 卡方统计攻击
    if cli.chi_square {
        return run_chi_square(&cli);
    }

    // 位平面（bit plane）可视化导出
    if cli.bitplanes {
        return run_bitplanes(&cli);
    }

    // PNG 结构完整性审计
    if cli.png_audit {
        return run_png_audit(&cli);
    }

    // 通用文件雕刻/分离
    if cli.carve {
        return run_carve(&cli);
    }

    // 解析选项：先默认，再合并 CLI，再合并 param_string（与 Ruby 行为一致：行内覆盖）
    let mut options = Options::default();
    merge_cli_into_options(&mut options, &cli)?;
    if let Some(ps) = &cli.param_string {
        let o2 = decode_param_string(ps)?;
        // 简单字段按优先级覆盖
        if o2.bit_order.is_some() {
            options.bit_order = o2.bit_order;
        }
        if o2.bits.is_some() {
            options.bits = o2.bits;
        }
        if !matches!(o2.order, opts::OrderSpec::Auto) {
            options.order = o2.order;
        }
        if o2.channels.is_some() {
            options.channels = o2.channels;
        }
        if !matches!(o2.pixel_align, opts::PixelAlignSpec::None) {
            options.pixel_align = o2.pixel_align;
        }
        if !matches!(o2.prime, opts::PrimeSpec::None) {
            options.prime = o2.prime;
        }
        if o2.zlib_flag {
            options.zlib_flag = true;
        }
        options.extra_checks &= o2.extra_checks; // 任一侧关闭则关闭
    }

    let img = imageio::Image::load(&cli.input)?;

    if let Some(expr) = &cli.extract {
        // 提取模式：处理特殊名称或解析参数字符串
        let data = if expr == "imagedata" {
            img.imagedata.clone()
        } else if expr.starts_with("chunk:") {
            // 格式: chunk:N 或 chunk:N:TYPE
            let parts: Vec<&str> = expr.split(':').collect();
            if parts.len() >= 2 {
                let idx: usize = parts[1].parse()?;
                img.chunks
                    .get(idx)
                    .map(|c| c.data.clone())
                    .unwrap_or_default()
            } else {
                Vec::new()
            }
        } else {
            // 普通参数字符串，如 "b1,r,lsb,xy"
            let extract_opts = decode_param_string(expr)?;
            let mut final_opts = options.clone();
            if extract_opts.bit_order.is_some() {
                final_opts.bit_order = extract_opts.bit_order;
            }
            if extract_opts.bits.is_some() {
                final_opts.bits = extract_opts.bits;
            }
            if !matches!(extract_opts.order, opts::OrderSpec::Auto) {
                final_opts.order = extract_opts.order;
            }
            if extract_opts.channels.is_some() {
                final_opts.channels = extract_opts.channels;
            }
            if !matches!(extract_opts.prime, opts::PrimeSpec::None) {
                final_opts.prime = extract_opts.prime;
            }

            // 提取模式：如果 limit 是默认值，则使用无限制（与原版行为一致）
            if final_opts.limit == 256 {
                // 默认上限值
                final_opts.limit = 0; // 0 在提取器中表示不限制
            }

            let mut title = String::new();
            extractor::extract(&img, &final_opts, &mut title)
        };

        if options.zlib_flag {
            let mut dec = flate2::read::ZlibDecoder::new(&data[..]);
            let mut out = Vec::new();
            if std::io::Read::read_to_end(&mut dec, &mut out).is_ok() {
                print!("{}", String::from_utf8_lossy(&out));
            } else {
                eprintln!("无法使用 zlib 解压");
            }
        } else {
            std::io::stdout().write_all(&data)?;
        }
        return Ok(());
    }

    // 正常检查模式
    if options.verbose >= 0 {
        println!("{} {}", "[.]".green(), cli.input.display());
    }

    let c = checker::Checker::new(&img, &options);
    let _ = c.check();

    Ok(())
}

fn safe_embedded_filename(name: &str) -> anyhow::Result<&str> {
    if name.is_empty()
        || matches!(name, "." | "..")
        || name.contains(['/', '\\', ':', '\0', '<', '>', '"', '|', '?', '*'])
        || name.chars().any(char::is_control)
        || name.ends_with(['.', ' '])
    {
        anyhow::bail!("嵌入文件名不安全：{name:?}");
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON" | "CONIN$" | "CONOUT$" | "PRN" | "AUX" | "NUL"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    });
    if reserved {
        anyhow::bail!("嵌入文件名使用系统保留名：{name:?}");
    }
    Ok(name)
}

/// 把输入/输出路径统一锚定到当前工作目录后再规范化，确保相对路径与绝对路径
/// 能在同一基准下比较；目标尚不存在（NotFound）时，规范化其父目录后拼回文件名。
fn normalized_path(path: &Path) -> std::io::Result<PathBuf> {
    let anchored = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    match anchored.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let name = anchored.file_name().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "无效输出路径")
            })?;
            let parent = anchored
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            Ok(parent.canonicalize()?.join(name))
        }
        Err(error) => Err(error),
    }
}

fn same_file_identity(input: &Path, output: &Path) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let input = std::fs::metadata(input)?;
        let output = std::fs::metadata(output)?;
        Ok(input.dev() == output.dev() && input.ino() == output.ino())
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::fs::File;
        use std::os::windows::io::AsRawHandle;

        #[repr(C)]
        struct FileTime {
            low: u32,
            high: u32,
        }

        #[repr(C)]
        struct ByHandleFileInformation {
            attributes: u32,
            creation_time: FileTime,
            last_access_time: FileTime,
            last_write_time: FileTime,
            volume_serial_number: u32,
            size_high: u32,
            size_low: u32,
            number_of_links: u32,
            index_high: u32,
            index_low: u32,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetFileInformationByHandle(
                handle: *mut c_void,
                information: *mut ByHandleFileInformation,
            ) -> i32;
        }

        fn information(path: &Path) -> std::io::Result<ByHandleFileInformation> {
            let file = File::open(path)?;
            let mut information = ByHandleFileInformation {
                attributes: 0,
                creation_time: FileTime { low: 0, high: 0 },
                last_access_time: FileTime { low: 0, high: 0 },
                last_write_time: FileTime { low: 0, high: 0 },
                volume_serial_number: 0,
                size_high: 0,
                size_low: 0,
                number_of_links: 0,
                index_high: 0,
                index_low: 0,
            };
            let result =
                unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) };
            if result == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(information)
        }

        let input = information(input)?;
        let output = information(output)?;
        Ok(input.volume_serial_number == output.volume_serial_number
            && input.index_high == output.index_high
            && input.index_low == output.index_low)
    }
}

fn output_path_without_following_symlink(path: &Path) -> std::io::Result<PathBuf> {
    let anchored = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let name = anchored
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "无效输出路径"))?;
    let parent = anchored
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok(parent.canonicalize()?.join(name))
}

fn ensure_output_differs_from_input(input: &Path, output: &Path) -> anyhow::Result<PathBuf> {
    let input = normalized_path(input)?;
    let output = output_path_without_following_symlink(output)?;
    let resolved_output = normalized_path(&output)?;
    if input == resolved_output || (output.exists() && same_file_identity(&input, &output)?) {
        anyhow::bail!("输出路径与输入文件相同，拒绝覆盖输入：{:?}", output);
    }
    Ok(output)
}

fn replace_file(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
        }
        let existing: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
        let new: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe { MoveFileExW(existing.as_ptr(), new.as_ptr(), 0x1) } == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
}

fn output_temp_path(parent: &Path, pid: u32, counter: u64, entropy: u128) -> PathBuf {
    parent.join(format!(".steghide-{pid}.{counter}.{entropy:x}.tmp"))
}

fn write_output_atomic(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    path.file_name()
        .ok_or_else(|| anyhow::anyhow!("无效输出路径：{path:?}"))?;
    let counter = OUTPUT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let entropy = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let candidates: Vec<_> = (0..16u128)
        .map(|attempt| output_temp_path(parent, std::process::id(), counter, entropy + attempt))
        .collect();
    write_output_atomic_with_candidates(path, data, &candidates)
}

fn write_output_atomic_with_candidates(
    path: &Path,
    data: &[u8],
    candidates: &[PathBuf],
) -> anyhow::Result<()> {
    for temp in candidates {
        match write_output_atomic_attempt(path, data, temp) {
            Ok(true) => return Ok(()),
            Ok(false) => continue,
            Err(error) => {
                return Err(anyhow::anyhow!("无法写入输出文件 {path:?}: {error}"));
            }
        }
    }
    anyhow::bail!("无法写入输出文件 {path:?}：临时文件连续碰撞");
}

fn write_output_atomic_attempt(path: &Path, data: &[u8], temp: &Path) -> std::io::Result<bool> {
    use std::io::Write;
    let mut file = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => return Err(error),
    };
    let result = (|| -> std::io::Result<()> {
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        replace_file(temp, path)
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(temp);
        return Err(error);
    }
    Ok(true)
}

fn steghide_output_path(
    extracted: &steghidecrack::SteghideExtract,
    requested: Option<PathBuf>,
) -> anyhow::Result<PathBuf> {
    if extracted.has_checksum && !extracted.checksum_ok {
        anyhow::bail!("CRC32 校验未通过，拒绝写出可能损坏的数据");
    }
    match requested {
        Some(path) => Ok(path),
        None if extracted.filename.is_empty() => Ok(PathBuf::from("steghide_out.bin")),
        None => Ok(PathBuf::from(safe_embedded_filename(&extracted.filename)?)),
    }
}

/// 执行 steghide 完整提取（已知口令，还原嵌入文件；支持 JPEG / 24-bit BMP）
fn run_steghide_extract(cli: &Cli) -> anyhow::Result<()> {
    let password = cli.steghide_password.as_ref().ok_or_else(|| {
        anyhow::anyhow!("--steghide-extract 模式必须提供 --steghide-password <口令>")
    })?;

    let extracted = steghidecrack::extract_steghide(&cli.input, password)?;
    let out_path = steghide_output_path(&extracted, cli.crack_out.clone())?;
    let out_path = ensure_output_differs_from_input(&cli.input, &out_path)?;

    println!(
        "{} 原始文件名={:?} 大小={} 字节 压缩={} CRC32={}",
        "[+] steghide 提取成功：".bright_green().bold(),
        extracted.filename,
        extracted.data.len(),
        extracted.compressed,
        if !extracted.has_checksum {
            "未提供"
        } else if extracted.checksum_ok {
            "通过"
        } else {
            "未通过"
        }
    );
    write_output_atomic(&out_path, &extracted.data)?;
    println!("{} {:?}", "[i] 已写出嵌入文件：".bright_black(), out_path);
    Ok(())
}

/// 执行 steghide 口令字典爆破（magic 快速校验 + 完整提取复核，仅还原候选口令；
/// 支持 JPEG / 24-bit BMP）
fn run_steghide_crack(cli: &Cli) -> anyhow::Result<()> {
    let wordlist = cli
        .wordlist
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("--steghide-crack 模式必须提供 --wordlist <字典文件>"))?;

    let hit = steghidecrack::crack_steghide(&cli.input, wordlist)?;
    match hit {
        Some(hit) => {
            println!(
                "{} password={:?}（共尝试 {} 个候选）",
                "[+] steghide 候选口令：".bright_green().bold(),
                hit.password,
                hit.tried
            );
            if hit.unencrypted && !hit.has_checksum {
                println!(
                    "{}",
                    "[!] 未加密且无校验和：候选仅通过结构解析，无法证明 seed 等价性，也无法证明字典中的原始口令唯一。"
                        .bright_yellow()
                );
            } else if hit.unencrypted {
                println!(
                    "{}",
                    "[!] 未加密载体仅能确认 seed 等价候选，无法证明字典中的原始口令唯一。"
                        .bright_yellow()
                );
            }
            if hit.unencrypted && !hit.has_checksum {
                println!(
                    "{}",
                    "[i] 该候选未通过 CRC 或加密密钥校验；可用 --steghide-extract 写出结构解析结果。"
                        .bright_black()
                );
            } else {
                println!(
                    "{}",
                    "[i] 已通过完整提取复核（Selector、加密信息、解压与可用校验和）；可用 --steghide-extract 再次写出明文。"
                        .bright_black()
                );
            }
            Ok(())
        }
        None => {
            eprintln!("[-] 字典耗尽，未找到可用 steghide 口令候选");
            std::process::exit(1);
        }
    }
}

/// 执行 OpenStego 字典爆破
fn run_crack(cli: &Cli) -> anyhow::Result<()> {
    let wordlist = cli
        .wordlist
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("--crack 模式必须提供 --wordlist <字典文件>"))?;

    // OpenStego 标准载荷固定使用 1b,rgb,lsb,xy
    let mut opts = decode_param_string("1b,rgb,lsb,xy")?;
    opts.limit = 0;

    let img = imageio::Image::load(&cli.input)?;
    let hit = crack::crack_openstego(&img, wordlist, &opts)?;

    match hit {
        Some(hit) => {
            // 若载荷声明压缩，输出解压后的真实文件
            let payload =
                crack::parse_openstego(&extractor::extract(&img, &opts, &mut String::new()));
            let final_bytes = if payload.map(|p| p.compress).unwrap_or(false) {
                use flate2::read::ZlibDecoder;
                use std::io::Read;
                let mut dec = ZlibDecoder::new(&hit.plaintext[..]);
                let mut out = Vec::new();
                if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
                    out
                } else {
                    hit.plaintext.clone()
                }
            } else {
                hit.plaintext.clone()
            };

            println!(
                "[+] password={:?} AES-{} 明文 {} 字节",
                hit.password,
                hit.key_bits,
                final_bytes.len()
            );

            if let Some(out_path) = &cli.crack_out {
                std::fs::write(out_path, &final_bytes)?;
                println!("[i] 明文已写入 {:?}", out_path);
            } else {
                // 默认打印可打印预览，避免二进制刷屏
                let preview: String = final_bytes
                    .iter()
                    .take(256)
                    .map(|&b| {
                        if (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
                            b as char
                        } else {
                            '.'
                        }
                    })
                    .collect();
                println!("----- 明文预览 -----");
                println!("{preview}");
            }
            Ok(())
        }
        None => {
            eprintln!("[-] 未找到正确密码");
            std::process::exit(1);
        }
    }
}

/// wbStego 隐写载荷提取（BMP/PNG）。
///
/// 支持无加密帧、4.x 块加密帧与 2.x/3.x control-byte legacy 帧（后两者需口令）；
/// even（均匀散布）帧返回明确中文错误，避免输出不可靠的猜测性明文。
fn run_wbstego_extract(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        // PNG：格式放行，具体解码在 imageio 内完成
    } else if !raw.starts_with(b"BM") {
        anyhow::bail!("--wbstego-extract 仅支持 BMP/PNG 输入（缺少 BM/PNG 魔数）");
    }

    let img = imageio::Image::load(&cli.input)?;
    let payload = wbstego::extract(&img, &cli.input, cli.wbstego_password.as_deref())?;

    // field 为 7-bit ASCII 扩展名/标记（加密与 even 已在 parse_frame 拦截）
    let marker = String::from_utf8_lossy(&payload.field);
    println!(
        "{}",
        format!(
            "[+] wbStego 帧：size={} 标记={:?} 载荷 {} 字节",
            payload.size,
            marker,
            payload.body.len()
        )
        .bright_green()
    );
    let preview = payload
        .body
        .iter()
        .take(200)
        .map(|&b| {
            if b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                b as char
            } else {
                '.'
            }
        })
        .collect::<String>();
    println!("{}", format!("    明文预览: {preview}").bright_black());
    if payload.suspicious {
        println!(
            "{}",
            "[!] 解密正文大部分为不可打印字节，口令可能错误（wbStego 加密帧无认证码，无法强校验）"
                .bright_yellow()
        );
    }

    if let Some(out_path) = &cli.wbstego_out {
        std::fs::write(out_path, &payload.body)?;
        println!(
            "{}",
            format!(
                "[i] 已将 {} 字节载荷写入 {}",
                payload.body.len(),
                out_path.display()
            )
            .bright_black()
        );
    } else {
        // 未指定输出文件时直接打印原始载荷，便于管道处理
        std::io::stdout().write_all(&payload.body)?;
    }
    Ok(())
}

/// wbStego4 加密帧口令字典爆破（启发式：扩展名标记 + 可打印比例/文件魔数）。
fn run_wbstego_crack(cli: &Cli) -> anyhow::Result<()> {
    let wordlist = cli
        .wordlist
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("--wbstego-crack 模式必须提供 --wordlist <字典文件>"))?;
    let raw = std::fs::read(&cli.input)?;
    if !(raw.starts_with(b"BM") || raw.starts_with(&[0x89, b'P', b'N', b'G'])) {
        anyhow::bail!("--wbstego-crack 仅支持 BMP/PNG 输入（缺少 BM/PNG 魔数）");
    }

    let img = imageio::Image::load(&cli.input)?;
    let hit = wbstego::crack(&img, &cli.input, wordlist)?;
    let Some(hit) = hit else {
        return Ok(());
    };

    let marker = String::from_utf8_lossy(&hit.ext);
    let kind = if hit.algorithm == 0 {
        "2.x/3.x legacy".to_string()
    } else {
        format!("4.x 算法 id={}", hit.algorithm)
    };
    println!(
        "{}",
        format!(
            "[+] wbStego 候选口令：password={:?}（{}，共尝试 {} 个候选）",
            hit.password, kind, hit.tried
        )
        .bright_green()
    );
    println!(
        "{}",
        format!("    扩展名标记={marker:?} 正文 {} 字节", hit.body.len()).bright_black()
    );
    if hit.strong {
        println!(
            "{}",
            "[i] 判定依据：扩展名标记合法且正文高度可打印或匹配已知文件魔数（强命中）"
                .bright_black()
        );
    } else {
        println!(
            "{}",
            "[!] 弱命中：正文部分可打印，仍可能误判（wbStego 加密帧无认证码，仅启发式）"
                .bright_yellow()
        );
    }

    if let Some(out_path) = &cli.wbstego_out {
        std::fs::write(out_path, &hit.body)?;
        println!(
            "{}",
            format!(
                "[i] 已将 {} 字节正文写入 {}",
                hit.body.len(),
                out_path.display()
            )
            .bright_black()
        );
    }
    Ok(())
}

/// Camouflage 附加数据检测与隐藏文件还原（PNG IEND 之后）。
fn run_camouflage(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    if !raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        anyhow::bail!("--camouflage 仅支持 PNG 输入（缺少 PNG 魔数）");
    }
    if !camouflage::detect(&raw) {
        anyhow::bail!("未发现 Camouflage 附加数据（IEND 尾部偏移/头部签名不匹配）");
    }

    let payload = camouflage::extract(&raw)?;
    let pwd = match &payload.password {
        Some(p) => format!("{p:?}"),
        None => "（无）".to_string(),
    };
    println!(
        "{}",
        format!(
            "[+] Camouflage 载荷：版本={} 口令={} 文件名={:?} 大小={} 字节",
            payload.version,
            pwd,
            payload.filename,
            payload.data.len()
        )
        .bright_green()
    );
    let preview = payload
        .data
        .iter()
        .take(200)
        .map(|&b| {
            if b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                b as char
            } else {
                '.'
            }
        })
        .collect::<String>();
    println!("{}", format!("    明文预览: {preview}").bright_black());

    if let Some(out_path) = &cli.camouflage_out {
        std::fs::write(out_path, &payload.data)?;
        println!(
            "{}",
            format!(
                "[i] 已将 {} 字节隐藏文件写入 {}",
                payload.data.len(),
                out_path.display()
            )
            .bright_black()
        );
    } else {
        // 未指定输出文件时直接打印隐藏文件内容，便于管道处理
        std::io::stdout().write_all(&payload.data)?;
    }
    Ok(())
}

/// F5 JPEG 隐写确定性提取（矩阵编码 + shrinkage）。
fn run_f5(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    if raw.len() < 3 || !raw.starts_with(b"\xFF\xD8\xFF") {
        anyhow::bail!("--f5 仅支持 JPEG 输入（缺少 FF D8 FF 魔数）");
    }

    let password = cli.f5_password.as_deref().unwrap_or("abc123");
    let payload = f5::extract(&raw, Some(password))?;
    println!(
        "{}",
        format!(
            "[+] F5 载荷：口令={:?} 矩阵参数 k={} 消费系数={} 载荷 {} 字节",
            password,
            payload.k,
            payload.used_coefficients,
            payload.data.len()
        )
        .bright_green()
    );
    let preview = payload
        .data
        .iter()
        .take(200)
        .map(|&b| {
            if b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                b as char
            } else {
                '.'
            }
        })
        .collect::<String>();
    println!("{}", format!("    明文预览: {preview}").bright_black());

    if let Some(out_path) = &cli.f5_out {
        std::fs::write(out_path, &payload.data)?;
        println!(
            "{}",
            format!(
                "[i] 已将 {} 字节载荷写入 {}",
                payload.data.len(),
                out_path.display()
            )
            .bright_black()
        );
    } else {
        std::io::stdout().write_all(&payload.data)?;
    }
    Ok(())
}

/// F5 口令字典爆破（逐候选复用确定性提取，头部强校验 + 可打印复核）。
fn run_f5_crack(cli: &Cli) -> anyhow::Result<()> {
    let wordlist = cli
        .wordlist
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("--f5-crack 模式必须提供 --wordlist <字典文件>"))?;
    let raw = std::fs::read(&cli.input)?;
    if raw.len() < 3 || !raw.starts_with(b"\xFF\xD8\xFF") {
        anyhow::bail!("--f5-crack 仅支持 JPEG 输入（缺少 FF D8 FF 魔数）");
    }

    let candidates: Vec<String> = std::fs::read_to_string(wordlist)?
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.is_empty())
        .collect();
    anyhow::ensure!(
        !candidates.is_empty(),
        "字典 {:?} 为空，无可尝试口令",
        wordlist
    );

    let hit = f5crack::crack(&raw, &candidates)?;
    let Some(hit) = hit else {
        println!(
            "[-] 字典耗尽（{} 个口令），未命中 F5 口令",
            candidates.len()
        );
        return Ok(());
    };

    println!(
        "{}",
        format!(
            "[+] F5 候选口令：password={:?}（k={}，消费系数={}，共尝试 {} 个候选）",
            hit.password, hit.k, hit.used_coefficients, hit.tried
        )
        .bright_green()
    );
    let preview = hit
        .data
        .iter()
        .take(200)
        .map(|&b| {
            if b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                b as char
            } else {
                '.'
            }
        })
        .collect::<String>();
    println!(
        "{}",
        format!("    载荷 {} 字节，明文预览: {preview}", hit.data.len()).bright_black()
    );

    if let Some(out_path) = &cli.f5_out {
        std::fs::write(out_path, &hit.data)?;
        println!(
            "{}",
            format!(
                "[i] 已将 {} 字节载荷写入 {}",
                hit.data.len(),
                out_path.display()
            )
            .bright_black()
        );
    }
    Ok(())
}

/// stegpy 图像/音频隐写提取（PNG/BMP 像素、JPEG DCT、GIF 索引、WebP、WAV，自动识别位深）。
fn run_stegpy(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    let is_png = raw.starts_with(b"\x89PNG\r\n\x1a\n");
    let is_bmp = raw.starts_with(b"BM");
    let is_jpeg = raw.len() >= 3 && raw.starts_with(b"\xFF\xD8\xFF");
    let is_gif = raw.starts_with(b"GIF87a") || raw.starts_with(b"GIF89a");
    let is_webp = raw.len() >= 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WEBP";
    let is_wav = raw.len() >= 12 && &raw[..4] == b"RIFF" && &raw[8..12] == b"WAVE";
    if !is_png && !is_bmp && !is_jpeg && !is_gif && !is_webp && !is_wav {
        anyhow::bail!("--stegpy 仅支持 PNG/BMP/JPEG/GIF/WebP/WAV 输入");
    }

    let password = cli.stegpy_password.as_deref();
    let payload = if is_jpeg {
        stegpy::extract_jpeg(&raw, password)?
    } else if is_gif {
        stegpy::extract_gif(&raw, password)?
    } else if is_webp {
        stegpy::extract_webp(&raw, password)?
    } else if is_wav {
        stegpy::extract_wav(&raw, password)?
    } else {
        let img = imageio::Image::load(&cli.input)?;
        stegpy::extract(&img, password)?
    };
    let name = payload.filename.as_deref().unwrap_or("（无文件名）");
    let encryption = if payload.encrypted {
        "已解密"
    } else {
        "未加密"
    };
    println!(
        "{}",
        format!(
            "[+] stegpy 载荷：位深={} bit/字节 状态={} 文件名={:?} 大小={} 字节",
            payload.bits,
            encryption,
            name,
            payload.data.len()
        )
        .bright_green()
    );
    let preview = payload
        .data
        .iter()
        .take(200)
        .map(|&b| {
            if b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                b as char
            } else {
                '.'
            }
        })
        .collect::<String>();
    println!("{}", format!("    明文预览: {preview}").bright_black());

    // 官方约定：有文件名说明是文件载荷，否则是纯文本消息；两者都按原始字节写出。
    if let Some(out_path) = &cli.stegpy_out {
        std::fs::write(out_path, &payload.data)?;
        println!(
            "{}",
            format!(
                "[i] 已将 {} 字节载荷写入 {}",
                payload.data.len(),
                out_path.display()
            )
            .bright_black()
        );
    } else if payload.filename.is_some() {
        println!(
            "{}",
            "[i] 载荷为文件，建议用 --stegpy-out <路径> 写出（避免终端二进制污染）".bright_yellow()
        );
    } else {
        std::io::stdout().write_all(&payload.data)?;
    }
    Ok(())
}

/// OutGuess 0.2 JPEG/PNM 隐写提取（主数据集、第二数据集与 `-x` 派生 key）。
fn run_outguess(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;

    if cli.outguess_derive > 0 && cli.outguess_second_key.is_none() {
        anyhow::bail!("--outguess-derive 需要配合 --outguess-second-key 使用");
    }
    if cli.outguess_second_ecc && cli.outguess_second_key.is_none() {
        anyhow::bail!("--outguess-second-ecc 需要配合 --outguess-second-key 使用");
    }
    if cli.outguess_second_out.is_some() && cli.outguess_second_key.is_none() {
        anyhow::bail!("--outguess-second-out 需要配合 --outguess-second-key 使用");
    }

    let Some(second_key) = cli.outguess_second_key.as_deref() else {
        let payload = outguess::extract(&raw, cli.outguess_password.as_deref(), cli.outguess_ecc)?;
        report_outguess("载荷", &payload, cli.outguess_out.as_deref(), true)?;
        return Ok(());
    };

    // 第二数据集模式：只有同时给出主 key 时才尝试主数据集。
    let mut first_payload = None;
    if let Some(main_key) = cli.outguess_password.as_deref() {
        match outguess::extract(&raw, Some(main_key), cli.outguess_ecc) {
            Ok(payload) => first_payload = Some(payload),
            Err(error) => println!(
                "{}",
                format!("[!] 主数据集提取失败：{error}").bright_yellow()
            ),
        }
    }

    let (hit_key, second_payload) = outguess::extract_with_derived_keys(
        &raw,
        second_key,
        cli.outguess_derive,
        cli.outguess_second_ecc,
    )?;
    if hit_key != second_key {
        println!(
            "{}",
            format!("[i] 第二数据集命中派生 key：{hit_key:?}").bright_black()
        );
    }

    if let Some(payload) = &first_payload {
        report_outguess("主数据集", payload, cli.outguess_out.as_deref(), false)?;
    }
    // 只提取第二数据集时，允许用 --outguess-out 作为输出路径的简写。
    let second_out = cli
        .outguess_second_out
        .as_deref()
        .or(if first_payload.is_none() {
            cli.outguess_out.as_deref()
        } else {
            None
        });
    report_outguess(
        "第二数据集",
        &second_payload,
        second_out,
        first_payload.is_none(),
    )?;
    Ok(())
}

/// 打印 OutGuess 载荷摘要，并按需写出或输出原始字节。
fn report_outguess(
    label: &str,
    payload: &outguess::OutguessPayload,
    out_path: Option<&Path>,
    allow_stdout: bool,
) -> anyhow::Result<()> {
    println!(
        "{}",
        format!(
            "[+] OutGuess {label}：大小={} 字节 ECC={}",
            payload.data.len(),
            if payload.ecc { "是" } else { "否" }
        )
        .bright_green()
    );
    let preview = payload
        .data
        .iter()
        .take(200)
        .map(|&b| {
            if b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                b as char
            } else {
                '.'
            }
        })
        .collect::<String>();
    println!("{}", format!("    明文预览: {preview}").bright_black());

    if let Some(out_path) = out_path {
        std::fs::write(out_path, &payload.data)?;
        println!(
            "{}",
            format!(
                "[i] 已将 {} 字节载荷写入 {}",
                payload.data.len(),
                out_path.display()
            )
            .bright_black()
        );
    } else if allow_stdout {
        std::io::stdout().write_all(&payload.data)?;
    } else {
        println!(
            "{}",
            "[i] 未指定输出路径，仅显示预览；可用 --outguess-out / --outguess-second-out 写出载荷"
                .bright_yellow()
        );
    }
    Ok(())
}

/// 元数据检查：输出 PNG 文本块与 JPEG EXIF/XMP/COM 等结构化标签
fn run_meta(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    // 图片可正常解码时拿到 PNG 文本块等结构化信息；解码失败也回退到纯字节扫描
    let tags = match imageio::Image::load(&cli.input) {
        Ok(img) => metadata::collect(&img, &cli.input),
        Err(_) => metadata::collect_from_raw(&raw),
    };
    if tags.is_empty() {
        println!("[-] 未发现可读元数据标签");
        return Ok(());
    }
    println!("[i] 共 {} 条元数据标签：", tags.len());
    for t in &tags {
        println!("  [{:<16}] {:<14} = {}", t.source, t.key, t.value);
    }
    Ok(())
}

/// 全文件明文字符串扫描（对标 strings）
fn run_strings_scan(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    let cfg = strings::StringsConfig {
        min_len: cli.strings_min,
        utf16: true,
    };
    let hits = strings::scan(&raw, &cfg);
    if hits.is_empty() {
        println!("[-] 未发现长度 >= {} 的明文字符串", cli.strings_min);
        return Ok(());
    }
    println!("[i] 共 {} 条字符串：", hits.len());
    for h in &hits {
        let enc = match h.encoding {
            strings::Encoding::Ascii => "ASCII",
            strings::Encoding::Utf16Le => "UTF16",
        };
        // 单行化，避免多行字符串破坏输出对齐
        let line = h.text.replace(['\n', '\r', '\t'], " ");
        println!("  {:>10}  {:<6}  {}", h.offset, enc, line);
    }
    Ok(())
}

/// PNG IHDR 宽高 CRC 爆破，可选写回修复后的 PNG
fn run_ihdr_brute(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    let hits = pngcrack::brute_force_dimensions(&raw, cli.ihdr_max);
    if hits.is_empty() {
        eprintln!("[-] 未能爆破出匹配 CRC 的宽高（非 PNG 或 CRC 本身被破坏）");
        std::process::exit(1);
    }
    println!("[i] 找到 {} 个匹配 CRC32 的尺寸候选：", hits.len());
    for g in &hits {
        println!("  width={}  height={}", g.width, g.height);
    }
    if let Some(out_path) = &cli.fix_ihdr_out {
        // 取第一个候选写回
        let repaired = pngcrack::repaired_png(&raw, hits[0])
            .ok_or_else(|| anyhow::anyhow!("生成修复 PNG 失败"))?;
        std::fs::write(out_path, repaired)?;
        println!("[i] 已将修复后的 PNG 写入 {:?}", out_path);
    }
    Ok(())
}

/// 通用文件雕刻：扫描嵌入/追加文件，可选导出
fn run_carve(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    let hits = carve::scan(&raw);
    if hits.is_empty() {
        println!("[-] 未发现已知签名的嵌入文件");
        return Ok(());
    }
    println!("[i] 发现 {} 个嵌入/追加文件：", hits.len());
    for (i, h) in hits.iter().enumerate() {
        println!(
            "  #{} {:<18} .{:<6} offset={:<10} size={}",
            i, h.kind, h.ext, h.offset, h.size
        );
    }

    if let Some(dir) = &cli.carve_out_dir {
        std::fs::create_dir_all(dir)?;
        let base = cli
            .input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("carved");
        for (i, h) in hits.iter().enumerate() {
            let out = dir.join(format!("{base}_{i:02}_{}.{}", h.offset, h.ext));
            std::fs::write(&out, carve::extract(&raw, h))?;
            println!("[i] 导出 {:?}", out);
        }
    }
    Ok(())
}

/// JPEG JSteg（DCT 域 LSB）隐写检测与载荷提取
fn run_jsteg(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    // JPEG 魔数 FF D8 FF 校验
    if raw.len() < 3 || !raw.starts_with(b"\xFF\xD8\xFF") {
        anyhow::bail!("--jsteg 仅支持 JPEG 输入（缺少 FF D8 FF 魔数）");
    }

    let payload = jsteg::extract(&raw)?;
    if payload.usable_coeffs == 0 {
        eprintln!("[-] 未找到可承载 JSteg 比特的交流系数");
        return Ok(());
    }

    // 优先按长度前缀解析真实负载，失败则取原始字节做可打印预览
    let (plain, preview_source) = match jsteg::parse_length_prefixed(&payload.bytes) {
        Some(plain) => (plain.clone(), plain),
        None => (payload.bytes.clone(), payload.bytes.clone()),
    };
    let preview = jsteg::printable_preview(&preview_source, 200);

    println!(
        "{}",
        DetectResult::Jsteg {
            usable_coeffs: payload.usable_coeffs,
            byte_len: payload.bytes.len(),
            preview: preview.clone(),
        }
    );

    // 输出写文件：有长度前缀时写解析出的明文，否则写全部原始字节
    if let Some(out_path) = &cli.jsteg_out {
        std::fs::write(out_path, &plain)?;
        println!("[i] 已将 {} 字节提取结果写入 {:?}", plain.len(), out_path);
    }
    Ok(())
}

/// JPEG DCT 域隐写盲检测（F5 / steghide 启发式评分）
fn run_jpeg_stego(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    if raw.len() < 3 || !raw.starts_with(b"\xFF\xD8\xFF") {
        anyhow::bail!("--jpeg-stego 仅支持 JPEG 输入（缺少 FF D8 FF 魔数）");
    }

    let report = jpegsteg::analyze(&raw)?;
    println!(
        "{}",
        DetectResult::JpegDctStego {
            verdict: report.verdict.as_cn().to_string(),
            guess: report.guess.as_label().to_string(),
            score: report.score,
            zero_ratio: report.zero_ratio,
            calib_zero_ratio: report.calib_zero_ratio,
            histogram_divergence: report.histogram_divergence,
            cooccurrence_divergence: report.cooccurrence_divergence,
            calibrated: report.calibrated,
        }
    );

    // 可选：把完整报告（含块效应等全部指标）写为文本留档
    if let Some(out_path) = &cli.stego_out {
        let text = format!(
            "JPEG DCT 域隐写盲检测报告\n\
             输入文件: {:?}\n\
             结论: {}（可疑度 {}/100）\n\
             启发式归因: {}\n\
             亮度 AC 系数总数: {}\n\
             待测零占比: {:.6}\n\
             校准零占比: {:.6}\n\
             一阶直方图 L1 散度: {:.6}\n\
             块间共现 L1 散度（Fridrich 公式8）: {:.6}\n\
             块间变化相对偏离率（公式5）: {:.6}\n\
             块效应 B1 相对偏离率（公式6）: {:.6}\n\
             校准成功: {}\n\
             说明: 启发式盲检测，非确定性结论，不提取明文，仅供研判；\
             高纹理图上的低嵌入率 steghide 可能无法与干净图区分。\n",
            cli.input,
            report.verdict.as_cn(),
            report.score,
            report.guess.as_label(),
            report.ac_total,
            report.zero_ratio,
            report.calib_zero_ratio,
            report.histogram_divergence,
            report.cooccurrence_divergence,
            report.variation_rel,
            report.blockiness_rel,
            report.calibrated,
        );
        std::fs::write(out_path, text)?;
        println!("[i] 完整报告已写入 {:?}", out_path);
    }
    Ok(())
}

/// 解析 `--chi-channel` 参数为通道索引列表（0=R,1=G,2=B,3=A）。
/// `all` 或含 a 时返回四通道，默认 rgb；无法识别的字符忽略。
fn parse_chi_channels(spec: &str) -> Vec<u8> {
    let spec = spec.trim().to_lowercase();
    if spec == "all" || spec.contains('a') {
        return vec![0, 1, 2, 3];
    }
    let mut chs = Vec::new();
    for c in spec.chars() {
        let idx = match c {
            'r' => Some(0u8),
            'g' => Some(1u8),
            'b' => Some(2u8),
            'a' => Some(3u8),
            _ => None,
        };
        if let Some(i) = idx
            && !chs.contains(&i)
        {
            chs.push(i);
        }
    }
    if chs.is_empty() { vec![0, 1, 2] } else { chs }
}

/// PNG/BMP LSB 卡方（chi-square）统计攻击
fn run_chi_square(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    // 仅支持可完整解码为像素的位图（PNG/BMP）；JPEG 走 DCT 域，像素卡方不适用
    let is_png = raw.starts_with(b"\x89PNG");
    let is_bmp = raw.len() >= 2 && &raw[0..2] == b"BM";
    if !is_png && !is_bmp {
        anyhow::bail!("--chi-square 仅支持 PNG/BMP 位图（JPEG 请使用 --jpeg-stego 做 DCT 域分析）");
    }

    let img = imageio::Image::load(&cli.input)?;
    let channels = parse_chi_channels(&cli.chi_channel);
    let report = chisq::analyze_image(&img, &channels, cli.chi_blocks);

    const CH_NAMES: [&str; 4] = ["R", "G", "B", "A"];
    for cr in &report.channels {
        if !cr.usable {
            println!(
                "{}",
                format!(
                    "chi-square[{}]: 通道恒定或有效配对不足，跳过",
                    CH_NAMES[cr.ch as usize]
                )
                .bright_black()
            );
            continue;
        }
        println!(
            "{}",
            DetectResult::ChiSquareLsb {
                verdict: report.verdict.clone(),
                channel: CH_NAMES[cr.ch as usize].to_string(),
                p_value: cr.p_full.max(cr.p_peak),
                chi2: cr.chi2,
                df: cr.df,
                embed_ratio: cr.embed_ratio,
                score: report.score,
            }
        );
        // 详细模式：打印分块 p 值曲线（每通道至多 10 个点，避免刷屏）
        if cli.verbose > 0 && !cr.curve.is_empty() {
            let step = (cr.curve.len() / 10).max(1);
            let mut line = String::from("  曲线 p(进度): ");
            for (i, pt) in cr.curve.iter().enumerate().step_by(step) {
                line.push_str(&format!("{:.0}%→{:.2}  ", pt.progress * 100.0, pt.p));
                if i >= 9 * step {
                    break;
                }
            }
            println!("{}", line.bright_black());
        }
    }
    Ok(())
}

/// 位平面（bit plane）可视化导出：把各通道指定位渲染为黑白 PNG。
fn run_bitplanes(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    // 仅支持可完整解码为像素的位图（PNG/BMP）；JPEG 走 DCT 域，像素位平面不适用
    let is_png = raw.starts_with(b"\x89PNG");
    let is_bmp = raw.len() >= 2 && &raw[0..2] == b"BM";
    if !is_png && !is_bmp {
        anyhow::bail!("--bitplanes 仅支持 PNG/BMP 位图（JPEG 属 DCT 域，无像素位平面概念）");
    }

    let out_dir = cli
        .bitplane_out
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("--bitplanes 必须配合 --bitplane-out <导出目录> 使用"))?;

    let img = imageio::Image::load(&cli.input)?;
    // 通道复用 --chi-channel 的解析，位用 --bp-bits
    let channels = parse_chi_channels(&cli.chi_channel);
    let bits = bitplane::parse_bits(&cli.bp_bits);
    let stem = cli
        .input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("image");

    let count = bitplane::export_planes(&img, stem, &channels, &bits, out_dir)?;
    println!(
        "{}",
        format!(
            "[i] 已导出 {count} 张位平面 PNG 到 {}（通道 {}，位 {}）",
            out_dir.display(),
            channels.len(),
            bits.len()
        )
        .bright_black()
    );
    println!(
        "{}",
        "[-] 位平面为人工可视化材料，非确定性结论，请结合 LSB 提取与卡方 p 值研判".bright_yellow()
    );
    Ok(())
}

/// PNG 结构完整性审计（CRC/块顺序/IHDR 合法性/IEND 后追加数据）。
fn run_png_audit(cli: &Cli) -> anyhow::Result<()> {
    let raw = std::fs::read(&cli.input)?;
    if !raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        anyhow::bail!("--png-audit 仅支持 PNG 输入（缺少 89 50 4E 47 签名）");
    }

    let report = pngaudit::audit(&raw);
    if report.issues.is_empty() {
        println!(
            "{}",
            format!("[-] 未发现结构异常（共解析 {} 个块）", report.chunk_count).green()
        );
        return Ok(());
    }

    println!(
        "[i] 共解析 {} 个块，发现 {} 个问题：",
        report.chunk_count,
        report.issues.len()
    );
    for issue in &report.issues {
        let chunk = issue
            .chunk
            .map(|c| String::from_utf8_lossy(&c).to_string())
            .unwrap_or_else(|| "文件".to_string());
        let line = format!(
            "  [{}] offset={:<8} {}: {}",
            issue.severity.label(),
            issue.offset,
            chunk,
            issue.message
        );
        match issue.severity {
            pngaudit::Severity::Error => println!("{}", line.bright_red()),
            pngaudit::Severity::Warn => println!("{}", line.yellow()),
            pngaudit::Severity::Info => println!("{}", line.bright_black()),
        }
    }
    println!(
        "{}",
        format!(
            "汇总：错误 {} 警告 {} 信息 {}",
            report.count(pngaudit::Severity::Error),
            report.count(pngaudit::Severity::Warn),
            report.count(pngaudit::Severity::Info)
        )
        .bright_black()
    );
    Ok(())
}

/// 一键 CTF 隐写分析流水线，按实战顺序串联各检查器
fn run_analyze(cli: &Cli) -> anyhow::Result<()> {
    let banner = |s: &str| println!("\n{} {s}", "===".green().bold());
    let raw = std::fs::read(&cli.input)?;

    // 运行期计算总步数：位图（PNG/BMP）含卡方与 PNG 审计共 7 步；JPEG 走 DCT 域共 6 步。
    // 第 4/6/7 步按格式互斥触发，编号始终连续且分母正确，消除历史 [n/5] 与 [6/6] 混用。
    let is_jpeg = raw.starts_with(b"\xFF\xD8\xFF");
    let is_png = raw.starts_with(b"\x89PNG");
    let is_bitmap = is_png || (raw.len() >= 2 && &raw[0..2] == b"BM");
    let total = if is_bitmap { 7u32 } else { 6u32 };

    // 1. 元数据检查（exiftool 类）
    banner(&format!("[1/{total}] 元数据检查 (metadata)"));
    let meta_tags = match imageio::Image::load(&cli.input) {
        Ok(img) => metadata::collect(&img, &cli.input),
        Err(_) => metadata::collect_from_raw(&raw),
    };
    if meta_tags.is_empty() {
        println!("[-] 无元数据标签");
    } else {
        for t in &meta_tags {
            println!("  [{:<14}] {:<12} = {}", t.source, t.key, t.value);
        }
    }

    // 2. 明文特征提取（strings 类，全文件）
    banner(&format!("[2/{total}] 明文字符串 (strings)"));
    let str_hits = strings::scan(
        &raw,
        &strings::StringsConfig {
            min_len: cli.strings_min,
            utf16: true,
        },
    );
    if str_hits.is_empty() {
        println!("[-] 无 >= {} 长度的明文字符串", cli.strings_min);
    } else {
        for h in str_hits.iter().take(50) {
            let line = h.text.replace(['\n', '\r', '\t'], " ");
            println!("  {:>10}  {}", h.offset, line);
        }
        if str_hits.len() > 50 {
            println!("  ...（其余 {} 条省略）", str_hits.len() - 50);
        }
    }

    // 3. 文件分离/雕刻（foremost/binwalk 类）
    banner(&format!("[3/{total}] 文件雕刻 (carve)"));
    let carved = carve::scan(&raw);
    if carved.is_empty() {
        println!("[-] 未发现嵌入/追加文件");
    } else {
        for h in &carved {
            println!(
                "  .{:<5} {:<16} offset={} size={}",
                h.ext, h.kind, h.offset, h.size
            );
        }
    }

    // 4. PNG 宽高 CRC 爆破（仅 PNG）
    banner(&format!("[4/{total}] PNG 宽高 CRC 爆破 (IHDR)"));
    if raw.starts_with(b"\x89PNG") {
        let dims = pngcrack::brute_force_dimensions(&raw, cli.ihdr_max);
        if dims.is_empty() {
            println!("[-] 未发现 CRC 失配或无法爆破");
        } else {
            for g in &dims {
                println!("  候选尺寸 width={} height={}", g.width, g.height);
            }
        }
    } else {
        println!("[-] 非 PNG，跳过");
    }

    // 5. LSB 隐写分析（zsteg 核心，仅位图类可完整解码）
    banner(&format!("[5/{total}] LSB 隐写分析 (zsteg engine)"));
    match imageio::Image::load(&cli.input) {
        Ok(img) => {
            let opts = Options::default();
            let checker = checker::Checker::new(&img, &opts);
            let _ = checker.check();
        }
        Err(e) => println!("[-] 图片无法解码，跳过 LSB 分析：{e}"),
    }

    // 6a. 位图：LSB 卡方统计攻击（仅 PNG/BMP 触发）
    if is_bitmap {
        banner(&format!("[6/{total}] LSB 卡方攻击 (chi-square)"));
        match imageio::Image::load(&cli.input) {
            Ok(img) => {
                let chi = chisq::analyze_image(&img, &[0, 1, 2, 3], cli.chi_blocks);
                const CH_NAMES: [&str; 4] = ["R", "G", "B", "A"];
                for cr in &chi.channels {
                    if !cr.usable {
                        println!(
                            "{}",
                            format!(
                                "chi-square[{}]: 通道恒定或有效配对不足，跳过",
                                CH_NAMES[cr.ch as usize]
                            )
                            .bright_black()
                        );
                        continue;
                    }
                    println!(
                        "{}",
                        DetectResult::ChiSquareLsb {
                            verdict: chi.verdict.clone(),
                            channel: CH_NAMES[cr.ch as usize].to_string(),
                            p_value: cr.p_full.max(cr.p_peak),
                            chi2: cr.chi2,
                            df: cr.df,
                            embed_ratio: cr.embed_ratio,
                            score: chi.score,
                        }
                    );
                }
            }
            Err(e) => println!("[-] 图片无法解码，跳过卡方攻击：{e}"),
        }
    }

    // 7. PNG 结构完整性审计（仅 PNG 触发；BMP 无 PNG 块结构，跳过）
    if is_bitmap {
        banner(&format!("[7/{total}] PNG 结构完整性审计 (png-audit)"));
        if is_png {
            let audit = pngaudit::audit(&raw);
            if audit.issues.is_empty() {
                println!(
                    "{}",
                    format!("[-] 未发现结构异常（共解析 {} 个块）", audit.chunk_count).green()
                );
            } else {
                for issue in &audit.issues {
                    let chunk = issue
                        .chunk
                        .map(|c| String::from_utf8_lossy(&c).to_string())
                        .unwrap_or_else(|| "文件".to_string());
                    let line = format!(
                        "  [{}] offset={:<8} {}: {}",
                        issue.severity.label(),
                        issue.offset,
                        chunk,
                        issue.message
                    );
                    match issue.severity {
                        pngaudit::Severity::Error => println!("{}", line.bright_red()),
                        pngaudit::Severity::Warn => println!("{}", line.yellow()),
                        pngaudit::Severity::Info => println!("{}", line.bright_black()),
                    }
                }
            }
        } else {
            println!("[-] 非 PNG，跳过");
        }
    }

    // 6b. JPEG DCT 域检测（JSteg 提取 + F5/steghide 盲检测），仅 JPEG 触发
    if is_jpeg {
        banner(&format!(
            "[6/{total}] JPEG DCT 域检测 (jsteg + F5/steghide 盲检测)"
        ));
        match jsteg::extract(&raw) {
            Ok(payload) if payload.usable_coeffs > 0 => {
                let preview_source = jsteg::parse_length_prefixed(&payload.bytes)
                    .unwrap_or_else(|| payload.bytes.clone());
                let preview = jsteg::printable_preview(&preview_source, 200);
                println!(
                    "{}",
                    DetectResult::Jsteg {
                        usable_coeffs: payload.usable_coeffs,
                        byte_len: payload.bytes.len(),
                        preview,
                    }
                );
            }
            Ok(_) => println!("[-] 未找到可承载 JSteg 比特的交流系数"),
            Err(e) => println!("[-] JSteg 分析失败：{e}"),
        }

        // F5/steghide 启发式盲检测（统计评分，非确定性）
        match jpegsteg::analyze(&raw) {
            Ok(report) => println!(
                "{}",
                DetectResult::JpegDctStego {
                    verdict: report.verdict.as_cn().to_string(),
                    guess: report.guess.as_label().to_string(),
                    score: report.score,
                    zero_ratio: report.zero_ratio,
                    calib_zero_ratio: report.calib_zero_ratio,
                    histogram_divergence: report.histogram_divergence,
                    cooccurrence_divergence: report.cooccurrence_divergence,
                    calibrated: report.calibrated,
                }
            ),
            Err(e) => println!("[-] F5/steghide 盲检测失败：{e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    fn temp_path(name: &str) -> PathBuf {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "misc_killer_steghide_{}_{}_{name}",
            std::process::id(),
            id
        ))
    }

    #[test]
    fn embedded_filename_rejects_paths() {
        for name in [
            "", ".", "..", "../x", "..\\x", "/tmp/x", "C:\\x", "C:x", "a/b", "a\\b",
        ] {
            assert!(safe_embedded_filename(name).is_err(), "accepted {name:?}");
        }
        assert_eq!(safe_embedded_filename("secret.txt").unwrap(), "secret.txt");
    }

    #[test]
    fn atomic_output_replaces_existing_file() {
        let path = temp_path("atomic.txt");
        write_output_atomic(&path, b"old").unwrap();
        write_output_atomic(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn atomic_temp_name_is_independent_of_output_name() {
        let parent = Path::new("output-dir");
        let temp = output_temp_path(parent, 123, 4, 0xabcd);
        assert_eq!(temp.parent(), Some(parent));
        assert_eq!(
            temp.file_name().unwrap().to_string_lossy(),
            ".steghide-123.4.abcd.tmp"
        );
    }

    #[test]
    fn atomic_output_attempt_reports_temp_collision_without_overwrite() {
        let dir = temp_path("attempt-collision");
        std::fs::create_dir(&dir).unwrap();
        let output = dir.join("payload.bin");
        let temp = dir.join(".steghide-attempt-collision.tmp");
        std::fs::write(&temp, b"keep-temp").unwrap();

        let written = write_output_atomic_attempt(&output, b"new", &temp).unwrap();

        assert!(!written);
        assert_eq!(std::fs::read(&temp).unwrap(), b"keep-temp");
        assert!(!output.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn atomic_output_retries_after_temp_collision() {
        let dir = temp_path("retry-collision");
        std::fs::create_dir(&dir).unwrap();
        let output = dir.join("payload.bin");
        let stale = dir.join(".steghide-stale.tmp");
        let fresh = dir.join(".steghide-fresh.tmp");
        std::fs::write(&stale, b"keep-temp").unwrap();

        write_output_atomic_with_candidates(&output, b"new", &[stale.clone(), fresh.clone()])
            .unwrap();

        assert_eq!(std::fs::read(&output).unwrap(), b"new");
        assert_eq!(std::fs::read(&stale).unwrap(), b"keep-temp");
        assert!(!fresh.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn crc_failure_preserves_existing_output() {
        let path = temp_path("crc.txt");
        std::fs::write(&path, b"keep-me").unwrap();
        let extracted = steghidecrack::SteghideExtract {
            data: b"corrupted".to_vec(),
            filename: "payload.txt".to_string(),
            has_checksum: true,
            checksum_ok: false,
            compressed: false,
            encrypted: false,
        };
        assert!(steghide_output_path(&extracted, Some(path.clone())).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"keep-me");
    }

    #[test]
    fn embedded_filename_rejects_reserved_and_control_names() {
        for name in [
            "CON",
            "CONIN$",
            "CONOUT$",
            "nul.txt",
            "COM1.log",
            "COM¹",
            "LPT9",
            "LPT³.log",
            "NUL .txt",
            "CON .txt",
            "COM¹ .txt",
            "CONIN$ .txt",
            "bad<name.txt",
            "bad>name.txt",
            "bad\"name.txt",
            "bad|name.txt",
            "bad?name.txt",
            "bad*name.txt",
            "bad\nname",
            "bad.name ",
        ] {
            assert!(safe_embedded_filename(name).is_err(), "accepted {name:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_replaces_symlink_without_touching_target() {
        use std::os::unix::fs::symlink;
        let dir = temp_path("symlink-rewrite");
        std::fs::create_dir_all(&dir).unwrap();
        let output = dir.join("known.txt");
        let target = dir.join("keep.txt");
        std::fs::write(&target, b"do not overwrite").unwrap();
        symlink(&target, &output).unwrap();

        write_output_atomic(&output, b"KNOWN_PLAINTEXT").unwrap();

        // 链接目标内容必须原样保留
        assert_eq!(std::fs::read(&target).unwrap(), b"do not overwrite");
        // 输出路径不再是符号链接，且内容为新数据
        assert!(
            !std::fs::symlink_metadata(&output)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read(&output).unwrap(), b"KNOWN_PLAINTEXT");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
