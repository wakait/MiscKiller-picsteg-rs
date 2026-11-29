//! wbStego4 提取 CLI 集成测试：覆盖无加密帧、四种块加密算法与口令错误路径。
//!
//! 样本来自官方 wbStego4.3open 生成（samples/wbstego），密码见文件名
//! （如 `wbsteg_blowfish_pass_1.bmp` 的密码为 `1`）。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn sample(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("samples/wbstego")
        .join(name)
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_misc_killer_picsteg_rs"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn decrypts_all_four_block_ciphers() {
    // 四种算法样本均由官方 wbStego4.3open 生成，密码均为 "1"，
    // 明文为 "txt" 扩展名标记 + "SuperSecretMessage\n"
    for name in [
        "wbsteg_blowfish_pass_1.bmp",
        "wbsteg_twofish_pass_1.bmp",
        "wbsteg_cast128_pass_1.bmp",
        "wbsteg_rijndael_pass_1.bmp",
    ] {
        let path = sample(name);
        let output = run(&[
            "--wbstego-extract",
            "--wbstego-password",
            "1",
            path.to_str().unwrap(),
        ]);
        assert!(
            output.status.success(),
            "{name} 应解密成功\nexit={:?}\nstdout={}\nstderr={}",
            output.status.code(),
            stdout(&output),
            stderr(&output)
        );
        let out = stdout(&output);
        assert!(out.contains("SuperSecretMessage"), "{name}: {out}");
        assert!(
            out.contains("\"txt\""),
            "{name} 应显示解密后的扩展名标记: {out}"
        );
    }
}

#[test]
fn encrypted_frame_without_password_hints_option() {
    let path = sample("wbsteg_blowfish_pass_1.bmp");
    let output = run(&["--wbstego-extract", path.to_str().unwrap()]);
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("加密"), "{err}");
    assert!(err.contains("--wbstego-password"), "{err}");
}

#[test]
fn wrong_password_is_not_silently_accepted() {
    // wbStego 4.x 加密帧没有校验和/认证码，错误口令可能凭 3 字节扩展名标记偶然通过。
    // 工具的真实承诺是“不静默成功”：要么硬性拒绝（Exit 1），要么输出明确的可疑告警。
    let path = sample("wbsteg_rijndael_pass_1.bmp");
    let output = run(&[
        "--wbstego-extract",
        "--wbstego-password",
        "definitely-wrong",
        path.to_str().unwrap(),
    ]);
    if output.status.success() {
        let out = stdout(&output);
        assert!(
            out.contains("口令可能错误"),
            "错误口令未被拒绝时必须告警：{out}"
        );
    } else {
        let err = stderr(&output);
        assert!(
            err.contains("口令可能错误") || err.contains("扩展名标记"),
            "{err}"
        );
    }
}

#[test]
fn plaintext_frame_still_works() {
    let path = sample("wbsteg_noenc.bmp");
    let output = run(&["--wbstego-extract", path.to_str().unwrap()]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("SuperSecretMessage"));
}

#[test]
fn writes_decrypted_payload_to_file() {
    let dir = std::env::temp_dir().join(format!("misc_killer_wbstego_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let out_path = dir.join("payload.bin");
    let path = sample("wbsteg_cast128_pass_1.bmp");
    let output = run(&[
        "--wbstego-extract",
        "--wbstego-password",
        "1",
        path.to_str().unwrap(),
        "--wbstego-out",
        out_path.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    // 载荷已剥离 3 字节扩展名标记，只剩正文
    assert_eq!(fs::read(&out_path).unwrap(), b"SuperSecretMessage\n");
    let _ = fs::remove_dir_all(&dir);
}

/// 在临时目录写入字典文件，返回路径。
fn write_wordlist(name: &str, lines: &[&str]) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("misc_killer_wbwl_{}_{}", std::process::id(), name));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wordlist.txt");
    fs::write(&path, lines.join("\n")).unwrap();
    path
}

#[test]
fn cracks_all_four_ciphers_with_wordlist() {
    // 字典前 4 项为干扰口令，正确口令 "1" 位于第 5 行
    for (name, _algo) in [
        ("wbsteg_blowfish_pass_1.bmp", 1u8),
        ("wbsteg_twofish_pass_1.bmp", 2),
        ("wbsteg_cast128_pass_1.bmp", 3),
        ("wbsteg_rijndael_pass_1.bmp", 4),
    ] {
        let wordlist = write_wordlist(name, &["123456", "password", "letmein", "abc", "1"]);
        let path = sample(name);
        let output = run(&[
            "--wbstego-crack",
            "--wordlist",
            wordlist.to_str().unwrap(),
            path.to_str().unwrap(),
        ]);
        assert!(output.status.success(), "{name}: {}", stderr(&output));
        let out = stdout(&output);
        assert!(out.contains("password=\"1\""), "{name} 应命中口令 1: {out}");
        assert!(out.contains("共尝试 5 个候选"), "{name}: {out}");
        let _ = fs::remove_dir_all(wordlist.parent().unwrap());
    }
}

#[test]
fn crack_reports_miss_and_rejects_plaintext_frames() {
    let wordlist = write_wordlist("miss", &["aaa", "bbb"]);
    // 字典不含正确口令：正常退出且报告未命中
    let output = run(&[
        "--wbstego-crack",
        "--wordlist",
        wordlist.to_str().unwrap(),
        sample("wbsteg_rijndael_pass_1.bmp").to_str().unwrap(),
    ]);
    assert!(output.status.success());
    assert!(stdout(&output).contains("未命中"), "{}", stdout(&output));

    // 无加密帧：明确提示无需爆破
    let output = run(&[
        "--wbstego-crack",
        "--wordlist",
        wordlist.to_str().unwrap(),
        sample("wbsteg_noenc.bmp").to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("未加密"), "{}", stderr(&output));
    let _ = fs::remove_dir_all(wordlist.parent().unwrap());
}

#[test]
fn crack_writes_body_to_file() {
    let wordlist = write_wordlist("write", &["1"]);
    let dir = std::env::temp_dir().join(format!("misc_killer_wbcrack_{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let out_path = dir.join("body.bin");
    let output = run(&[
        "--wbstego-crack",
        "--wordlist",
        wordlist.to_str().unwrap(),
        sample("wbsteg_blowfish_pass_1.bmp").to_str().unwrap(),
        "--wbstego-out",
        out_path.to_str().unwrap(),
    ]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(fs::read(&out_path).unwrap(), b"SuperSecretMessage\n");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(wordlist.parent().unwrap());
}
