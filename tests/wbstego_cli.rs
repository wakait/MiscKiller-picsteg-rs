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
