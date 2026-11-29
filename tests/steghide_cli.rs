use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "misc_killer_steghide_cli_{}_{id}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn sample(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("samples")
        .join(name)
}

fn run(dir: &TestDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_misc_killer_picsteg_rs"))
        .current_dir(dir.path())
        .args(args)
        .output()
        .unwrap()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "exit={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn extracts_all_encryption_and_compression_combinations() {
    let cases = [
        (
            "steghide_enc_zlib.jpg",
            "secret99",
            b"KNOWN_PLAINTEXT_1234567890_END".as_slice(),
        ),
        (
            "steghide_enc_uncompressed.jpg",
            "plain123",
            b"ENCRYPTED_UNCOMPRESSED_PAYLOAD_END".as_slice(),
        ),
        (
            "steghide_plain_zlib.jpg",
            "pw",
            b"ZLIB_TEST_PAYLOAD_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_END".as_slice(),
        ),
        (
            "steghide_plain_zlib_small.jpg",
            "pw123",
            b"HELLO".as_slice(),
        ),
        ("steghide_plain.jpg", "pw123", b"HELLO".as_slice()),
    ];
    for (name, password, expected) in cases {
        let dir = TestDir::new();
        let image = fixture(name);
        let output_path = dir.path().join("payload.bin");
        let output = run(
            &dir,
            &[
                "--steghide-extract",
                "--steghide-password",
                password,
                image.to_str().unwrap(),
                "--crack-out",
                output_path.to_str().unwrap(),
            ],
        );
        assert_success(&output);
        assert_eq!(fs::read(output_path).unwrap(), expected, "{name}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("CRC32=通过"),
            "{name}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn extracted_smooth_sample_matches_stegseek_golden_output() {
    let dir = TestDir::new();
    let output = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "ctf123",
            sample("steghide_smooth.jpg").to_str().unwrap(),
            "--crack-out",
            "payload.bin",
        ],
    );
    assert_success(&output);
    assert_eq!(
        fs::read(dir.path().join("payload.bin")).unwrap(),
        fs::read(fixture("steghide_msg250.txt")).unwrap()
    );
}

#[test]
fn writes_safe_embedded_filename_by_default() {
    let dir = TestDir::new();
    let output = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            fixture("steghide_enc_zlib.jpg").to_str().unwrap(),
        ],
    );
    assert_success(&output);
    assert_eq!(
        fs::read(dir.path().join("known.txt")).unwrap(),
        b"KNOWN_PLAINTEXT_1234567890_END"
    );
}

#[test]
fn refuses_to_overwrite_input_with_default_embedded_filename() {
    let dir = TestDir::new();
    let input = dir.path().join("known.txt");
    let original = fs::read(fixture("steghide_enc_zlib.jpg")).unwrap();
    fs::write(&input, &original).unwrap();
    let output = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            input.to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("输出路径与输入文件相同"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(input).unwrap(), original);
}

#[test]
fn refuses_relative_input_aliasing_default_embedded_filename() {
    // 回归：输入用相对路径（进程 CWD 即测试目录），默认输出名与输入同名时，
    // 规范化后必须识别为同一文件并拒绝，而不能因相对/绝对基准不同而漏判。
    let dir = TestDir::new();
    let input = dir.path().join("known.txt");
    let original = fs::read(fixture("steghide_enc_zlib.jpg")).unwrap();
    fs::write(&input, &original).unwrap();
    let output = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            // 相对路径：依赖 run() 已把 current_dir 设为测试目录
            "known.txt",
        ],
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("输出路径与输入文件相同"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(input).unwrap(), original);
}

#[test]
fn refuses_explicit_output_aliasing_input() {
    let dir = TestDir::new();
    let input = dir.path().join("carrier.jpg");
    let original = fs::read(fixture("steghide_enc_zlib.jpg")).unwrap();
    fs::write(&input, &original).unwrap();
    let output = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            input.to_str().unwrap(),
            "--crack-out",
            input.to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("输出路径与输入文件相同"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(input).unwrap(), original);
}

#[test]
fn refuses_output_hard_link_to_input() {
    let dir = TestDir::new();
    let input = dir.path().join("carrier.jpg");
    let output = dir.path().join("known.txt");
    let original = fs::read(fixture("steghide_enc_zlib.jpg")).unwrap();
    fs::write(&input, &original).unwrap();
    fs::hard_link(&input, &output).unwrap();
    let result = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            input.to_str().unwrap(),
        ],
    );
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("输出路径与输入文件相同"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(input).unwrap(), original);
    assert_eq!(fs::read(output).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn refuses_output_symlink_to_input() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new();
    let input = dir.path().join("carrier.jpg");
    let output = dir.path().join("known.txt");
    let original = fs::read(fixture("steghide_enc_zlib.jpg")).unwrap();
    fs::write(&input, &original).unwrap();
    symlink(&input, &output).unwrap();
    let result = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            input.to_str().unwrap(),
        ],
    );
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("输出路径与输入文件相同"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(input).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn refuses_input_symlink_when_default_output_aliases_target() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new();
    let target = dir.path().join("known.txt");
    let input = dir.path().join("carrier.jpg");
    let original = fs::read(fixture("steghide_enc_zlib.jpg")).unwrap();
    fs::write(&target, &original).unwrap();
    symlink(&target, &input).unwrap();
    let result = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            input.to_str().unwrap(),
        ],
    );
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("输出路径与输入文件相同"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(target).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn refuses_parent_directory_symlink_alias() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new();
    let real = dir.path().join("real");
    let alias = dir.path().join("alias");
    fs::create_dir(&real).unwrap();
    symlink(&real, &alias).unwrap();
    let input = real.join("known.txt");
    let original = fs::read(fixture("steghide_enc_zlib.jpg")).unwrap();
    fs::write(&input, &original).unwrap();
    let result = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            input.to_str().unwrap(),
            "--crack-out",
            alias.join("known.txt").to_str().unwrap(),
        ],
    );
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("输出路径与输入文件相同"),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(input).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn replaces_non_input_output_symlink_without_overwriting_target() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new();
    let output = dir.path().join("known.txt");
    let target = dir.path().join("keep.txt");
    fs::write(&target, b"do not overwrite").unwrap();
    symlink(&target, &output).unwrap();
    let result = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            fixture("steghide_enc_zlib.jpg").to_str().unwrap(),
        ],
    );
    assert_success(&result);
    assert_eq!(fs::read(&target).unwrap(), b"do not overwrite");
    assert!(
        !fs::symlink_metadata(&output)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(output).unwrap(), b"KNOWN_PLAINTEXT_1234567890_END");
}

#[test]
fn wrong_password_preserves_existing_output() {
    let dir = TestDir::new();
    let output_path = dir.path().join("payload.bin");
    fs::write(&output_path, b"keep-me").unwrap();
    let output = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "wrong",
            fixture("steghide_enc_zlib.jpg").to_str().unwrap(),
            "--crack-out",
            output_path.to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
    assert_eq!(fs::read(output_path).unwrap(), b"keep-me");
}

#[test]
fn crc_failure_preserves_existing_output_and_leaves_no_temp_file() {
    let dir = TestDir::new();
    let output_path = dir.path().join("payload.bin");
    fs::write(&output_path, b"keep-me").unwrap();
    let output = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "pw123",
            fixture("steghide_crc_bad.jpg").to_str().unwrap(),
            "--crack-out",
            output_path.to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("steghide 提取成功"), "{stdout}");
    assert!(!stdout.contains("已写出嵌入文件"), "{stdout}");
    assert!(stderr.contains("CRC32 校验未通过"), "{stderr}");
    assert_eq!(fs::read(output_path).unwrap(), b"keep-me");
    assert!(
        fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .all(|entry| !entry
                .file_name()
                .to_string_lossy()
                .starts_with(".steghide-")),
        "CRC failure left a temporary file behind"
    );
}

#[test]
fn rejects_embedded_path_traversal_before_writing() {
    let dir = TestDir::new();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_misc_killer_picsteg_rs"))
        .current_dir(&work)
        .args([
            "--steghide-extract",
            "--steghide-password",
            "pw123",
            fixture("steghide_path_traversal.jpg").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("嵌入文件名不安全"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!dir.path().join("sec.txt").exists());
    assert!(!work.join("sec.txt").exists());
}

#[test]
fn rejects_non_jpeg_truncated_jpeg_and_missing_password() {
    let dir = TestDir::new();
    let image = fs::read(fixture("steghide_enc_zlib.jpg")).unwrap();
    let truncated = dir.path().join("truncated.jpg");
    fs::write(&truncated, &image[..image.len() / 2]).unwrap();
    for args in [
        vec![
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            sample("flower.png").to_str().unwrap(),
        ],
        vec![
            "--steghide-extract",
            "--steghide-password",
            "secret99",
            truncated.to_str().unwrap(),
        ],
        vec![
            "--steghide-extract",
            fixture("steghide_enc_zlib.jpg").to_str().unwrap(),
        ],
    ] {
        let output = run(&dir, &args);
        assert!(!output.status.success(), "unexpected success: {args:?}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
    }
}

#[test]
fn cracks_real_sample_with_wordlist() {
    let dir = TestDir::new();
    let wordlist = dir.path().join("words.txt");
    fs::write(&wordlist, "wrong1\nwrong2\ncandidate000055\nctf123\n").unwrap();
    let output = run(
        &dir,
        &[
            "--steghide-crack",
            "--wordlist",
            wordlist.to_str().unwrap(),
            sample("steghide_smooth.jpg").to_str().unwrap(),
        ],
    );
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("password=\"ctf123\""), "{stdout}");
}

#[test]
fn unencrypted_crack_reports_seed_equivalent_candidate() {
    let dir = TestDir::new();
    let wordlist = dir.path().join("words.txt");
    fs::write(&wordlist, "seed-equivalent-090127\n").unwrap();
    let output = run(
        &dir,
        &[
            "--steghide-crack",
            "--wordlist",
            wordlist.to_str().unwrap(),
            fixture("steghide_seed_collision.jpg").to_str().unwrap(),
        ],
    );
    assert_success(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("password=\"seed-equivalent-090127\""),
        "{stdout}"
    );
    assert!(
        stdout.contains("未加密载体仅能确认 seed 等价候选"),
        "{stdout}"
    );
    assert!(stdout.contains("无法证明字典中的原始口令唯一"), "{stdout}");
}

#[test]
fn cracks_checksum_absent_unencrypted_carrier() {
    let dir = TestDir::new();
    let wordlist = dir.path().join("words.txt");
    fs::write(&wordlist, "wrong\nseed-equivalent-081561\n").unwrap();
    let crack = run(
        &dir,
        &[
            "--steghide-crack",
            "--wordlist",
            wordlist.to_str().unwrap(),
            fixture("steghide_seed_collision_nocrc.jpg")
                .to_str()
                .unwrap(),
        ],
    );
    assert_success(&crack);
    let stdout = String::from_utf8_lossy(&crack.stdout);
    assert!(
        stdout.contains("password=\"seed-equivalent-081561\""),
        "{stdout}"
    );
    assert!(stdout.contains("仅通过结构解析复核"), "{stdout}");
    assert!(stdout.contains("无法证明 seed 等价性"), "{stdout}");
    assert!(stdout.contains("无法证明字典中的原始口令唯一"), "{stdout}");
    assert!(
        !stdout.contains("未加密载体仅能确认 seed 等价候选"),
        "{stdout}"
    );

    let extract = run(
        &dir,
        &[
            "--steghide-extract",
            "--steghide-password",
            "seed-equivalent-081561",
            fixture("steghide_seed_collision_nocrc.jpg")
                .to_str()
                .unwrap(),
            "--crack-out",
            "payload.bin",
        ],
    );
    assert_success(&extract);
    assert!(
        String::from_utf8_lossy(&extract.stdout).contains("CRC32=未提供"),
        "{}",
        String::from_utf8_lossy(&extract.stdout)
    );
    assert_eq!(
        fs::read(dir.path().join("payload.bin")).unwrap(),
        b"SEED_EQUIVALENT_PLAINTEXT_FOR_STEGHIDE_REGRESSION\n"
    );
}

#[test]
fn crack_rejects_crc_failure_candidate() {
    let dir = TestDir::new();
    let wordlist = dir.path().join("words.txt");
    fs::write(&wordlist, "pw123\n").unwrap();
    let output = run(
        &dir,
        &[
            "--steghide-crack",
            "--wordlist",
            wordlist.to_str().unwrap(),
            fixture("steghide_crc_bad.jpg").to_str().unwrap(),
        ],
    );
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("steghide 候选口令"), "{stdout}");
    assert!(!stdout.contains("候选通过完整提取复核"), "{stdout}");
    assert!(!stdout.contains("候选通过 CRC 完整提取复核"), "{stdout}");
    assert!(
        stderr.contains("字典耗尽，未找到可用 steghide 口令候选"),
        "{stderr}"
    );
}
