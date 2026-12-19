use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn find_rc_exe() -> PathBuf {
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    let sdk_bin = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(&sdk_bin) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("rc.exe"))
            .filter(|p| p.is_file())
            .collect();
        versions.sort();
        if let Some(latest) = versions.pop() {
            return latest;
        }
    }
    PathBuf::from("rc.exe")
}

fn find_win_kits_includes() -> Vec<PathBuf> {
    let sdk_inc = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\Include");
    if let Ok(entries) = fs::read_dir(&sdk_inc) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("um"))
            .filter(|p| p.is_dir())
            .collect();
        versions.sort();
        if let Some(um) = versions.pop()
            && let Some(ver_dir) = um.parent()
        {
            return vec![um.clone(), ver_dir.join("shared")];
        }
    }
    Vec::new()
}

fn main() {
    println!("cargo:rerun-if-changed=assets/doom.ico");
    println!("cargo:rerun-if-changed=assets/doom.rc");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
        && env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
    {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
        let res_path = out_dir.join("doom.res");
        let rc_bin = find_rc_exe();
        let mut cmd = Command::new(&rc_bin);
        cmd.arg("/nologo");
        for inc in find_win_kits_includes() {
            cmd.arg("/I").arg(inc);
        }
        let status = cmd
            .arg("/fo")
            .arg(&res_path)
            .arg("assets/doom.rc")
            .status();

        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bin=doom={}", res_path.display());
            }
            Ok(s) => {
                println!(
                    "cargo:warning=rc.exe ({}) exited with status {s}; continuing without embedded .ico",
                    rc_bin.display()
                );
            }
            Err(err) => {
                println!(
                    "cargo:warning=failed to run rc.exe ({}): {err}; continuing without embedded .ico",
                    rc_bin.display()
                );
            }
        }
    }
}
