//! Build script for the NetPulse native library.
//!
//! It drives the same CMake project that a developer can build by hand, then
//! emits the link directives Cargo needs. The compiler lookup order is:
//!
//! 1. `CXX` environment variable (absolute path or a name found in `PATH`).
//! 2. `clang++`, `clang`, `g++`, `c++` from `PATH`.
//! 3. Windows only: the LLVM-MinGW `clang-*.exe` driver from a WinGet install.
//!
//! Nothing is silently skipped: when no C++20 compiler is found the build stops
//! with an explanation, because the application cannot report real interface
//! data without the native layer.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo"));
    let workspace = manifest
        .parent()
        .and_then(Path::parent)
        .expect("crates/netpulse-native must live inside the workspace")
        .to_path_buf();
    let native_source = workspace.join("native").join("cpp");

    println!("cargo:rerun-if-changed={}", native_source.display());
    println!("cargo:rerun-if-changed=build.rs");
    for variable in ["CXX", "CXXFLAGS", "CMAKE", "NETPULSE_CMAKE_BUILD_TYPE"] {
        println!("cargo:rerun-if-env-changed={variable}");
    }

    if !native_source.join("CMakeLists.txt").is_file() {
        panic!(
            "native sources are missing: {} not found",
            native_source.join("CMakeLists.txt").display()
        );
    }

    let compiler = find_cxx(&native_source);
    let compiler_dir = compiler.parent().map(Path::to_path_buf);

    let cmake = env::var("CMAKE").unwrap_or_else(|_| "cmake".to_string());
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let build_dir = out_dir.join("native-cmake");
    fs::create_dir_all(&build_dir).expect("failed to create the CMake build directory");

    let build_type =
        env::var("NETPULSE_CMAKE_BUILD_TYPE").unwrap_or_else(|_| "Release".to_string());
    let generator = if command_works("ninja", &["--version"]) {
        Some("Ninja")
    } else {
        None
    };

    let mut configure = Command::new(&cmake);
    configure
        .arg("-S")
        .arg(&native_source)
        .arg("-B")
        .arg(&build_dir)
        .arg(format!("-DCMAKE_BUILD_TYPE={build_type}"))
        .arg(format!("-DCMAKE_CXX_COMPILER={}", compiler.display()))
        .arg("-DNETPULSE_BUILD_NATIVE_TESTS=OFF");
    if let Some(generator) = generator {
        configure.arg("-G").arg(generator);
    } else if cfg!(windows) {
        panic!(
            "ninja was not found in PATH. Install Ninja (https://ninja-build.org) or set CMAKE to a \
             CMake wrapper that selects a working generator."
        );
    }
    if let Some(dir) = &compiler_dir {
        let mut path = env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![dir.clone()];
        paths.extend(env::split_paths(&path));
        path = env::join_paths(paths).expect("failed to extend PATH for the C++ compiler");
        configure.env("PATH", path);
    }
    if let Ok(flags) = env::var("CXXFLAGS") {
        configure.arg(format!("-DCMAKE_CXX_FLAGS={flags}"));
    }

    run(&mut configure, "configure the native library");

    let mut build = Command::new(&cmake);
    build
        .arg("--build")
        .arg(&build_dir)
        .arg("--config")
        .arg(&build_type)
        .arg("--parallel");
    if let Some(dir) = &compiler_dir {
        let path = env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![dir.clone()];
        paths.extend(env::split_paths(&path));
        build.env(
            "PATH",
            env::join_paths(paths).expect("failed to extend PATH"),
        );
    }
    run(&mut build, "build the native library");

    let library = find_library(&build_dir).unwrap_or_else(|| {
        panic!(
            "the native library was built but libnetpulse_native could not be found under {}",
            build_dir.display()
        )
    });
    println!(
        "cargo:rustc-link-search=native={}",
        library
            .parent()
            .expect("library has a parent directory")
            .display()
    );
    println!("cargo:rustc-link-lib=static=netpulse_native");

    if cfg!(windows) {
        // GetAdaptersAddresses, GetIfEntry2, GetIpForwardTable2 and the ICMP
        // helpers live in these system libraries.
        println!("cargo:rustc-link-lib=iphlpapi");
        println!("cargo:rustc-link-lib=ws2_32");
    }
}

fn run(command: &mut Command, what: &str) {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("failed to {what}: could not start the process: {error}"));
    if !output.status.success() {
        panic!(
            "failed to {what}\ncommand: {:?}\nstdout:\n{}\nstderr:\n{}",
            command,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn command_works(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn find_cxx(native_source: &Path) -> PathBuf {
    if let Ok(value) = env::var("CXX") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            if candidate.is_file() {
                return candidate;
            }
            if let Some(found) = find_in_path(trimmed) {
                return found;
            }
            panic!("CXX is set to `{trimmed}` but no such compiler was found");
        }
    }

    let candidates: &[&str] = if cfg!(windows) {
        &[
            "clang++.exe",
            "clang.exe",
            "g++.exe",
            "c++.exe",
            "clang++",
            "clang",
            "g++",
            "c++",
        ]
    } else {
        &["clang++", "g++", "c++", "clang"]
    };
    for candidate in candidates {
        if let Some(found) = find_in_path(candidate) {
            return found;
        }
    }

    if cfg!(windows) {
        if let Some(found) = windows_llvm_mingw() {
            return found;
        }
    }

    panic!(
        "no C++20 compiler was found for the NetPulse native library.\n\
         Install Clang or GCC and make sure it is in PATH, or set CXX to the full path of the compiler.\n\
         The native sources are in {}.\n\
         Windows: `winget install MartinStorsjo.LLVM-MinGW` provides a complete toolchain.",
        native_source.display()
    );
}

fn find_in_path(program: &str) -> Option<PathBuf> {
    if let Some(path) = env::var_os("PATH") {
        for directory in env::split_paths(&path) {
            let candidate = directory.join(program);
            if candidate.is_file() {
                return Some(candidate);
            }
            #[cfg(windows)]
            {
                let with_exe = directory.join(format!("{program}.exe"));
                if with_exe.is_file() {
                    return Some(with_exe);
                }
            }
        }
    }
    let direct = PathBuf::from(program);
    direct.is_file().then_some(direct)
}

/// Looks for the MinGW flavour of Clang that `winget install MartinStorsjo.LLVM-MinGW`
/// installs. The package ships a single `clang-<major>.exe` driver, so the
/// directory is scanned instead of looking for one fixed file name.
#[cfg(windows)]
fn windows_llvm_mingw() -> Option<PathBuf> {
    let local = PathBuf::from(env::var_os("LOCALAPPDATA")?);
    let packages = local.join("Microsoft").join("WinGet").join("Packages");
    let entries = fs::read_dir(packages).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.to_lowercase().contains("llvm-mingw") {
            continue;
        }
        for inner in fs::read_dir(entry.path()).ok()?.flatten() {
            if !inner
                .file_name()
                .to_string_lossy()
                .to_lowercase()
                .starts_with("llvm-mingw")
            {
                continue;
            }
            let bin = inner.path().join("bin");
            let files = match fs::read_dir(&bin) {
                Ok(files) => files,
                Err(_) => continue,
            };
            for file in files.flatten() {
                let file_name = file.file_name();
                let file_name = file_name.to_string_lossy();
                let lower = file_name.to_lowercase();
                let looks_like_driver = lower == "clang++.exe"
                    || lower == "clang.exe"
                    || (lower.starts_with("clang-")
                        && lower.ends_with(".exe")
                        && !lower.contains("format"));
                if looks_like_driver && file.path().is_file() {
                    return Some(file.path());
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn windows_llvm_mingw() -> Option<PathBuf> {
    None
}

/// Finds the static library produced by CMake. Single-config generators put it
/// in the build root, multi-config generators add a configuration directory.
fn find_library(build_dir: &Path) -> Option<PathBuf> {
    let mut stack = vec![build_dir.to_path_buf()];
    let mut depth = 0;
    while let Some(directory) = stack.pop() {
        if depth > 6 {
            break;
        }
        depth += 1;
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name == "libnetpulse_native.a" || name == "netpulse_native.lib" {
                return Some(path);
            }
        }
    }
    None
}
