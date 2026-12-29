use std::io;
use std::path::Path;
use std::process::Command;

/// Add rpath so the binary finds libwebgpu_dawn next to it at runtime.
fn main() -> io::Result<()> {
    let target = std::env::var("TARGET").unwrap_or_default();

    if target.contains("apple-darwin") {
        println!("cargo:rustc-link-arg=-Wl,-rpath,@executable_path");
        link_apple_compiler_runtime()?;
    } else if target.contains("unknown-linux") {
        println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN");
    }
    Ok(())
}

fn link_apple_compiler_runtime() -> io::Result<()> {
    // ONNX Runtime's static CoreML code needs __isPlatformVersionAtLeast even
    // when Rust's LTO discards its own copy of that symbol.
    let output = Command::new("clang").arg("--print-resource-dir").output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "clang --print-resource-dir failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let resource_dir = std::str::from_utf8(&output.stdout).map_err(io::Error::other)?;
    let runtime = Path::new(resource_dir.trim()).join("lib/darwin/libclang_rt.osx.a");
    println!("cargo:rustc-link-arg={}", runtime.display());
    Ok(())
}
