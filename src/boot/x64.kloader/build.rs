fn build_bootup_bsp(out_dir: &str) {
    use std::process::Command;

    println!("cargo:rerun-if-changed=src/bootup_bsp.s");

    let status = Command::new("as")
        .arg("-o")
        .arg(format!("{out_dir}/bsp.o"))
        .arg("src/bootup_bsp.s")
        .status()
        .expect("failed to run as");
    if !status.success() {
        panic!("as failed with exit status {status}");
    }

    println!("cargo:rustc-link-arg-bin=kloader={out_dir}/bsp.o");
}

fn build_bootup_ap(out_dir: &str) {
    use std::process::Command;

    println!("cargo:rerun-if-changed=src/bootup_ap.s");

    let status = Command::new("nasm")
        .arg("-f")
        .arg("bin")
        .arg("-o")
        .arg(format!("{out_dir}/bootup_ap"))
        .arg("src/bootup_ap.s")
        .status()
        .expect("failed to run nasm");
    if !status.success() {
        panic!("nasm failed with exit status {status}");
    }
}

fn build_kernel_image(out_dir: &str, kernel: &str) {
    use std::process::Command;

    assert!(
        !kernel.contains(['\n', '\r']),
        "MOTO_KERNEL_ELF path contains newline"
    );
    let escaped = kernel.replace('\\', "\\\\").replace('"', "\\\"");
    let asm_path = format!("{out_dir}/kernel_image.s");
    let obj_path = format!("{out_dir}/kernel_image.o");
    let asm = format!(".section .kernel_image,\"a\",@progbits\n.incbin \"{escaped}\"\n");
    std::fs::write(&asm_path, asm).expect("failed to write kernel_image.s");

    let status = Command::new("as")
        .args(["-o", &obj_path, &asm_path])
        .status()
        .expect("failed to run as");
    if !status.success() {
        panic!("as failed with exit status {status}");
    }

    println!("cargo:rustc-link-arg-bin=kloader={obj_path}");
}

fn main() {
    println!("cargo:rerun-if-changed=src/bootup_bsp.s");
    println!("cargo:rerun-if-changed=kloader.json");
    println!("cargo:rerun-if-changed=layout.ld");

    let out_dir = std::env::var("OUT_DIR").unwrap();

    println!("cargo:rerun-if-env-changed=MOTO_KERNEL_ELF");
    if let Ok(kernel) = std::env::var("MOTO_KERNEL_ELF") {
        println!("cargo:rerun-if-changed={kernel}");
        build_kernel_image(&out_dir, &kernel);
    }

    build_bootup_bsp(&out_dir);
    build_bootup_ap(&out_dir);
}
