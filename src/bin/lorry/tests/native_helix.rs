use std::path::Path;
use std::process::Command;

#[test]
#[ignore = "full-native-test.sh --full prepares the pinned Helix sources and dependencies"]
fn native_helix() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .unwrap();
    let checkout = root.join("external-sources/helix");
    assert!(
        checkout.join("Cargo.toml").is_file(),
        "missing Helix checkout: {}",
        checkout.display()
    );
    // On Linux Helix's build script would fetch grammars. Configure its
    // offline build in a Cargo home private to this test.
    #[cfg(target_os = "linux")]
    let inputs = {
        let inputs = root.join("build/native-test-inputs");
        let cargo_home = inputs.join("helix-cargo");
        std::fs::create_dir_all(&cargo_home).unwrap();
        std::fs::write(
            cargo_home.join("config.toml"),
            "[env]\nHELIX_DISABLE_AUTO_GRAMMAR_BUILD = \"1\"\n",
        )
        .unwrap();
        inputs
    };
    let lorry = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lorry"));
        command.current_dir(&checkout);
        // Cargo launches this test with the user's HOME. Use the same offline
        // repository and cache as full-native-test.sh's Linux Lorry runs.
        #[cfg(target_os = "linux")]
        command
            .env("HOME", inputs.join("home"))
            .env("CARGO_HOME", inputs.join("helix-cargo"));
        command
    };
    assert!(
        lorry()
            .args(["vendor", "--locked", "--offline", "--accept-all"])
            .status()
            .unwrap()
            .success()
    );
    let mut command = lorry();
    command.args(["build", "--locked", "--offline", "-p", "helix-term"]);
    if !cfg!(debug_assertions) {
        command.arg("--release");
    }
    assert!(command.status().unwrap().success());
}
