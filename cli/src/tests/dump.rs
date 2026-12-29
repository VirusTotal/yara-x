use assert_cmd::{Command, cargo_bin};
use predicates::prelude::*;

#[test]
fn dump_stdin() {
    // An empty ZIP file.
    let mut zip = b"PK\x05\x06".to_vec();
    zip.resize(22, 0);

    Command::new(cargo_bin!("yr"))
        .args(["dump", "--output-format", "json"])
        .write_stdin(zip)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"is_zip\": true"));
}
