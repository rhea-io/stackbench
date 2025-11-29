use std::io::Result;

fn main() -> Result<()> {
    println!("cargo:warning=Starting proto compilation");
    println!("cargo:rerun-if-changed=../proto/sync.proto");

    match prost_build::compile_protos(&["../proto/sync.proto"], &["../proto"]) {
        Ok(_) => println!("cargo:warning=Proto compilation successful"),
        Err(e) => println!("cargo:warning=Proto compilation failed: {}", e),
    }

    Ok(())
}
