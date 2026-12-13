//! Prints one vector file to standard output.
//!
//! ```sh
//! cargo run --locked -p xiphos-vectors -- xiphos768       > vectors/xiphos768.json
//! cargo run --locked -p xiphos-vectors -- hybrid-orchard  > vectors/hybrid-orchard.json
//! ```

use std::process::ExitCode;

fn main() -> ExitCode {
    let which = std::env::args().nth(1);
    match which.as_deref() {
        Some("xiphos768") => print!("{}", xiphos_vectors::render(&xiphos_vectors::generate())),
        Some("hybrid-orchard") => print!(
            "{}",
            xiphos_vectors::render(&xiphos_vectors::hybrid::generate())
        ),
        _ => {
            eprintln!("usage: xiphos-vectors <xiphos768|hybrid-orchard>");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
