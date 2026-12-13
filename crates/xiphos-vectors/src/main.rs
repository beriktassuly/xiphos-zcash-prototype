//! Prints `vectors/xiphos768.json` to standard output.
//!
//! ```sh
//! cargo run --locked -p xiphos-vectors > vectors/xiphos768.json
//! ```

fn main() {
    print!("{}", xiphos_vectors::render(&xiphos_vectors::generate()));
}
