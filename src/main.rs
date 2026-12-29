use clap::Parser;
use vard::cli;

fn main() {
    let parsed = cli::Cli::parse();
    let code = cli::execute(parsed);
    std::process::exit(code);
}
