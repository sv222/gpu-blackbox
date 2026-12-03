use clap::Parser;

#[derive(Parser)]
#[command(name = "gpu-blackbox", version)]
struct Cli {}

fn main() {
    let _ = Cli::parse();
}
