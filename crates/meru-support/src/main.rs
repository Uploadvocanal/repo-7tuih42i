use anyhow::Result;
use clap::Parser;
use meru_support::cli::{run, SupportArgs};

fn main() -> Result<()> {
    let args = SupportArgs::parse();
    run(args.cmd)
}
