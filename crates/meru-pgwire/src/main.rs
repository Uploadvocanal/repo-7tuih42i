use anyhow::Result;
use clap::Parser;
use meru_pgwire::cli::{run, PgArgs};

fn main() -> Result<()> {
    let args = PgArgs::parse();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(args.cmd))
}
