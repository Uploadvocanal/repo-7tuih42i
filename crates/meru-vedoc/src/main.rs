//! Standalone `meru-vedoc` binary: parses Xentry VeDoc / online-programming
//! artifacts (`.exf` exchange envelopes, `.log` SW-request descriptors and
//! commissioning `LogBook` XML). The same subcommands are also exposed under
//! `meru vedoc`.

use anyhow::Result;
use clap::Parser;
use meru_vedoc::cli::{run, VedocArgs};

fn main() -> Result<()> {
    let args = VedocArgs::parse();
    run(args.cmd)
}
