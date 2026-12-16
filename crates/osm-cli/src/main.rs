#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Binary entrypoint for `osm-cli`.

use std::env;
use std::io;
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = osm_cli::run(&args, &mut stdout, &mut stderr);
    process::exit(code as i32);
}
