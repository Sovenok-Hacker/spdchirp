mod internal;

mod pac_ui;

use pac_ui::PacSubcommand;

use clap::{Parser, Subcommand};

use crate::{MainSubcommand::Pac, pac_ui::handle_pac_subcommand};

#[derive(Parser)]
#[command(version = env!("CARGO_PKG_VERSION"), about = "Do Spreadtrum/Unisoc stuff", long_about = None)]
struct Cli {
    #[command(subcommand)]
    cmd: MainSubcommand,
}

#[derive(Subcommand)]
enum MainSubcommand {
    /// Works with PAC files
    Pac {
        #[command(subcommand)]
        cmd: PacSubcommand,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.cmd {
        Pac { cmd } => handle_pac_subcommand(cmd),
    }
}
