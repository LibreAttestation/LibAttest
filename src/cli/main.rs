// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]

use clap::{Parser, Subcommand};

mod attest;
mod verify;
pub mod hsm_sim;

#[derive(Parser)]
#[command(version, about, long_about=None, arg_required_else_help=true)]
struct Cli {
 
  #[command(subcommand)]
  subcommands: Option<Subcommands>,
}

#[derive(Subcommand)]
enum Subcommands {
  /// Perform Attester actions
  Attest {
    /// Selects a simulator module
    sim: String,
  },

  /// Perform Verifier actions
  Verify {
    /// Optional format input. If not provided, then the format will be sniffed.
    format: Option<String>,
  }
}



fn main() {
  let cli = Cli::parse();

  match &cli.subcommands {
    Some(Subcommands::Attest { sim }) => {
      attest::perform_sim(&sim);
    }

    Some(Subcommands::Verify { format }) => {
      // verify::verify(format);  // compile error: expected `Option<String>`, found `&Option<String>`
      
    }

    None => {}
  }

}
