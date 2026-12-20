//! Third-party proc-macro stand-in expanding to a Command constructor

use proc_macro::TokenStream;

#[proc_macro]
pub fn launch(_input: TokenStream) -> TokenStream {
    "::std::process::Command::new(\"echo\")".parse().unwrap()
}
