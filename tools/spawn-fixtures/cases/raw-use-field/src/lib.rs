pub struct Marker { pub r#use: () }
use std::process::Command as C;
pub fn alternate() { let _ = C::new("echo"); }
