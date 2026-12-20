pub mod hidden {
    use std::process::Command as C;
    pub mod deeper {
        use super::C as D;
        pub fn alternate() { let _ = D::new("echo"); }
    }
}
