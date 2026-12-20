mod harmless { pub use std::collections::HashMap; }
pub fn harmless_use() { let _ = harmless::HashMap::<u8, u8>::new(); }
