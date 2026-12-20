macro_rules! empty_vec { ($type:ty) => {{ Vec::<$type>::new() }}; }
pub fn harmless_macro() -> Vec<u8> { empty_vec!(u8) }
