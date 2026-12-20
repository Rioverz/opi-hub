//! opi-hub URL and key file variables as both clients read them

use std::ffi::OsStr;

/// opi-hub URL variable name (clients read it, the hub does not)
pub const HUB_URL_VARIABLE: &str = "OPI_HUB_URL";

/// Key file variable name (clients read it, the hub does not)
pub const KEY_FILE_VARIABLE: &str = "OPI_HUB_KEY_FILE";

/// opi-hub URL from the value of that variable, as given
///
/// None when absent, not text, or blank after `str::trim`
pub fn hub_url_from(value: Option<impl AsRef<OsStr>>) -> Option<String> {
    let value = value?;
    let url = value.as_ref().to_str()?;
    (!url.trim().is_empty()).then(|| url.to_owned())
}
