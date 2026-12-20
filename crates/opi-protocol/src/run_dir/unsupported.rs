//! OS with no module of its own (opi-hub stops before it reads these)

use super::{OsRules, linux};

// Linux rule as a stand-in, the hub refuses to start first
pub(super) const RULES: OsRules = OsRules {
    folders: linux::folders,
};
