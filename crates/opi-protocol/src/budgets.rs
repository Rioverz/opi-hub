//! Call budgets an opi-hub advertises at `hub.negotiate`

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::bounds::NO_STEP_FLASH_IDLE;
use crate::{CommandDeadlines, HubBounds, Lenient, Method};

/// Version of the budget table, a client knowing another falls back
pub const BUDGETS_VERSION: u32 = 1;

/// opi-hub budget of each method (an accepted `hub.negotiate` carries it)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MethodBudgets {
    pub budgets_version: u32,
    pub methods: Vec<MethodBudget>,
}

/// opi-hub time to answer one method itself, without the transport slack
///
/// `budget_ms` none is a method the hub leaves unbounded
/// `flash` only for `flash.program` and `flash.erase`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MethodBudget {
    pub method: Lenient<Method>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_ms: Option<u64>,
    pub restarts_on_progress: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flash: Option<FlashBudget>,
}

/// Flash terms of a budget (the call bound at a reported step)
///
/// Idle is the override, else step plus margin, then plus `added_ms`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FlashBudget {
    pub added_ms: u64,
    pub step_margin_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_override_ms: Option<u64>,
}

impl HubBounds {
    /// Budget of every method, its call bound minus the transport slack
    pub fn budgets(&self) -> MethodBudgets {
        let methods = Method::ALL
            .into_iter()
            .map(|method| {
                let bound = self.call_bound(method);
                MethodBudget {
                    method: method.into(),
                    budget_ms: bound
                        .map(|bound| millis(bound.limit.saturating_sub(Self::transport_slack()))),
                    restarts_on_progress: bound.is_some_and(|bound| bound.restarts_on_progress),
                    flash: matches!(
                        method,
                        Method::FlashProgram | Method::FlashVerify | Method::FlashErase
                    )
                    .then(|| self.flash_budget()),
                }
            })
            .collect();
        MethodBudgets {
            budgets_version: BUDGETS_VERSION,
            methods,
        }
    }

    // Flash bound terms, added part less the slack a client adds back
    fn flash_budget(&self) -> FlashBudget {
        FlashBudget {
            added_ms: millis(self.flash_added().saturating_sub(Self::transport_slack())),
            step_margin_ms: millis(CommandDeadlines::flash_step_margin()),
            idle_override_ms: self.deadlines.flash_idle.map(millis),
        }
    }
}

impl MethodBudget {
    /// Flash opi-hub time at `step` without slack (none when not a flash)
    pub fn flash_limit(&self, step: Option<Duration>) -> Option<Duration> {
        let flash = self.flash.as_ref()?;
        let idle = match (flash.idle_override_ms, step) {
            (Some(idle), _) => Duration::from_millis(idle),
            (None, Some(step)) => step.saturating_add(Duration::from_millis(flash.step_margin_ms)),
            (None, None) => NO_STEP_FLASH_IDLE,
        };
        Some(idle.saturating_add(Duration::from_millis(flash.added_ms)))
    }
}

// Whole milliseconds on the wire (saturates)
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}
