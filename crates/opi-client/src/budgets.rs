//! Call bounds a client takes from its opi-hub, else its compiled ones

use std::collections::HashMap;
use std::time::Duration;

use opi_protocol::{BUDGETS_VERSION, CallBound, HubBounds, Method, MethodBudget, call_ceiling};
use serde::Deserialize;
use serde_json::Value;

/// Where the call bounds of a connection come from
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum BoundsSource {
    /// The hub advertised them at negotiate
    Hub,
    /// Compiled bounds, sent is the version the hub named
    Compiled { sent: Option<u32>, why: FallbackWhy },
}

/// Why a connection runs on the compiled call bounds
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FallbackWhy {
    /// The hub sent no budgets (an older hub)
    Absent,
    /// The budgets did not decode
    Undecodable,
    /// The hub sent a version this client does not know
    UnknownVersion,
}

impl BoundsSource {
    /// Line a front end prints once (none when the hub values apply)
    pub fn warning(&self) -> Option<String> {
        match self {
            Self::Hub => None,
            Self::Compiled { sent, why } => {
                let sent = sent.map_or_else(|| "none".to_owned(), |version| version.to_string());
                let why = match why {
                    FallbackWhy::Absent => "none sent",
                    FallbackWhy::Undecodable => "not decodable",
                    FallbackWhy::UnknownVersion => "unknown version",
                };
                Some(format!(
                    "opi-hub sent call budgets version {sent}, this client knows version \
                     {BUDGETS_VERSION}; using this build's call bounds, not the hub's ({why})"
                ))
            }
        }
    }
}

// Compiled source before negotiate answers
pub(crate) static NOT_NEGOTIATED: BoundsSource = BoundsSource::Compiled {
    sent: None,
    why: FallbackWhy::Absent,
};

// One method bound, flash terms give it per step
#[derive(Debug, Clone)]
struct Budget {
    limit: Option<Duration>,
    restarts_on_progress: bool,
    flash: Option<MethodBudget>,
}

/// Call bound of each method for one connection (set once)
#[derive(Debug)]
pub(crate) struct CallBudgets {
    methods: HashMap<Method, Budget>,
    source: BoundsSource,
}

impl CallBudgets {
    /// Bound of `method`, flash at `step` (capped at the ceiling)
    pub(crate) fn call_bound(&self, method: Method, step: Option<Duration>) -> Option<CallBound> {
        let budget = self.methods.get(&method)?;
        let limit = match &budget.flash {
            Some(terms) => terms.flash_limit(step).map(|limit| {
                limit
                    .saturating_add(HubBounds::transport_slack())
                    .min(call_ceiling())
            }),
            None => budget.limit,
        }?;
        Some(CallBound {
            limit,
            restarts_on_progress: budget.restarts_on_progress,
        })
    }

    pub(crate) fn source(&self) -> &BoundsSource {
        &self.source
    }
}

/// Bounds from the `budgets` member of a negotiate result
///
/// Never fails, anything unusable falls back to `compiled`
pub(crate) fn advertised(compiled: HubBounds, member: Option<&Value>) -> CallBudgets {
    let fallback = |sent, why| CallBudgets {
        methods: table(compiled),
        source: BoundsSource::Compiled { sent, why },
    };
    let Some(member) = member else {
        return fallback(None, FallbackWhy::Absent);
    };
    let version = member
        .get("budgets_version")
        .and_then(Value::as_u64)
        .and_then(|version| u32::try_from(version).ok());
    let Some(version) = version else {
        return fallback(None, FallbackWhy::Undecodable);
    };
    if version != BUDGETS_VERSION {
        return fallback(Some(version), FallbackWhy::UnknownVersion);
    }
    let Some(entries) = member.get("methods").and_then(Value::as_array) else {
        return fallback(Some(version), FallbackWhy::Undecodable);
    };
    let mut methods = table(compiled);
    for entry in entries {
        // A name this build does not know is skipped
        let Some(method) = entry
            .get("method")
            .and_then(Value::as_str)
            .and_then(Method::from_name)
        else {
            continue;
        };
        let Some(own) = methods.get(&method) else {
            continue;
        };
        let taken = MethodBudget::deserialize(entry)
            .ok()
            .and_then(|budget| checked(budget, own));
        let refused = Budget {
            limit: Some(call_ceiling()),
            restarts_on_progress: own.restarts_on_progress,
            flash: None,
        };
        methods.insert(method, taken.unwrap_or(refused));
    }
    CallBudgets {
        methods,
        source: BoundsSource::Hub,
    }
}

// Advertised budget if usable (none means the ceiling applies)
fn checked(budget: MethodBudget, own: &Budget) -> Option<Budget> {
    let restarts_on_progress = budget.restarts_on_progress;
    if own.flash.is_some() {
        return budget.flash.is_some().then_some(Budget {
            limit: None,
            restarts_on_progress,
            flash: Some(budget),
        });
    }
    let limit = match budget.budget_ms {
        Some(ms) => {
            let limit = Duration::from_millis(ms).saturating_add(HubBounds::transport_slack());
            if ms == 0 || limit > call_ceiling() {
                return None;
            }
            Some(limit)
        }
        None if own.limit.is_none() => None,
        None => return None,
    };
    Some(Budget {
        limit,
        restarts_on_progress,
        flash: None,
    })
}

// Compiled bounds as a table (the same terms a hub would send)
fn table(compiled: HubBounds) -> HashMap<Method, Budget> {
    compiled
        .budgets()
        .methods
        .into_iter()
        .filter_map(|budget| {
            let method = *budget.method.known()?;
            let limit = budget
                .budget_ms
                .map(|ms| Duration::from_millis(ms).saturating_add(HubBounds::transport_slack()));
            let restarts_on_progress = budget.restarts_on_progress;
            let flash = budget.flash.is_some().then_some(budget);
            Some((
                method,
                Budget {
                    limit,
                    restarts_on_progress,
                    flash,
                },
            ))
        })
        .collect()
}
