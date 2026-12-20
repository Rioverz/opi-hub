//! Typed session events from a subscribe

use std::sync::{Arc, OnceLock};

use opi_protocol::{
    FlashProgress, FlashProgressParams, HubStopping, HubStoppingParams, Notice, Notification,
    RpcNotification, SessionControlChanged, SessionControlChangedParams, SessionOperation,
    SessionOperationParams, SessionStateChanged, SessionStateChangedParams,
    SessionSubscriptionOverflowed, SessionSubscriptionOverflowedParams, SessionTargetRecovered,
    SessionTargetRecoveredParams,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;

/// opi-hub notification after subscribe snapshot (typed)
#[derive(Debug, Clone)]
pub enum Event {
    /// Boxed (status is several times larger than other events)
    StateChanged(Box<SessionStateChangedParams>),
    ControlChanged(SessionControlChangedParams),
    /// Boxed (error data makes it next largest)
    Operation(Box<SessionOperationParams>),
    TargetRecovered(SessionTargetRecoveredParams),
    FlashProgress(FlashProgressParams),
    /// opi-hub ended subscription (subscribe again)
    Overflowed(SessionSubscriptionOverflowedParams),
    /// opi-hub stops: why and who (the connection then closes)
    HubStopping(HubStoppingParams),
    /// Client dropped an unread notification (subscribe again)
    ///
    /// Carries event seq of first dropped one (None if it had none)
    ClientOverflowed {
        first_lost_event_seq: Option<u64>,
    },
    /// Notification this build does not know (newer hub)
    Unknown {
        method: String,
        params: Option<Value>,
    },
    /// Known notification with unreadable params (contract mismatch)
    Unreadable {
        method: String,
        params: Option<Value>,
        error: Arc<serde_json::Error>,
    },
}

impl Event {
    /// opi-hub method and params as read (None for a loss this client made)
    pub fn to_notification(&self) -> Option<(&str, Value)> {
        let (notification, params) = match self {
            Self::StateChanged(params) => (Notification::SessionStateChanged, encode(params)),
            Self::ControlChanged(params) => (Notification::SessionControlChanged, encode(params)),
            Self::Operation(params) => (Notification::SessionOperation, encode(params)),
            Self::TargetRecovered(params) => (Notification::SessionTargetRecovered, encode(params)),
            Self::FlashProgress(params) => (Notification::FlashProgress, encode(params)),
            Self::Overflowed(params) => {
                (Notification::SessionSubscriptionOverflowed, encode(params))
            }
            Self::HubStopping(params) => (Notification::HubStopping, encode(params)),
            Self::ClientOverflowed { .. } => return None,
            Self::Unknown { method, params } | Self::Unreadable { method, params, .. } => {
                return Some((method.as_str(), params.clone().unwrap_or(Value::Null)));
            }
        };
        Some((notification.name(), params))
    }
}

// Params as JSON (null if encode fails)
fn encode<T: serde::Serialize>(params: &T) -> Value {
    serde_json::to_value(params).unwrap_or(Value::Null)
}

/// Session events after subscribe snapshot (event seq order)
///
/// Ends at an overflow or when a later subscribe replaces it
#[derive(Debug)]
pub struct Events {
    receiver: mpsc::Receiver<RpcNotification>,
    overflowed: Arc<OnceLock<Option<u64>>>,
    ended: bool,
}

impl Events {
    pub(crate) fn new(
        receiver: mpsc::Receiver<RpcNotification>,
        overflowed: Arc<OnceLock<Option<u64>>>,
    ) -> Self {
        Self {
            receiver,
            overflowed,
            ended: false,
        }
    }

    /// Next event (None once stream ended)
    pub async fn next(&mut self) -> Option<Event> {
        if self.ended {
            return None;
        }
        let notification = self.receiver.recv().await;
        self.received(notification)
    }

    // Next held event without waiting
    pub(crate) fn try_next(&mut self) -> Option<Event> {
        if self.ended {
            return None;
        }
        match self.receiver.try_recv() {
            Ok(notification) => self.received(Some(notification)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => self.received(None),
        }
    }

    fn received(&mut self, notification: Option<RpcNotification>) -> Option<Event> {
        let Some(notification) = notification else {
            self.ended = true;
            return self
                .overflowed
                .get()
                .map(|&first_lost_event_seq| Event::ClientOverflowed {
                    first_lost_event_seq,
                });
        };
        let event = read(notification);
        // opi-hub sends nothing more after overflow
        if matches!(event, Event::Overflowed(_)) {
            self.ended = true;
            self.receiver.close();
        }
        Some(event)
    }
}

pub(crate) fn read(notification: RpcNotification) -> Event {
    let RpcNotification { method, params, .. } = notification;
    let Some(known) = Notification::from_name(&method) else {
        return Event::Unknown { method, params };
    };
    match known {
        Notification::SessionStateChanged => {
            typed::<SessionStateChanged>(method, params, |params| {
                Event::StateChanged(Box::new(params))
            })
        }
        Notification::SessionControlChanged => {
            typed::<SessionControlChanged>(method, params, Event::ControlChanged)
        }
        Notification::SessionOperation => {
            typed::<SessionOperation>(method, params, |params| Event::Operation(Box::new(params)))
        }
        Notification::SessionTargetRecovered => {
            typed::<SessionTargetRecovered>(method, params, Event::TargetRecovered)
        }
        Notification::SessionSubscriptionOverflowed => {
            typed::<SessionSubscriptionOverflowed>(method, params, Event::Overflowed)
        }
        Notification::FlashProgress => typed::<FlashProgress>(method, params, Event::FlashProgress),
        Notification::HubStopping => typed::<HubStopping>(method, params, Event::HubStopping),
    }
}

// Missing params read as null (no notice accepts it)
fn typed<N: Notice>(method: String, params: Option<Value>, event: fn(N::Params) -> Event) -> Event {
    let read = N::Params::deserialize(params.as_ref().unwrap_or(&Value::Null));
    match read {
        Ok(params) => event(params),
        Err(error) => Event::Unreadable {
            method,
            params,
            error: Arc::new(error),
        },
    }
}
