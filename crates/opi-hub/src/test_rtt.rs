//! RTT values shared by tests

// Up channel number with a 1 KiB skip buffer and no name
pub(crate) fn up_channel(number: u32) -> opi_protocol::RttUpChannel {
    opi_protocol::RttUpChannel {
        number,
        name: None,
        size: 1024,
        mode: opi_protocol::RttChannelMode::Skip.into(),
    }
}
