//! Core sys-io utility and channel-budget self-tests.

use super::{SelfTest, st_assert, st_assert_eq};
use crate::runtime::channel_budget::{
    KERNEL_MAX_WAIT_HANDLES, MAX_CHANNELS, MAX_CHANNELS_PER_KIND, can_admit,
};
use crate::util::map_err_into_native;

pub(super) const TESTS: &[&[SelfTest]] = &[&[
    (
        "util::storage_full_is_propagated",
        storage_full_is_propagated,
    ),
    ("channel_budget::per_kind_cap", per_kind_cap),
    ("channel_budget::total_cap", total_cap),
    (
        "channel_budget::reserved_peer_capacity",
        reserved_peer_capacity,
    ),
]];

fn storage_full_is_propagated() -> Result<(), String> {
    let error = std::io::Error::from(std::io::ErrorKind::StorageFull);
    st_assert_eq!(map_err_into_native(error), moto_rt::Error::StorageFull);
    Ok(())
}

fn per_kind_cap() -> Result<(), String> {
    st_assert!(can_admit(MAX_CHANNELS_PER_KIND - 1, 0));
    st_assert!(!can_admit(MAX_CHANNELS_PER_KIND, 0));
    Ok(())
}

fn total_cap() -> Result<(), String> {
    let peer = MAX_CHANNELS - MAX_CHANNELS_PER_KIND;
    st_assert!(can_admit(MAX_CHANNELS_PER_KIND - 1, peer));
    st_assert!(!can_admit(MAX_CHANNELS_PER_KIND - 1, peer + 1));
    st_assert!(MAX_CHANNELS <= KERNEL_MAX_WAIT_HANDLES);
    Ok(())
}

fn reserved_peer_capacity() -> Result<(), String> {
    let reserved = MAX_CHANNELS - MAX_CHANNELS_PER_KIND;
    st_assert!(can_admit(reserved - 1, MAX_CHANNELS_PER_KIND));
    st_assert!(!can_admit(reserved, MAX_CHANNELS_PER_KIND));
    Ok(())
}
