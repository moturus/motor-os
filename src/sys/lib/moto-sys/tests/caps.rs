use moto_sys::caps::*;

#[test]
fn default_child_caps_keep_logging_grantor_controlled() {
    let system_default = CAP_SPAWN | CAP_LOG;
    assert_eq!(
        system_default | PARENT_OWNED_CAPS,
        default_child_capabilities(u64::MAX)
    );
    assert_eq!(system_default, default_child_capabilities(CAP_SYS));
    assert_eq!(
        CAP_SPAWN | CAP_INTERACTIVE | CAP_VSOCK,
        default_child_capabilities(CAP_SPAWN | CAP_LOG | CAP_INTERACTIVE | CAP_VSOCK)
    );
    assert_eq!(CAP_SPAWN, default_child_capabilities(CAP_SPAWN | CAP_LOG));
    assert_eq!(CAP_SPAWN, default_child_capabilities(CAP_SPAWN));
    assert_eq!(0, default_child_capabilities(0));
}

#[test]
fn default_child_caps_inherit_net_and_fs_write_only_when_held() {
    let system = CAP_SYS | CAP_SPAWN | CAP_SPAWN_DETACHED | CAP_INTERACTIVE;
    let system_default = CAP_SPAWN | CAP_LOG;
    for bits in [0, CAP_NET, CAP_FS_WRITE, CAP_NET | CAP_FS_WRITE] {
        let child = default_child_capabilities(system | bits);
        assert_eq!(system_default | bits, child);
        assert_eq!(ProcessRole::None, ProcessRole::from_caps(child));

        let interactive = CAP_SPAWN | CAP_LOG | CAP_SPAWN_DETACHED | CAP_INTERACTIVE;
        let child = default_child_capabilities(interactive | CAP_VSOCK | bits);
        assert_eq!(CAP_SPAWN | CAP_INTERACTIVE | CAP_VSOCK | bits, child);
        assert_eq!(
            CAP_SPAWN | CAP_INTERACTIVE | bits,
            default_child_capabilities(interactive | bits)
        );

        assert_eq!(bits, default_child_capabilities(CAP_LOG | bits));
        assert_eq!(
            CAP_SPAWN | CAP_VSOCK | bits,
            default_child_capabilities(CAP_SPAWN | CAP_LOG | CAP_VSOCK | bits)
        );
    }
}

#[test]
fn can_spawn_enforces_spawn_delegation_and_detach_rules() {
    // Missing CAP_SPAWN is denied regardless of role.
    assert!(!can_spawn(0, 0, false));
    assert!(!can_spawn(CAP_SYS | CAP_SPAWN_DETACHED, 0, false));
    assert!(!can_spawn(CAP_INTERACTIVE | CAP_NET, 0, false));

    // System may grant non-parent-owned capabilities, but must hold PARENT_OWNED_CAPS
    // and CAP_SPAWN_DETACHED to grant or use them.
    let sys = CAP_SYS | CAP_SPAWN;
    assert!(can_spawn(
        sys,
        CAP_SYS | CAP_IO_MANAGER | CAP_LOG | CAP_INTERACTIVE | CAP_SHUTDOWN,
        false
    ));
    assert!(!can_spawn(sys, 0, true));
    assert!(can_spawn(sys | CAP_SPAWN_DETACHED, 0, true));
    for cap in [CAP_VSOCK, CAP_NET, CAP_FS_WRITE] {
        assert!(!can_spawn(sys, cap, false));
        assert!(can_spawn(sys | cap, cap, false));
    }

    // Interactive may grant subsets it holds (including CAP_LOG), never CAP_SYS/CAP_IO_MANAGER.
    let interactive = CAP_INTERACTIVE | CAP_SPAWN | CAP_LOG | CAP_NET;
    assert!(can_spawn(interactive, CAP_SPAWN | CAP_LOG | CAP_NET, false));
    assert!(!can_spawn(interactive, CAP_FS_WRITE, false));
    assert!(!can_spawn(interactive, CAP_SYS, false));
    assert!(!can_spawn(interactive, CAP_IO_MANAGER, false));
    assert!(!can_spawn(interactive, CAP_SPAWN, true));
    assert!(can_spawn(interactive | CAP_SPAWN_DETACHED, CAP_SPAWN, true));

    // None role cannot delegate CAP_LOG even when holding it.
    let none = CAP_SPAWN | CAP_LOG | CAP_NET;
    assert!(can_spawn(none, CAP_SPAWN | CAP_NET, false));
    assert!(!can_spawn(none, CAP_LOG, false));
    assert!(!can_spawn(none, CAP_INTERACTIVE, false));
    assert!(!can_spawn(none, 0, true));
}
