use moto_sdk::tooling::mode2048::{
    Command, DECRPM_DISABLED, DECRPM_ENABLED, DECRQM, DISABLE, ENABLE, Scanner, TEXT_AREA_QUERY,
    decrpm, report, text_area,
};

fn scan(parts: &[&[u8]], swallow: bool) -> (Vec<u8>, Vec<Command>) {
    let mut scanner = Scanner::new(swallow);
    let mut output = Vec::new();
    let mut commands = Vec::new();
    for part in parts {
        scanner.feed(part, &mut output, &mut commands);
    }
    scanner.finish(&mut output);
    (output, commands)
}

#[test]
fn builders_use_protocol_field_order_and_current_state() {
    assert_eq!(decrpm(true), DECRPM_ENABLED);
    assert_eq!(decrpm(false), DECRPM_DISABLED);
    assert_eq!(report(24, 80, 480, 1600), b"\x1b[48;24;80;480;1600t");
    assert_eq!(text_area(24, 80), b"\x1b[8;24;80t");
}

#[test]
fn controls_are_detected_and_optionally_swallowed() {
    let controls = [ENABLE, DECRQM, TEXT_AREA_QUERY, DISABLE];
    let bytes = [
        b"before".as_slice(),
        ENABLE,
        DECRQM,
        TEXT_AREA_QUERY,
        DISABLE,
        b"after",
    ];
    let commands = vec![
        Command::Enable,
        Command::Query,
        Command::TextArea,
        Command::Disable,
    ];

    assert_eq!(
        scan(&bytes, true),
        (b"beforeafter".to_vec(), commands.clone())
    );
    assert_eq!(
        scan(&bytes, false),
        (
            [b"before".as_slice(), &controls.concat(), b"after"].concat(),
            commands
        )
    );
}

#[test]
fn every_split_point_is_recognized() {
    for (sequence, expected) in [
        (ENABLE, Command::Enable),
        (DISABLE, Command::Disable),
        (DECRQM, Command::Query),
        (TEXT_AREA_QUERY, Command::TextArea),
    ] {
        for split in 0..=sequence.len() {
            assert_eq!(
                scan(&[&sequence[..split], &sequence[split..]], true),
                (Vec::new(), vec![expected]),
                "split {split} of {sequence:?}"
            );
        }
    }
}

#[test]
fn false_prefixes_and_overlaps_pass_through_exactly() {
    let bytes = b"\x1b[?2048x\x1b\x1b[?2048$z\x00\x1b[18u\x1b[19ttail";
    assert_eq!(scan(&[bytes], true), (bytes.to_vec(), Vec::new()));
}

#[test]
fn a_partial_final_sequence_is_returned_by_finish() {
    let bytes = b"text\x1b[?204";
    assert_eq!(scan(&[bytes], true), (bytes.to_vec(), Vec::new()));
}

#[test]
fn one_byte_fragments_and_adjacent_commands_keep_order() {
    let bytes = [ENABLE, DISABLE, ENABLE].concat();
    let parts: Vec<&[u8]> = bytes.chunks(1).collect();
    assert_eq!(
        scan(&parts, true),
        (
            Vec::new(),
            vec![Command::Enable, Command::Disable, Command::Enable]
        )
    );
}
