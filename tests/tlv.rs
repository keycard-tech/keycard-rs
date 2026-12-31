//! Lengths and counts that take the reader past the end of its buffer.

use keycard_rs::parsing::ApplicationInfo;
use keycard_rs::tlv::BerTlvReader;
use keycard_rs::Error;

/// The header of a primitive with tag `80` that claims `length` bytes.
fn claiming(length: u32) -> Vec<u8> {
    let mut data = vec![0x80, 0x84];
    data.extend_from_slice(&length.to_be_bytes());
    data
}

fn is_short_of_data<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(Error::Tlv(message)) if message.contains("Not enough data"))
}

#[test]
fn read_primitive_refuses_a_length_past_the_buffer() {
    // The last two take the position past `usize::MAX` where `usize` is 32 bits.
    for length in [1, 0x7fff_ffff, 0xffff_fff9, 0xffff_fffa, 0xffff_ffff] {
        let data = claiming(length);
        let mut reader = BerTlvReader::new(&data);
        assert!(
            is_short_of_data(&reader.read_primitive(0x80)),
            "{length:#x}"
        );
    }
}

#[test]
fn read_primitive_returns_a_value_that_ends_the_buffer() {
    let mut data = claiming(2);
    data.extend_from_slice(&[0xaa, 0xbb]);
    let mut reader = BerTlvReader::new(&data);
    assert_eq!(reader.read_primitive(0x80).unwrap(), [0xaa, 0xbb]);
    assert_eq!(reader.pos(), data.len());
}

#[test]
fn a_select_answer_with_such_a_length_is_refused() {
    let not_set_up = claiming(0xffff_ffff);
    let mut set_up = vec![0xa4, 0x06, 0x8f, 0x84];
    set_up.extend_from_slice(&[0xff; 4]);
    for answer in [not_set_up, set_up] {
        assert!(
            is_short_of_data(&ApplicationInfo::from_tlv(&answer)),
            "{answer:02x?}"
        );
    }
}

#[test]
fn advance_moves_by_the_count_and_stops_at_the_end_of_the_buffer() {
    let data = [0u8; 4];
    for count in [3, 4, usize::MAX - 1, usize::MAX] {
        let mut reader = BerTlvReader::new(&data);
        reader.advance(2);
        assert_eq!(reader.pos(), 2);
        reader.advance(count);
        assert_eq!(reader.pos(), 4, "{count:#x}");
    }
}
