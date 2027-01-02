//! `KeycardCommandSet::set_ndef` against a card that takes STORE DATA as the applet of a given version
//! does, and keeps what SET NDEF brings as it is.

use std::cell::RefCell;
use std::rc::Rc;

use keycard_rs::constants::{ins, store_data_p1};
use keycard_rs::{ApduCommand, ApduResponse, CardChannel, Error, KeycardCommandSet};

/// SELECT needs a point on the curve: this is the secp256k1 generator.
const KEY: [u8; 65] = [
    0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
    0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17,
    0x98, 0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08,
    0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4,
    0xb8,
];

struct Card {
    version: u16,
    pin_verified: bool,
    /// The NDEF file as a reader gets it.
    file: Rc<RefCell<Vec<u8>>>,
}

impl Card {
    fn select(&self) -> Vec<u8> {
        let mut info = vec![0x8f, 16];
        info.extend_from_slice(&[0x11; 16]);
        info.extend_from_slice(&[0x80, 65]);
        info.extend_from_slice(&KEY);
        info.extend_from_slice(&[0x02, 2]);
        info.extend_from_slice(&self.version.to_be_bytes());
        info.extend_from_slice(&[0x02, 1, 5, 0x8e, 0, 0x8d, 1, 0x1f]);
        let mut answer = vec![0xa4, info.len() as u8];
        answer.extend(info);
        answer.extend_from_slice(&[0x90, 0x00]);
        answer
    }

    fn store_ndef(&mut self, p2: u8, data: &[u8]) -> u16 {
        assert!(data.len() <= 223, "{} bytes do not fit one command of secure channel V1", data.len());
        let mut file = self.file.borrow_mut();
        // Up to 3.1 P2 has no meaning, and the file holds what the last command brought.
        let (offset, size) = if self.version < 0x0302 { (0, 223) } else { (p2 as usize * 4, 512) };
        if offset + data.len() > size {
            return 0x6a80;
        }
        file.resize(offset, 0);
        file.extend_from_slice(data);
        0x9000
    }
}

impl CardChannel for Card {
    fn send(&mut self, cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        let sw = match (cmd.ins(), cmd.p1()) {
            (0xa4, _) => return ApduResponse::new(&self.select()),
            _ if !self.pin_verified => 0x6985,
            (ins::STORE_DATA, store_data_p1::NDEF) if self.version >= 0x0300 => {
                self.store_ndef(cmd.p2(), cmd.data())
            }
            (ins::SET_NDEF, 0) if self.version < 0x0300 => {
                self.file.replace(cmd.data().to_vec());
                0x9000
            }
            other => panic!("unexpected command {other:02x?}"),
        };
        ApduResponse::new(&sw.to_be_bytes())
    }

    fn is_connected(&self) -> bool {
        true
    }
}

fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| i as u8).collect()
}

fn with_length(message: &[u8]) -> Vec<u8> {
    let mut file = (message.len() as u16).to_be_bytes().to_vec();
    file.extend_from_slice(message);
    file
}

fn selected(version: u16, pin_verified: bool) -> (KeycardCommandSet, Rc<RefCell<Vec<u8>>>) {
    let file = Rc::new(RefCell::new(vec![0, 0]));
    let mut cmd = KeycardCommandSet::new(Card { version, pin_verified, file: file.clone() });
    cmd.select().expect("SELECT");
    (cmd, file)
}

#[test]
fn set_ndef_stores_the_whole_message() {
    let longest = [(0x0300, 221), (0x0301, 221), (0x0302, 510), (0x0400, 510)];
    for (version, longest) in longest {
        for len in [1, 218, 219, 221, 250, 438, 439, 510].into_iter().filter(|len| *len <= longest) {
            let message = message(len);
            for data in [message.clone(), with_length(&message)] {
                let (mut cmd, file) = selected(version, true);
                let answer = cmd.set_ndef(&data).unwrap_or_else(|e| panic!("{version:04x}, {len}: {e}"));
                assert_eq!(answer.sw(), 0x9000, "applet {version:04x}, {len} bytes");
                assert!(*file.borrow() == with_length(&message), "applet {version:04x}, {len} bytes");
            }
        }
    }
}

#[test]
fn set_ndef_uses_its_own_command_before_applet_3_0() {
    for version in [0x0200, 0x0202] {
        let data = with_length(&message(100));
        let (mut cmd, file) = selected(version, true);
        assert_eq!(cmd.set_ndef(&data).expect("SET NDEF").sw(), 0x9000);
        assert_eq!(*file.borrow(), data, "applet {version:04x}");
    }
}

#[test]
fn set_ndef_refuses_a_message_an_applet_3_0_or_3_1_cannot_hold() {
    for version in [0x0300, 0x0301] {
        for len in [222, 254, 438, 510, 1000] {
            let message = message(len);
            for data in [message.clone(), with_length(&message)] {
                let (mut cmd, file) = selected(version, true);
                let result = cmd.set_ndef(&data);
                assert!(
                    matches!(result, Err(Error::InvalidArgument(_))),
                    "applet {version:04x}, {len} bytes: {result:?}"
                );
                assert_eq!(*file.borrow(), [0, 0], "applet {version:04x}, {len} bytes: the file changed");
            }
        }
    }
}

#[test]
fn set_ndef_returns_the_refusal_of_the_card() {
    for version in [0x0200, 0x0300, 0x0301, 0x0302, 0x0400] {
        let (mut cmd, file) = selected(version, false);
        assert_eq!(cmd.set_ndef(&message(100)).expect("an answer").sw(), 0x6985, "applet {version:04x}");
        assert_eq!(*file.borrow(), [0, 0], "applet {version:04x}");
    }
}
