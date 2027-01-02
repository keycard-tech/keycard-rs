//! Pairing modes against a card that pairs as applets with secure channel V1 do.

use std::cell::RefCell;
use std::rc::Rc;

use keycard_rs::constants::{ins, pair_p1, pair_p2};
use keycard_rs::{ApduCommand, ApduResponse, CardChannel, Error, KeycardCommandSet};
use sha2::{Digest, Sha256};

/// SELECT needs a point on the curve: this is the secp256k1 generator.
const KEY: [u8; 65] = [
    0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
    0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17,
    0x98, 0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08,
    0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4,
    0xb8,
];
const PASSWORD: &str = "password";
/// PBKDF2 of PASSWORD, so that the card pairs with the password too.
const SECRET: [u8; 32] = [
    0x6b, 0xbd, 0x99, 0xa9, 0xb5, 0x8d, 0x60, 0xfd, 0x42, 0xb1, 0x85, 0xeb, 0x85, 0xf1, 0x33, 0xf4,
    0xc4, 0x67, 0x4a, 0x49, 0x4a, 0x2c, 0x7e, 0xec, 0xc4, 0x4d, 0x16, 0x72, 0xdd, 0x17, 0x53, 0x4c,
];
const EPHEMERAL_SLOT: u8 = 0xff;

#[derive(Default)]
struct Seen {
    pair_commands: usize,
    paired_slots: Vec<u8>,
}

struct Card {
    version: u16,
    set_up: bool,
    mode: u8,
    seen: Rc<RefCell<Seen>>,
}

impl Card {
    fn select(&self) -> Vec<u8> {
        let mut key = vec![0x80, 65];
        key.extend_from_slice(&KEY);
        if !self.set_up {
            return key;
        }
        let mut info = vec![0x8f, 16];
        info.extend_from_slice(&[0x11; 16]);
        info.extend(key);
        info.extend_from_slice(&[0x02, 2]);
        info.extend_from_slice(&self.version.to_be_bytes());
        info.extend_from_slice(&[0x02, 1, 5, 0x8e, 0, 0x8d, 1, 0x1f]);
        let mut answer = vec![0xa4, info.len() as u8];
        answer.extend(info);
        answer
    }

    fn pair(&mut self, cmd: &ApduCommand) -> Vec<u8> {
        if cmd.p1() == pair_p1::FIRST_STEP {
            self.mode = cmd.p2();
            let mut answer = Sha256::new().chain_update(SECRET).chain_update(cmd.data()).finalize().to_vec();
            answer.extend_from_slice(&[0x33; 32]);
            return answer;
        }
        // Before 3.2 the mode has no meaning.
        let ephemeral = self.version >= 0x0302 && self.mode == pair_p2::EPHEMERAL;
        let slot = if ephemeral { EPHEMERAL_SLOT } else { 0 };
        self.seen.borrow_mut().paired_slots.push(slot);
        let mut answer = vec![slot];
        answer.extend_from_slice(&[0x44; 32]);
        answer
    }
}

impl CardChannel for Card {
    fn send(&mut self, cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        let mut answer = match cmd.ins() {
            0xa4 => self.select(),
            ins::INIT => {
                self.set_up = true;
                Vec::new()
            }
            ins::PAIR => {
                self.seen.borrow_mut().pair_commands += 1;
                if !self.set_up {
                    return ApduResponse::new(&[0x6d, 0x00]);
                }
                self.pair(cmd)
            }
            other => panic!("unexpected command {other:02x}"),
        };
        answer.extend_from_slice(&[0x90, 0x00]);
        ApduResponse::new(&answer)
    }

    fn is_connected(&self) -> bool {
        true
    }
}

type Fixture = (KeycardCommandSet, Rc<RefCell<Seen>>);

fn not_set_up(version: u16) -> Fixture {
    let seen = Rc::<RefCell<Seen>>::default();
    let card = Card { version, set_up: false, mode: pair_p2::ANY, seen: seen.clone() };
    let mut cmd = KeycardCommandSet::new(card);
    cmd.select().expect("SELECT");
    (cmd, seen)
}

/// The answer to SELECT is the one from before INIT: it has no version.
fn set_up_since_select(version: u16) -> Fixture {
    let (mut cmd, seen) = not_set_up(version);
    let answer = cmd.init_with_secret("123456", None, "987654321098", &SECRET, 0, 0);
    assert!(answer.expect("INIT").is_ok());
    (cmd, seen)
}

fn selected(version: u16) -> Fixture {
    let (mut cmd, seen) = set_up_since_select(version);
    cmd.select().expect("SELECT");
    (cmd, seen)
}

fn assert_refused(result: Result<(), Error>, (cmd, seen): &Fixture, what: &str) {
    assert!(matches!(result, Err(Error::Protocol(_))), "{what}: {result:?}");
    assert!(cmd.pairing().is_none(), "{what}: there is a pairing");
    assert_eq!(seen.borrow().pair_commands, 0, "{what}: PAIR was sent");
}

#[test]
fn ephemeral_pairing_is_refused_before_applet_3_2() {
    for version in [0x0102, 0x0200, 0x0202, 0x0300, 0x0301] {
        let mut card = selected(version);
        let result = card.0.auto_pair_with_secret_and_mode(&SECRET, pair_p2::EPHEMERAL);
        assert_refused(result, &card, &format!("applet {version:04x}"));
    }

    let mut card = selected(0x0301);
    let result = card.0.auto_pair_with_mode(PASSWORD, pair_p2::EPHEMERAL);
    assert_refused(result, &card, "with a password");
}

#[test]
fn ephemeral_pairing_is_refused_while_the_version_is_unknown() {
    for version in [0x0301, 0x0302] {
        let cards = [("no SELECT after INIT", set_up_since_select(version)), ("not set up", not_set_up(version))];
        for (state, mut card) in cards {
            let result = card.0.auto_pair_with_secret_and_mode(&SECRET, pair_p2::EPHEMERAL);
            assert_refused(result, &card, &format!("applet {version:04x}, {state}"));
        }
    }
}

#[test]
fn ephemeral_pairing_works_with_applet_3_2() {
    let (mut cmd, seen) = selected(0x0302);

    cmd.auto_pair_with_secret_and_mode(&SECRET, pair_p2::EPHEMERAL).expect("PAIR");

    assert_eq!(cmd.pairing().expect("paired").pairing_index(), EPHEMERAL_SLOT);
    assert_eq!(seen.borrow().paired_slots, [EPHEMERAL_SLOT]);

    let (mut cmd, seen) = selected(0x0302);

    cmd.auto_pair_with_mode(PASSWORD, pair_p2::EPHEMERAL).expect("PAIR with a password");

    assert_eq!(seen.borrow().paired_slots, [EPHEMERAL_SLOT]);
}

#[test]
fn other_modes_pair_with_any_applet() {
    for version in [0x0102, 0x0202, 0x0301, 0x0302] {
        for mode in [pair_p2::ANY, pair_p2::PERSISTENT] {
            for (mut cmd, seen) in [set_up_since_select(version), selected(version)] {
                let result = cmd.auto_pair_with_secret_and_mode(&SECRET, mode);

                result.unwrap_or_else(|e| panic!("applet {version:04x}, mode {mode}: {e}"));
                assert_eq!(seen.borrow().paired_slots, [0], "applet {version:04x}, mode {mode}");
            }
        }
    }
}
