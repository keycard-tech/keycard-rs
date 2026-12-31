//! SELECT against a scripted card: these tests need no reader.

use keycard_rs::{
    ApduCommand, ApduResponse, CardChannel, Error, KeycardCommandSet, SecureChannelV1,
    SecureChannelVersion,
};

/// The secp256k1 generator, uncompressed.
const KEY: [u8; 65] = [
    0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
    0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17,
    0x98, 0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08,
    0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4,
    0xb8,
];

/// A card that gives the same answer to every command.
struct Card(Vec<u8>);

impl CardChannel for Card {
    fn send(&mut self, _cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        ApduResponse::new(&self.0)
    }

    fn is_connected(&self) -> bool {
        true
    }
}

/// SELECT's answer from a 3.x card that is not set up.
fn not_set_up(key: &[u8]) -> Vec<u8> {
    let mut answer = vec![0x80, key.len() as u8];
    answer.extend_from_slice(key);
    answer.extend_from_slice(&[0x90, 0x00]);
    answer
}

/// SELECT's answer from a 3.2 card that is set up.
fn set_up(key: &[u8]) -> Vec<u8> {
    let mut info = vec![0x8f, 16];
    info.extend_from_slice(&[0x11; 16]);
    info.extend_from_slice(&[0x80, key.len() as u8]);
    info.extend_from_slice(key);
    info.extend_from_slice(&[0x02, 2, 3, 2, 0x02, 1, 5, 0x8e, 0, 0x8d, 1, 0x1f]);
    let mut answer = vec![0xa4, info.len() as u8];
    answer.extend(info);
    answer.extend_from_slice(&[0x90, 0x00]);
    answer
}

fn invalid_keys() -> [(&'static str, Vec<u8>); 3] {
    let mut prefix = KEY.to_vec();
    prefix[0] = 0xff;
    let mut off_curve = KEY.to_vec();
    off_curve[64] ^= 1;
    [
        ("an unknown prefix", prefix),
        ("a point off the curve", off_curve),
        ("a key cut short", KEY[..64].to_vec()),
    ]
}

fn is_invalid_key<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(Error::Protocol(message)) if message == "Invalid card public key")
}

#[test]
fn select_reports_an_invalid_card_key() {
    for (what, key) in invalid_keys() {
        for (card, answer) in [("not set up", not_set_up(&key)), ("set up", set_up(&key))] {
            let mut cmd = KeycardCommandSet::new(Card(answer));
            assert!(is_invalid_key(&cmd.select()), "{what}, card {card}");
        }
    }
}

#[test]
fn select_accepts_a_valid_card_key() {
    for (card, answer) in [("not set up", not_set_up(&KEY)), ("set up", set_up(&KEY))] {
        let mut cmd = KeycardCommandSet::new(Card(answer));
        cmd.select().unwrap_or_else(|e| panic!("card {card}: {e}"));
        assert_eq!(
            cmd.secure_channel_version(),
            Some(SecureChannelVersion::V1),
            "card {card}"
        );
        // INIT is encrypted with the secret SELECT derived from the key.
        if let Err(e) = cmd.init_with_secret("123456", None, "123456789012", &[0; 32], 0, 0) {
            panic!("card {card}: {e}");
        }
    }
}

#[test]
fn generate_secret_reports_an_invalid_card_key() {
    for (what, key) in invalid_keys() {
        let mut channel = SecureChannelV1::new();
        assert!(is_invalid_key(&channel.generate_secret(&key)), "{what}");
        assert!(channel.get_public_key().is_none(), "{what}");
    }
}

#[test]
fn generate_secret_keeps_the_secret_of_a_valid_card_key() {
    let mut channel = SecureChannelV1::new();
    channel.generate_secret(&KEY).unwrap();
    assert_eq!(channel.get_public_key().map(<[u8]>::len), Some(65));
    assert!(channel.one_shot_encrypt(&[0]).is_ok());
}
