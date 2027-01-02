//! `KeycardCommandSet::set_ndef` with a message that has its length in front and with one that has not,
//! in an open secure channel, against a card that takes the data as the applet of a given version does.

use std::cell::RefCell;
use std::rc::Rc;

use aes::cipher::{block_padding::Iso7816, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aes::Aes256;
use keycard_rs::constants::{ins, store_data_p1};
use keycard_rs::{ApduCommand, ApduResponse, CardChannel, Error, KeycardCommandSet, Pairing};
use sha2::{Digest, Sha512};

/// The secp256k1 generator, so that the secret shared with the host is the X of the host's key.
const KEY: [u8; 65] = [
    0x04, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
    0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17,
    0x98, 0x48, 0x3a, 0xda, 0x77, 0x26, 0xa3, 0xc4, 0x65, 0x5d, 0xa4, 0xfb, 0xfc, 0x0e, 0x11, 0x08,
    0xa8, 0xfd, 0x17, 0xb4, 0x48, 0xa6, 0x85, 0x54, 0x19, 0x9c, 0x47, 0xd0, 0x8f, 0xfb, 0x10, 0xd4,
    0xb8,
];
const PAIRING_KEY: [u8; 32] = [0x22; 32];
const SALT: [u8; 32] = [0x33; 32];

fn encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let mut buffer = data.to_vec();
    buffer.resize(data.len() + 16, 0);
    let cipher = cbc::Encryptor::<Aes256>::new_from_slices(key, iv).expect("key and IV");
    cipher.encrypt_padded::<Iso7816>(&mut buffer, data.len()).expect("room for the padding").to_vec()
}

fn decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let mut buffer = data.to_vec();
    let cipher = cbc::Decryptor::<Aes256>::new_from_slices(key, iv).expect("key and IV");
    cipher.decrypt_padded::<Iso7816>(&mut buffer).expect("padding").to_vec()
}

struct Card {
    version: u16,
    file: Rc<RefCell<Vec<u8>>>,
    encryption_key: [u8; 32],
    mac_key: [u8; 32],
    iv: [u8; 16],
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
        answer
    }

    fn open_secure_channel(&mut self, host_key: &[u8]) -> Vec<u8> {
        let keys = Sha512::digest([&host_key[1..33], &PAIRING_KEY, &SALT].concat());
        self.encryption_key.copy_from_slice(&keys[..32]);
        self.mac_key.copy_from_slice(&keys[32..]);
        self.iv = [0x44; 16];
        [&SALT[..], &self.iv].concat()
    }

    fn protected(&mut self, cmd: &ApduCommand) -> Vec<u8> {
        let (mac, data) = cmd.data().split_at(16);
        let data = decrypt(&self.encryption_key, &self.iv, data);
        let answer = match (cmd.ins(), cmd.p1()) {
            (ins::MUTUALLY_AUTHENTICATE, _) => [&data[..], &[0x90, 0x00]].concat(),
            (ins::SET_NDEF, 0) if self.version < 0x0300 => self.set_ndef(&data),
            (ins::STORE_DATA, store_data_p1::NDEF) if self.version >= 0x0300 => {
                self.store_ndef(cmd.p2(), &data)
            }
            other => panic!("unexpected command {other:02x?}"),
        };
        let answer = encrypt(&self.encryption_key, mac, &answer);
        let mut meta = [0; 16];
        meta[0] = answer.len() as u8 + 16;
        // The MAC is the last block before the padding.
        let blocks = encrypt(&self.mac_key, &[0; 16], &[&meta[..], &answer].concat());
        self.iv.copy_from_slice(&blocks[answer.len()..answer.len() + 16]);
        [&self.iv[..], &answer].concat()
    }

    fn set_ndef(&mut self, data: &[u8]) -> Vec<u8> {
        let mut file = data.to_vec();
        if data.len() < 2 || data[..2] != (data.len() as u16 - 2).to_be_bytes() {
            if self.version != 0x0202 {
                return vec![0x6a, 0x80];
            }
            // Applet 2.2 puts the length in front itself, but writes no more bytes than it got.
            file = with_length(data);
            file.truncate(data.len());
        }
        self.file.replace(file);
        vec![0x90, 0x00]
    }

    fn store_ndef(&mut self, p2: u8, data: &[u8]) -> Vec<u8> {
        let mut file = self.file.borrow_mut();
        file.truncate(p2 as usize * 4);
        file.extend_from_slice(data);
        vec![0x90, 0x00]
    }
}

impl CardChannel for Card {
    fn send(&mut self, cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        let mut answer = match cmd.ins() {
            0xa4 => self.select(),
            ins::OPEN_SECURE_CHANNEL => self.open_secure_channel(cmd.data()),
            _ => self.protected(cmd),
        };
        answer.extend_from_slice(&[0x90, 0x00]);
        ApduResponse::new(&answer)
    }

    fn is_connected(&self) -> bool {
        true
    }
}

/// Starts as an NDEF record does, with 0xd1, so its first two bytes are never its length.
fn message(len: usize) -> Vec<u8> {
    (0..len).map(|i| i as u8 ^ 0xd1).collect()
}

fn with_length(message: &[u8]) -> Vec<u8> {
    let mut file = (message.len() as u16).to_be_bytes().to_vec();
    file.extend_from_slice(message);
    file
}

fn opened(version: u16) -> (KeycardCommandSet, Rc<RefCell<Vec<u8>>>) {
    let file = Rc::<RefCell<Vec<u8>>>::default();
    let card =
        Card { version, file: file.clone(), encryption_key: [0; 32], mac_key: [0; 32], iv: [0; 16] };
    let mut cmd = KeycardCommandSet::new(card);
    cmd.select().expect("SELECT");
    cmd.set_pairing(Pairing::new(PAIRING_KEY, 0));
    cmd.auto_open_secure_channel().expect("OPEN SECURE CHANNEL");
    (cmd, file)
}

#[test]
fn set_ndef_stores_a_message_with_or_without_its_length() {
    let longest = [
        (0x0200, 221),
        (0x0201, 221),
        (0x0202, 221),
        (0x0300, 218),
        (0x0301, 218),
        (0x0302, 300),
    ];
    for (version, longest) in longest {
        let (mut cmd, file) = opened(version);
        // In the message of 210 bytes the second byte matches a length in front, the first does not.
        for len in [0, 1, 2, 100, 210, 218, 221, 300].into_iter().filter(|len| *len <= longest) {
            let message = message(len);
            for data in [message.clone(), with_length(&message)] {
                let case = format!("applet {version:04x}, {len} bytes, {} sent", data.len());
                file.replace(vec![0xff]);
                let answer = cmd.set_ndef(&data).unwrap_or_else(|e| panic!("{case}: {e}"));
                assert_eq!(answer.sw(), 0x9000, "{case}");
                assert!(*file.borrow() == with_length(&message), "{case}");
            }
        }
    }
}

#[test]
fn set_ndef_refuses_a_message_too_long_for_an_applet_before_3_0() {
    for version in [0x0200, 0x0201, 0x0202] {
        let (mut cmd, file) = opened(version);
        for len in [222, 223, 224, 1000] {
            let message = message(len);
            for data in [message.clone(), with_length(&message)] {
                let case = format!("applet {version:04x}, {len} bytes, {} sent", data.len());
                file.replace(vec![0xff]);
                let result = cmd.set_ndef(&data);
                assert!(matches!(result, Err(Error::InvalidArgument(_))), "{case}: {result:?}");
                assert_eq!(*file.borrow(), [0xff], "{case}: the file changed");
            }
        }
    }
}
