//! Commands of different lengths through an open `SecureChannelV2`.

use std::cell::RefCell;
use std::rc::Rc;

use aes::Aes128;
use ccm::aead::{Aead, KeyInit, Nonce};
use ccm::Ccm;
use hkdf::Hkdf;
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{PublicKey, SecretKey};
use keycard_rs::constants::{get_status_p1, ins, store_data_p1};
use keycard_rs::{
    ApduCommand, ApduResponse, CardChannel, Error, KeycardCommandSet, SecureChannel, SecureChannelV2,
};
use sha2::{Digest, Sha256};
use typenum::consts::{U13, U8};

type Aes128Ccm = Ccm<Aes128, U8, U13>;

const LABEL: &[u8] = b"sc_v2_ccm";
/// The x-coordinate of the secp256k1 generator.
const GENERATOR_X: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

fn identity() -> SigningKey {
    SigningKey::from_slice(&[0x55; 32]).unwrap()
}

fn identity_public_key() -> [u8; 33] {
    identity().verifying_key().to_sec1_point(true).as_bytes().try_into().unwrap()
}

/// The card's side of an open channel.
struct Session {
    host_to_card: Aes128Ccm,
    card_to_host: Aes128Ccm,
    commands: u8,
}

#[derive(Default)]
struct Received {
    commands: usize,
    /// The data of each command the card could decrypt.
    data: Vec<Vec<u8>>,
}

struct Card {
    session: Option<Session>,
    received: Rc<RefCell<Received>>,
}

impl Card {
    fn select(&self) -> Vec<u8> {
        let mut info = vec![0x02, 2, 4, 0, 0x8c, 1, 0x13, 0x8e, 0, 0x8d, 1, 0x1f, 0x8a, 98];
        info.extend_from_slice(&identity_public_key());
        // Any r, s and v that give a CA key will do: the identity is whitelisted.
        info.extend_from_slice(&GENERATOR_X);
        info.extend_from_slice(&[0; 31]);
        info.extend_from_slice(&[1, 0]);
        let mut answer = vec![0xa4, info.len() as u8];
        answer.extend(info);
        answer
    }

    fn open(&mut self, data: &[u8]) -> Vec<u8> {
        let (salt, host) = data.split_at(32);
        let key = SecretKey::from_slice(&[0x66; 32]).unwrap();
        let card = key.public_key().to_sec1_point(false);
        let host_key = PublicKey::from_sec1_bytes(host).unwrap();
        let shared = k256::ecdh::diffie_hellman(key.to_nonzero_scalar(), host_key.as_affine());
        let mut keys = [0; 32];
        Hkdf::<Sha256>::new(Some(salt), shared.raw_secret_bytes()).expand(LABEL, &mut keys).unwrap();
        self.session = Some(Session {
            host_to_card: Aes128Ccm::new_from_slice(&keys[..16]).unwrap(),
            card_to_host: Aes128Ccm::new_from_slice(&keys[16..]).unwrap(),
            commands: 0,
        });
        let transcript = Sha256::digest([LABEL, salt, host, card.as_bytes()].concat());
        let signature: Signature = identity().sign_prehash(&transcript).unwrap();
        [card.as_bytes(), signature.to_der().as_bytes()].concat()
    }

    fn secured(&mut self, data: &[u8]) -> Vec<u8> {
        let session = self.session.as_mut().expect("the channel is open");
        let mut nonce = Nonce::<Aes128Ccm>::default();
        nonce[12] = session.commands;
        session.commands += 1;
        let inner = session.host_to_card.decrypt(&nonce, data).expect("CCM tag");
        assert_eq!(inner[4] as usize, inner.len() - 5);
        self.received.borrow_mut().data.push(inner[5..].to_vec());
        session.card_to_host.encrypt(&nonce, &[0x90, 0x00][..]).unwrap()
    }
}

impl CardChannel for Card {
    fn send(&mut self, cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        self.received.borrow_mut().commands += 1;
        if cmd.data().len() != cmd.serialize()[4] as usize {
            return ApduResponse::new(&[0x67, 0x00]);
        }
        let mut answer = match cmd.ins() {
            0xa4 => self.select(),
            ins::OPEN_SECURE_CHANNEL => self.open(cmd.data()),
            ins::SECURED_APDU => self.secured(cmd.data()),
            other => panic!("unexpected command {other:02x}"),
        };
        answer.extend_from_slice(&[0x90, 0x00]);
        ApduResponse::new(&answer)
    }

    fn is_connected(&self) -> bool {
        true
    }
}

#[test]
fn a_payload_too_long_for_one_apdu_is_refused_and_the_channel_stays_open() {
    let received = Rc::<RefCell<Received>>::default();
    let card = Card { session: None, received: received.clone() };
    let mut cmd = KeycardCommandSet::new_with_cas(card, vec![], vec![identity_public_key()]);
    cmd.select().expect("SELECT");
    cmd.auto_open_secure_channel().expect("OPEN SECURE CHANNEL");

    // Applet 4.0 takes 247 bytes of plaintext, 5 of them header.
    for len in [0, 1, 127, 241, 242, 243, 247, 248, 250, 255, 256, 1000] {
        let data = vec![0x5a; len];
        received.replace(Received::default());

        let result = cmd.store_data(&data, store_data_p1::NDEF);

        if len <= 242 {
            assert_eq!(result.expect("STORE DATA").sw(), 0x9000, "{len} bytes");
            assert_eq!(received.borrow().data, [data], "{len} bytes");
        } else {
            assert!(matches!(result, Err(Error::InvalidArgument(_))), "{len} bytes: {result:?}");
            assert_eq!(received.borrow().commands, 0, "{len} bytes");
        }
        let status = cmd.get_status(get_status_p1::APPLICATION);
        assert_eq!(status.expect("GET STATUS").sw(), 0x9000, "after {len} bytes");
    }
}

#[test]
fn a_payload_in_clear_may_fill_the_apdu() {
    let mut channel = SecureChannelV2::new(vec![], vec![]);
    let data = [0x5a; 255];

    let cmd = channel.protected_command(0x80, ins::STORE_DATA, store_data_p1::NDEF, 0, &data);

    assert_eq!(cmd.expect("no channel was opened").data(), data);
}
