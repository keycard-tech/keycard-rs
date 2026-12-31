//! `SecureChannelV1::auto_unpair` against a card that answers UNPAIR with a fixed status word.

use keycard_rs::constants::ins;
use keycard_rs::{
    ApduCommand, ApduResponse, CardChannel, Error, Pairing, SecureChannel, SecureChannelV1,
};

const SLOT: u8 = 3;

struct Card {
    sw: u16,
    received: Vec<(u8, u8, u8, u8, Vec<u8>)>,
}

impl CardChannel for Card {
    fn send(&mut self, cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        self.received
            .push((cmd.cla(), cmd.ins(), cmd.p1(), cmd.p2(), cmd.data().to_vec()));
        ApduResponse::new(&self.sw.to_be_bytes())
    }

    fn is_connected(&self) -> bool {
        true
    }
}

fn auto_unpair(sw: u16) -> Result<(), Error> {
    let mut card = Card { sw, received: Vec::new() };
    let mut secure_channel = SecureChannelV1::new();
    secure_channel.set_pairing(Pairing::new([0x11; 32], SLOT));

    let result = secure_channel.auto_unpair(&mut card);

    assert_eq!(card.received, [(0x80, ins::UNPAIR, SLOT, 0, vec![])]);
    result
}

#[test]
fn auto_unpair_reports_a_refused_unpair() {
    // What applet 3.2 answers: PIN not verified or no secure channel, wrong MAC, no such slot.
    for sw in [0x6985, 0x6982, 0x6a86] {
        match auto_unpair(sw) {
            Err(Error::Apdu(e)) => assert_eq!(e.sw(), sw),
            other => panic!("UNPAIR answered {sw:04x}, auto_unpair returned {other:?}"),
        }
    }
}

#[test]
fn auto_unpair_succeeds_when_the_card_unpairs() {
    auto_unpair(0x9000).expect("UNPAIR answered 9000");
}
