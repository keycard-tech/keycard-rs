//! `SecureChannelV1::unpair_others` against a card with a given number of pairing slots.

use keycard_rs::constants::ins;
use keycard_rs::{
    ApduCommand, ApduResponse, CardChannel, Error, Pairing, SecureChannel, SecureChannelV1,
};

struct Card {
    paired: Vec<bool>,
    pin_verified: bool,
    unpair_p1: Vec<u8>,
}

impl CardChannel for Card {
    fn send(&mut self, cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        assert_eq!((cmd.cla(), cmd.ins(), cmd.p2()), (0x80, ins::UNPAIR, 0));
        assert!(cmd.data().is_empty());
        self.unpair_p1.push(cmd.p1());
        let sw: u16 = match self.paired.get_mut(cmd.p1() as usize) {
            _ if !self.pin_verified => 0x6985,
            Some(paired) => {
                *paired = false;
                0x9000
            }
            None => 0x6a86,
        };
        ApduResponse::new(&sw.to_be_bytes())
    }

    fn is_connected(&self) -> bool {
        true
    }
}

fn unpair_others(slots: u8, own: u8, pin_verified: bool) -> (Result<(), Error>, Card) {
    let mut card = Card { paired: vec![true; slots as usize], pin_verified, unpair_p1: Vec::new() };
    let mut secure_channel = SecureChannelV1::new();
    secure_channel.set_pairing(Pairing::new([0x11; 32], own));

    let result = secure_channel.unpair_others(&mut card);

    (result, card)
}

#[test]
fn unpair_others_unpairs_all_other_slots_of_the_card() {
    // 5 slots up to applet 3.1.0, 100 in 3.1.1 and 3.1.2, 10 in 3.2; 127 is the most a signed slot count allows.
    for (slots, own) in [(5, 0), (5, 4), (10, 0), (10, 6), (10, 9), (100, 0), (100, 99), (127, 0)] {
        let (result, card) = unpair_others(slots, own, true);

        result.unwrap_or_else(|e| panic!("{slots} slots, own slot {own}: {e:?}"));
        let still_paired: Vec<u8> = (0..slots).filter(|slot| card.paired[*slot as usize]).collect();
        let own_slot: Vec<u8> = (0..slots).filter(|slot| *slot == own).collect();
        assert_eq!(still_paired, own_slot, "{slots} slots, own slot {own}: slots still paired");
        // One UNPAIR past the last slot is how the end is found.
        let highest = card.unpair_p1.iter().max();
        assert!(highest <= Some(&slots), "{slots} slots, own slot {own}: UNPAIR sent for {highest:?}");
    }
}

#[test]
fn unpair_others_reports_a_refused_unpair() {
    let (result, card) = unpair_others(10, 0, false);

    match result {
        Err(Error::Apdu(e)) => assert_eq!(e.sw(), 0x6985),
        other => panic!("UNPAIR answered 6985, unpair_others returned {other:?}"),
    }
    assert_eq!(card.unpair_p1, [1]);
}
