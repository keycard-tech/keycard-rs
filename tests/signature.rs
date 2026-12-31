//! SIGN answers in the legacy format, for signatures whose r or s is short.

use keycard_rs::parsing::RecoverableSignature;
use keycard_rs::Error;

/// The public key of the private key `01` repeated 32 times, uncompressed.
const PUBLIC_KEY: &str = "041b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f\
                          70beaf8f588b541507fed6a642c5ab42dfdf8120a7f639de5122d47a69a8e8d1";

/// RFC 6979 signatures by that key: the case, the hash, r, s and the recovery id.
const SIGNATURES: [(&str, &str, &str, &str, i32); 7] = [
    (
        "r and s of 32 bytes",
        "df3f619804a92fdb4057192dc43dd748ea778adc52bc498ce80524c014b81119",
        "544677df3a29dc2251f2aa1e3e4050a58b645f863f21a8418998f35e5814e668",
        "77ec0968fce695363e4e7bd74d9913bb0f50bbe87849727f97857e6d2ddb2076",
        0,
    ),
    (
        "r with its high bit set",
        "88185d128d9922e0e6bcd32b07b6c7f20f27968eab447a1d8d1cdf250f79f7d3",
        "b30c30b4f78d49c4c648013c9aabd34f68c73e171c99db03b95bea1a2dbecc64",
        "444676f0c1b89fbb3c09e866aaf72dc5c25120bf83f4119529bc45cc1884f78c",
        1,
    ),
    (
        "s of 31 bytes",
        "8e00d1c0c8ffe94540e534e256d4589be3e3865dc0559a732697aef38a364e83",
        "89080d49cf9af7fade03e83d5633efaa514802f79deaf7fa685e85daeb0b29ac",
        "00e9173a058395577e01a0031afef62e3a51927ca901bdaf7f226a8334af2ee7",
        1,
    ),
    (
        "r of 31 bytes",
        "0f5cc0e80468235d918de5ce5a1e1dca9196c8b01c6b5da1f0d100d8f3942223",
        "00512717b7234217b2200341f9f1cf349b78bdd74bb34aa313d97baf0ddfb352",
        "7c0968e9c9fd1653e36316fd4a437619368e50d44f46cf16ae84c68d897abb30",
        0,
    ),
    (
        "r and s of 31 bytes",
        "3c7a9531d72b7d0b0b8c5355dad092232a7298d23b483feda3b9b909fe5710fb",
        "006bfff46c7de6331f9f428a466791aeae8481a9c889b9efe41135b7ed1e0c0e",
        "008c01f9d048bf3b3792f0e5a01779d05d8344484810e4dcec2e6be8150904d6",
        0,
    ),
    (
        "s of 30 bytes",
        "161d8f8d4e28fef109da23ffe1bc4b1292d27eda659fb69f637ab181aa4e3ec2",
        "3fceb9f99aaea830883e91d1a90f23bcfd237988fbe7d58ac4ef8df2334ad527",
        "000050aa91b1152942302957487716984f590388f142f36839e02f64705b2bd8",
        1,
    ),
    (
        "r of 30 bytes",
        "1e823c8c0b685354fb3a6d2bbb5b5555386e559bb5756a3f4fd94b2ff4ab7c1f",
        "0000b7a4c487b8f6d293b651cd67ec4e671766a4270900c515b40c6a1b5fed2d",
        "56941946b091e1bec3b21e057689ae8034a21e7f75bd741a20cccb969d79415b",
        0,
    ),
];

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

/// A DER INTEGER: no leading zeros, but one before a set high bit.
fn minimal(uint: &[u8]) -> Vec<u8> {
    let start = uint.iter().position(|&b| b != 0).unwrap_or(uint.len() - 1);
    let mut value = uint[start..].to_vec();
    if value[0] & 0x80 != 0 {
        value.insert(0, 0);
    }
    let mut der = vec![0x02, value.len() as u8];
    der.extend(value);
    der
}

/// The applet writes an s it negated over all 32 bytes, leading zeros kept.
fn full_width(uint: &[u8]) -> Vec<u8> {
    let mut der = vec![0x02, uint.len() as u8];
    der.extend_from_slice(uint);
    der
}

/// SIGN's answer in the legacy format, from r and s as INTEGERs.
fn answer(public_key: &[u8], r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut template = vec![0x80, public_key.len() as u8];
    template.extend_from_slice(public_key);
    template.extend_from_slice(&[0x30, (r.len() + s.len()) as u8]);
    template.extend_from_slice(r);
    template.extend_from_slice(s);
    let mut answer = vec![0xa0, 0x81, template.len() as u8];
    answer.extend(template);
    answer
}

#[test]
fn a_legacy_signature_is_parsed_whatever_the_length_of_r_and_s() {
    let public_key = bytes(PUBLIC_KEY);
    for (what, hash, r, s, rec_id) in SIGNATURES {
        let (hash, r, s) = (bytes(hash), bytes(r), bytes(s));
        for (form, s_integer) in [("minimal", minimal(&s)), ("full width", full_width(&s))] {
            let what = format!("{what}, s {form}");
            let answer = answer(&public_key, &minimal(&r), &s_integer);
            let parsed = RecoverableSignature::from_card_response(&hash, &answer)
                .unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(parsed.public_key(), public_key, "{what}");
            assert_eq!(parsed.r(), r, "{what}");
            assert_eq!(parsed.s(), s, "{what}");
            assert_eq!(parsed.rec_id(), rec_id, "{what}");
        }
    }
}

#[test]
fn a_legacy_signature_that_does_not_fit_is_refused() {
    let public_key = bytes(PUBLIC_KEY);
    let (_, hash, r, s, _) = SIGNATURES[0];
    let (hash, r, s) = (bytes(hash), bytes(r), bytes(s));
    let mut other_hash = hash.clone();
    other_hash[0] ^= 1;
    let (long_r, long_s) = ([&[0x01], &r[..]].concat(), [&[0x01], &s[..]].concat());
    let zero = vec![0];
    for (what, hash, r, s) in [
        ("another hash", &other_hash, &r, &s),
        ("an r of 33 bytes", &hash, &long_r, &s),
        ("an s of 33 bytes", &hash, &r, &long_s),
        ("a zero r", &hash, &zero, &s),
        ("a zero s", &hash, &r, &zero),
    ] {
        let answer = answer(&public_key, &minimal(r), &minimal(s));
        let parsed = RecoverableSignature::from_card_response(hash, &answer);
        assert!(matches!(parsed, Err(Error::Crypto(_))), "{what}");
    }
}
