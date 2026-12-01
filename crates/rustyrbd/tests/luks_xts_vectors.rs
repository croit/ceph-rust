// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Fixed LUKS AES-XTS ciphertext vectors.
//!
//! The table was produced by the implementation that preceded the move of the 32-byte-key and
//! equal-halves paths from RustCrypto (`aes` 0.9.3 + `xts-mode` 0.6.0) to the in-repo `xts` crate
//! (2026-11-13), so it pins the exact bytes of every supported volume-key length and both data-unit
//! sizes independently of the current cipher backend. A 512-byte data unit is stored as the whole
//! ciphertext; a 4096-byte unit as the SHA-256 of it, which keeps the table readable.
//!
//! The plaintext of every vector is a fixed pattern, byte `i` being `(i * 7 + 11) as u8`, and the
//! tweak is the LUKS `xts-plain64` one for the recorded sector number.
//!
//! The last test runs the IEEE 1619-2007 Annex B vector 4 (XTS-AES-128 over a 512-byte data unit)
//! through the same API, which pins the sector-to-tweak mapping against the standard.

use rustyrbd::luks::AesXts;
use sha2::{Digest, Sha256};

/// Which volume key a vector uses.
#[derive(Debug, Clone, Copy)]
enum Key {
    /// 32-byte key, AES-128-XTS: bytes `0, 1, 2, ... 31`.
    Aes128,
    /// 64-byte key with independent halves, AES-256-XTS: bytes `0, 1, 2, ... 63`.
    Aes256,
    /// 64-byte key whose halves are equal (a degenerate legacy key): all bytes `7`.
    EqualHalves,
}

impl Key {
    fn bytes(self) -> Vec<u8> {
        match self {
            Self::Aes128 => (0..32u8).collect(),
            Self::Aes256 => (0..64u8).collect(),
            Self::EqualHalves => vec![7; 64],
        }
    }
}

/// Expected ciphertext of one data unit: the whole unit, or its SHA-256 for a 4 KiB unit.
enum Expected {
    Full(&'static str),
    Sha256(&'static str),
}

/// Plaintext of every vector: byte `i` is `(i * 7 + 11) as u8`.
fn plaintext(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(11))
        .collect()
}

/// One data unit: `(key, data unit size, first sector, expected ciphertext)`.
const UNITS: &[(Key, usize, u64, Expected)] = &[
    (
        Key::Aes128,
        512,
        0,
        Expected::Full(concat!(
            "31139b7877881245244873d8304c59811617afd24a5b982e334e03e167419c35",
            "2cd5880c9ef054cf30e093b0462013920bf4d95cd462f3ce7dd5c103abb9b52d",
            "374eefc432371f3327155614fec73a98f39ad723bfe0c235c94594b42896674f",
            "cc27a2ed2c0705c5deea7641767eeb3d795382e8b595a060e00f5309df9cfa75",
            "c0590eae8d88820231e48c06c8a5f667afda140dc5084dd849914e5585a84689",
            "eb410f2affc947ccad4acaedcffeb9a39074d7ac47d0cfa059ed41c9498d4cc9",
            "c341faab7f349331638b3e1728adfc764fa179bc7ed17ae06a6f4864599db12f",
            "4dbc3ce9023b8b77a7f74d92939e927fd40b433198fb4a1be44014969cfd13cf",
            "4ecc7775a8cf96d2f8f7e9f46693d99b8a0e3687f151b28ac7c99b2f1ee02832",
            "a8b99190bad7504534ed06108cbec87e2be9e5a9a1c963d7f66c2a0e1cb18888",
            "0773c73b63d712b2dc6c9944482c175dae8536576921f17c1bd3c85140883733",
            "4a3a1aa39ceed9f8f07c123d229e5ea5ddf3f380fc00cdd7c3309d62b246c027",
            "f08f136f1110c788c76f7f73142a27da64250e34293041f97adfcd77a757f96b",
            "40dd8483616c5ea5810fd4fc4d5bb841e741ef43ae2a4e1a7446bfa7d2d3d7ff",
            "9cf3133e3a7173d640b8d6f18bdd65d9a5bb6dd041a9793f191248906f602fdb",
            "ed75465613a38fa27031d4ec5959e070d1676db8663661a886598cfe9c80f868",
        )),
    ),
    (
        Key::Aes128,
        512,
        1,
        Expected::Full(concat!(
            "275bfff82740c373356d28acc39295cfc2606b5ac7b5dc20c5dfb5c8ccdf9c89",
            "e141e3b9562fdcc787474d6d3dacaeaa99b7ab356629be16c7f50f94615da3fa",
            "26dac450a9381599e58324a69fb577709660812ea276e0e5c867d6c6da66ac24",
            "9fdd3fab624c5f988ac7677f6490153bcab2f9bab9f3c7a3b3b4f3cf66897127",
            "109ecdfb01819b1e92af543900f72ca6cdb768daca91c26577b727d1f8113416",
            "96ed5b73705c30119f8bc0a4d4e10469057cffc5e882f2903112c48fe97eb3ed",
            "60986d43e492d56f53d7db49c6cb72705d3fde32ddd2f9b41aca7646bf1042cc",
            "46250d82833a3683f601e307ebbc3ce31186ca95339cb7641e60137fd8873ff3",
            "1f3923710b9724bb6fa96b197f11b5b85a882d57856f528a1af7e99afd1541ce",
            "153fbee8177431b5fea5f65fa06e9bf6ae1e73c3f33fccbdddeaa1dc48c8b2d6",
            "5191f649ece4f0cbeb5fe8ddcf28e2c61cfd80a1dff2a91c6772a47c7941a604",
            "11ecf420795077825b73cf68efa129e459f73202dacf5c5cbe475e0a2b5074c7",
            "7db8ab3c23412779cf7028ab2c00dc81bbbd4a5470cd04c4586c4e195674e8d4",
            "9c4ceb3a9777b102383ca095abded18a0f8c6e100cb2b765361eb943a1dbaace",
            "ab26d459b2b1bde2f43699c2b3820dcca78f9cb1503a4305b475896a69943b55",
            "e1f669a956d34d19000bbd884c4a74d1d1f0e4c62da402e2487ef42e67821d1a",
        )),
    ),
    (
        Key::Aes128,
        512,
        4294967297,
        Expected::Full(concat!(
            "25f20d83062c9520bc35f07703196a6b3d2ad352861d697dcd7889bd0911d29e",
            "2d8fffb0f6330b79709fc05ce50a35948d28b89961b52ca1283ba76e81020d0c",
            "31adc9950d5d6c14dfa504839d44a674edb0ceefa3f3025943f229c86714092f",
            "b36c13083ad37a3d15d7c722799d4b5c05093ad6070d0c7e69bd608633370bb0",
            "e11429b48621b7e02d1f6e689328df9d9bf86f6911f9cee68ebc045ecad18611",
            "973509294c72d41a5f3a0c10186dfd748c8d011b4d9c5d2c2776ff56fca11cf7",
            "d32dd99b040827acdafba391296526b451aac84754628468d642b9182d148afe",
            "66323773f0ef740cb17d729b60019c17246b0e0fa156c957bbe17c0ec3603fa6",
            "fd8efb8dbaebe6177739a1a44693b692cfe12dd5d5614f7941f5290469cb0fbf",
            "994badccf572bc6eb6929f30557122bbaf9e6ce551d828ce6318bbeb15fc1910",
            "bdd1e23c99e5f025620556e73c410e6af609a04fd3751950931d34336e19f12c",
            "7993b346346926f75975cfd031810465d6c8bf88467d6fb046dfcf212e9803bf",
            "849c51b764b0726959ea4d36f1308a8e5f54298cf5707739bd4be4856283f1ca",
            "2429d21b4d670a9d5020379729767fe854eb21d796050948d8c77ad10c3531de",
            "02649ac4e1574b007e257d5a2abc801e5b416b56d886311b83d39fd6bacedb5e",
            "352193c86bff18c8c417c7a2ccdfab559f8774b6914f3823745523f84ce698de",
        )),
    ),
    (
        Key::Aes128,
        4096,
        5,
        Expected::Sha256("cb42e3eead2644a81c6551b4de6040f88a7caae496c5c3ec0467a6a06553dde0"),
    ),
    (
        Key::Aes128,
        4096,
        18446744073709551614,
        Expected::Sha256("35852bd677073c70084ad39488097ba4c71fbad0327580b4192f8c815477c232"),
    ),
    (
        Key::Aes256,
        512,
        0,
        Expected::Full(concat!(
            "679dac8410ee60e9449123004c64317aa6d33f62aa31a9c32d9ddc55bee46e89",
            "3c405a57d5a0353272a8c4109af74e1fbe85c9d0b8a64273bf690e45d2a2977e",
            "9430699d59912374b366c0933c9e7e5906faf9338640bd76b14a8daec2fb65b9",
            "da420fcfbb2d57a57bb134ac205accb31847e8be8c69a9d722ff57b2d5c75a7d",
            "c44d71dcd12b9812eda1adeb98dd959767949b18f9adf9a5ce907b3938171f58",
            "5e12dd9c6153e1553b2b8e5b3363df57e483ee7c3287f9f058487130824b42b1",
            "0cad56627a2da533a3842543016caba39180643fc8b4d25f0502c8f21dc610ac",
            "875e1d8d3b7c1ba6527b36d8abc8265526353fda14f79421526b0cac4fcf0ba1",
            "6f160d18252581bf89576d539c727e1ca60b5d1bbddbf1f5ced3f3becb002cd9",
            "1aeca035f4b1d9d22a627fa175c5d28933c9d7f163140bfa10cd13d22e20e943",
            "804c5d23fd3f197419aafa35e685151edb7dae5eb9d3cb42cb41c2dab250c409",
            "831596dfdbff282e5f9fa50699b7bf7210cd49230d5093ed86becfea91fc0931",
            "7db42af196c9798fbbb4a2dd1272e141d356125957be000064566f0574301184",
            "a05b22e66182d9a4ea9d3b82e57d6af9f1d5d8258f3d59739c7b393a6bb7a255",
            "9633cfe8f03bdf1bc41eb2fd349b71d875ac56d5effc8d2cd387c721229d1332",
            "64a1b398b16dcdb6afd8bd9840030d6af78fcef55c0fc68250c9e9ebebb9ddb4",
        )),
    ),
    (
        Key::Aes256,
        512,
        3735928559,
        Expected::Full(concat!(
            "54442c31ed4369c5086ab80610d28e659f5923b7445859a481292bfdb6a2a91c",
            "3ed998b3eaf4695adbe800b5912ada42bca3a20b34f051a907bdb33ccf6fadb2",
            "77980775658452802a9d34d25ea356a7aee54de20de4cc184795be87f90c97ce",
            "7b8f5842a16aa926e133f0aa224e0b0262f52acb6818de96c3ee2cd567825990",
            "a85395639a7ef044d9d9ff3e5666df37e714835c89634e586a06917a08a08c20",
            "d4cf4c71ff61ffad906dd363108207da3c71dac76a99d57a3387a88c163d101d",
            "6f9bf08217771cd63a7f6290e1febfddcf8dc4db2c3f67d9ff2d9944d852bdf9",
            "04066f062938d122af353896dbc72c86468652d9f25cc4a1c787895b13df560f",
            "b744d8d688146af040f38d6f1feba57cb1939be3db11a98278c968e2b9b84606",
            "82ab72fddbb6540d6b2558e666efbe7dc2aaec85e75ba57f2af930898cb3d3a0",
            "62ebdb11d78645f6062c5b14cfad80faa234b109ad7df9eb12a766f9830af10f",
            "c07ed2f90abc83604db465de08833faa32d06bbc3152326b10fbba2553264bea",
            "55b0d3e83c1e94e2e1293795163369df4055e4f2857e0ff9727ae5a3e9cb10e2",
            "2ed12a3259d7b09f484a02a2eab227ab3b05923bf6c8f432ffd6ea0597375d9e",
            "5b25c679b2f8dd3464ff71ab6e3c9e8b1d1ae6557487e71466fec8b53f259f04",
            "4ddf882cdab16e7819ef92449d360e11ee75f4f3131020fb0386e020a52cc7e1",
        )),
    ),
    (
        Key::Aes256,
        4096,
        7,
        Expected::Sha256("e108de8c87d18c6c3a8791235ca492a8b1c66b2e6f5f0d123f9aeef100c4cc01"),
    ),
    (
        Key::EqualHalves,
        512,
        3,
        Expected::Full(concat!(
            "3a2b994714b6d548b3b4daa19f299275a9de43f39fa0ca03676d92544f0d9d6c",
            "8e36d9a733918693c4cc5adf2a167031d384549c901b97074b8b202dc24f1c0b",
            "ca961c2a38145a2c462088f69e9941cf3ac6e37ec67a7a726b3508449a71b6c1",
            "43b5f59d527259c08ffeb8443569ea775415458ad056072d11d991359cd1718e",
            "1845a44deb8c9dc25dadf2736083fce20cbc0e291b7098ef10b02cae41431391",
            "0dea4a214c9ca141338ad3a32d7445a38d47e61035ef816dd138a1ab595cc83c",
            "9212e6ff2750f461952644901fafeaef1d7a49894fe3972206f7915de8a3337c",
            "bbc60adaaace3b3e1350fa24e5da20625c345dfdc0d239c644456875562f9938",
            "7b6d3f299eaf2ee30f9342ce8b6ec4916eaabd204ac4c4881f36b6740002654c",
            "c598fd92040d295e66e9e11eb93d8c5c122b08aa8c09a16d02ed8880b8524141",
            "2f4e44c0753a5fca4b045884e29b0981a58519b5c6a78fca6f08336c5694ac55",
            "f211e7b8c476388840e1cb2aeb71ea7071030a5d27a1023bf393dda6d3be9fee",
            "35896e92df2ce483395897526bcc2abb9aa25f0691b770830c53a97ac8ece95f",
            "71947bfe5b2831ed63e30c8e497e5fdb8df1ee4ca6457ee71d39d72555e6db0b",
            "c473fc8a2fcc9867a86648035089d9724287958de031e050d5f290269e33da7e",
            "35537e6170d92ab28a5133497932695ced895839f97d8e965ea1a9b38dc0ef38",
        )),
    ),
    (
        Key::EqualHalves,
        4096,
        0,
        Expected::Sha256("4a98fc5f48b61c121feed2be7a80d7442aca6a2660d52439a0ee2e638b12c849"),
    ),
];

/// One block fragment inside a data unit: `(key, data unit size, payload offset, length,
/// ciphertext)`.
const FRAGMENTS: &[(Key, usize, u64, usize, &str)] = &[
    (
        Key::Aes128,
        4096,
        528,
        32,
        "edbec92aa0569f901f78ff8e798ea7961a1d50b2e47059e37d9c3112aa16d991",
    ),
    (
        Key::Aes256,
        4096,
        4080,
        16,
        "149ef13338c84c6ead724065094b12af",
    ),
    (
        Key::EqualHalves,
        512,
        256,
        32,
        "74c6b92f90a32ad49523200bae394b545f6757e47ed427117e3ad21a34feffa1",
    ),
];

/// Encrypting the fixed plaintext produces exactly the recorded ciphertext, for every key length
/// and both data-unit sizes, and decrypting it again inverts the vector.
#[test]
fn fixed_ciphertexts_match() {
    for (key, unit, sector, expected) in UNITS {
        let xts = AesXts::new(&key.bytes(), *unit).unwrap();
        let mut data = plaintext(*unit);
        xts.apply(&mut data, *sector, false).unwrap();
        match expected {
            Expected::Full(ciphertext) => assert_eq!(
                data,
                unhex(ciphertext),
                "{key:?}, {unit}-byte unit at sector {sector}"
            ),
            Expected::Sha256(digest) => assert_eq!(
                hex(&Sha256::digest(&data)),
                *digest,
                "{key:?}, {unit}-byte unit at sector {sector}"
            ),
        }
        xts.apply(&mut data, *sector, true).unwrap();
        assert_eq!(data, plaintext(*unit), "decrypt inverts the vector");
    }
}

/// A fragment transformed at its payload offset matches the recorded ciphertext, so the block
/// offset inside a data unit keeps that unit's tweak.
#[test]
fn fixed_block_fragments_match() {
    for (key, unit, offset, length, ciphertext) in FRAGMENTS {
        let xts = AesXts::new(&key.bytes(), *unit).unwrap();
        let mut data = plaintext(*length);
        xts.apply_blocks(&mut data, *offset, false).unwrap();
        assert_eq!(
            data,
            unhex(ciphertext),
            "{key:?}, {unit}-byte unit, fragment at {offset}"
        );
        xts.apply_blocks(&mut data, *offset, true).unwrap();
        assert_eq!(data, plaintext(*length), "decrypt inverts the fragment");
    }
}

/// IEEE 1619-2007 Annex B vector 4: XTS-AES-128 over a 512-byte data unit with data unit sequence
/// number 0, i.e. LUKS sector 0 of a 512-byte-sector image.
#[test]
fn ieee_1619_xts_aes_128_vector_through_luks() {
    let key = unhex(IEEE_128_KEY);
    let plaintext = unhex(IEEE_128_PLAINTEXT);
    let ciphertext = unhex(IEEE_128_CIPHERTEXT);
    let xts = AesXts::new(&key, 512).unwrap();

    let mut unit = plaintext.clone();
    xts.apply(&mut unit, 0, false).unwrap();
    assert_eq!(unit, ciphertext, "encrypt must match the standard");
    xts.apply(&mut unit, 0, true).unwrap();
    assert_eq!(unit, plaintext, "decrypt must invert the standard");
}

/// Decode a lowercase hex string.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("not a lowercase hex digit"),
            };
            (digit(pair[0]) << 4) | digit(pair[1])
        })
        .collect()
}

/// Encode bytes as lowercase hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Key of the IEEE 1619-2007 Annex B vector 4 (XTS-AES-128, 32 bytes of key material).
const IEEE_128_KEY: &str = "2718281828459045235360287471352631415926535897932384626433832795";

/// Plaintext of the IEEE 1619-2007 Annex B vector 4 (one 512-byte data unit).
const IEEE_128_PLAINTEXT: &str = concat!(
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf",
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f",
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf",
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
);

/// Ciphertext of the IEEE 1619-2007 Annex B vector 4.
const IEEE_128_CIPHERTEXT: &str = concat!(
    "27a7479befa1d476489f308cd4cfa6e2a96e4bbe3208ff25287dd3819616e89c",
    "c78cf7f5e543445f8333d8fa7f56000005279fa5d8b5e4ad40e736ddb4d35412",
    "328063fd2aab53e5ea1e0a9f332500a5df9487d07a5c92cc512c8866c7e860ce",
    "93fdf166a24912b422976146ae20ce846bb7dc9ba94a767aaef20c0d61ad0265",
    "5ea92dc4c4e41a8952c651d33174be51a10c421110e6d81588ede82103a252d8",
    "a750e8768defffed9122810aaeb99f9172af82b604dc4b8e51bcb08235a6f434",
    "1332e4ca60482a4ba1a03b3e65008fc5da76b70bf1690db4eae29c5f1badd03c",
    "5ccf2a55d705ddcd86d449511ceb7ec30bf12b1fa35b913f9f747a8afd1b130e",
    "94bff94effd01a91735ca1726acd0b197c4e5b03393697e126826fb6bbde8ecc",
    "1e08298516e2c9ed03ff3c1b7860f6de76d4cecd94c8119855ef5297ca67e9f3",
    "e7ff72b1e99785ca0a7e7720c5b36dc6d72cac9574c8cbbc2f801e23e56fd344",
    "b07f22154beba0f08ce8891e643ed995c94d9a69c9f1b5f499027a78572aeebd",
    "74d20cc39881c213ee770b1010e4bea718846977ae119f7a023ab58cca0ad752",
    "afe656bb3c17256a9f6e9bf19fdd5a38fc82bbe872c5539edb609ef4f79c203e",
    "bb140f2e583cb2ad15b4aa5b655016a8449277dbd477ef2c8d6c017db738b18d",
    "eb4a427d1923ce3ff262735779a418f20a282df920147beabe421ee5319d0568",
);
