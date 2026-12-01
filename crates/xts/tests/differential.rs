// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Fixed differential vectors for [`xts::Xts256`] and [`xts::Xts`].
//!
//! The table was produced with the RustCrypto `aes` 0.9.3 + `xts-mode` 0.6.0 reference
//! implementation before this crate dropped those dev-dependencies (2026-11-13), so it pins the
//! exact ciphertext of the data path independently of the crate's own code. It replaces the
//! property test that cross-checked against the reference at run time.

use sha2::{Digest, Sha256};
use xts::{Xts, Xts256};

/// Plaintext of every vector: byte `i` is `(i * 7 + 11) as u8`.
fn plaintext(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(11))
        .collect()
}

/// Key of the AES-256-XTS vectors: byte `i` is `(i * 3 + 1) as u8`.
fn key256() -> [u8; 64] {
    let mut key = [0u8; 64];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(3).wrapping_add(1);
    }
    key
}

/// Key of the AES-128-XTS vectors: byte `i` is `(i * 3 + 1) as u8`.
fn key128() -> [u8; 32] {
    let mut key = [0u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(3).wrapping_add(1);
    }
    key
}

/// Expected ciphertext of one data unit: the whole unit, or its SHA-256 for a 4 KiB unit so the
/// table stays readable.
enum Expected {
    Full(&'static str),
    Sha256(&'static str),
}

/// AES-256-XTS through AWS-LC's own XTS cipher: `(sector size, tweak, expected)`.
const AES256: &[(usize, u128, Expected)] = &[
    (
        512,
        0x0000_0000_0000_0000_0000_0000_0000_0000,
        Expected::Full(concat!(
            "76d5c5007bd91e63ba2e3f572bf6dd5b17fab13c6068184aa934692f925ac0ee",
            "41182007aeb97b0fc8ab3e0a7b5ef281e2ab49f58770736af22810957adc236b",
            "32c1fb1e27d546c96c3d291d19a2eaef0389aa64ad6dc747a5074d7fd438ac55",
            "c4b4479cf956e0081bcc981d18615db41d8288ad5fd5d533eabc6e935e6bef15",
            "41c455b2b34ada2b544a85ed85bfc725a04847afdaf6ad83de4e3dc54f16bf48",
            "7fe3771671f291241807da9be7060d2885400894c68b23dde1c7c319d96855fb",
            "cbd63186555627f71f691969e83a0fa772bd5fb719792a7885fb47aca7560d9f",
            "a0ae98a0f3f51b813f2d484b463c0e7b3ef5abd51e66ccd94c1828be291bdcba",
            "5ee101ba26bf830b88f713bb13d23785e12de9ba45c5ffaba6d47bfd8e9007d0",
            "0ce37b9dbbbf4a7407d63d611244084d1ccfd965763742537f946842f16c47d8",
            "d6a3a396aa285241e54fc684211684b7d4250950ab37f66486c717cd9931d583",
            "44768d19a8025b563ceabf6c6a622171f95a99162a46748c4c0cc84ae21c63e3",
            "2742c42e96bcf192db1f27673cb2ccedd0540fecd60940814643bcdebdde6c22",
            "f6f27aa95a43cced4937bd6117d066e64604f770c08072c3d057a115e019ca09",
            "8ca2ebdf30348450a025229ae8bcc6d4c8f4cfae40164e806339f8706463a3ae",
            "9c85a177a00730eda5d93332477db41920648faf9aecd87751f5037ee273e3a0",
        )),
    ),
    (
        512,
        0x0000_0000_0000_0000_0000_0000_0000_0001,
        Expected::Full(concat!(
            "fb9d2889c744989a114bcf2f3f92c1b1e30c6e0d8a781ef5a44d1f4776193093",
            "bc473ac6fc95347712b0ddbfd2f6ee8099b6f3838464d80fd5bbf467f373b67e",
            "835b3be37d5513a7bd8e4801b94ef1b21a7c8ed7e75204308006a4ae35cad64e",
            "b8fecc136f7347ab4d4b3f500115278a4bcfa0ab31a3284b019bc4caee221363",
            "8c125d04746960165fb945c2e57a1b8bbc7df252338a2001640aa039d3c65ea7",
            "3f3b6453950af2f880f18cf8f949ee137ca36e981f1bfdc17d1321fdfcb6497f",
            "ff6a09bc37e9c0cbd747809c2a4611eca92e0ca19f75e4008c7000d09bf384c9",
            "98710ccad016b4d35ec81decc7b4d1bf3911d76ec592a6f83e317c573488a27e",
            "5fa1063d09605205ef5de09f4c9df7734c421a72391dc5470695a6c8c9ad0449",
            "bed8ea9cbb5393a20abac2df622767fff61557b920e26750d17d534bbdde8034",
            "b4476319c3c85d51de9e591952929afc054b0f19deaee30bf7ca6e976d08b4fa",
            "4851ce7f95997ad3a8b97cb0a973c3956a66ffe33a4ba40b6900af669b696c14",
            "220ef7f292d8402ccb675f1c6b45a9064886463db8f8f9b9aade8ac00b1acf1d",
            "9523b1966e7f7eec2a5b685203047ae20ea0fe86f93318235f49ad7705c048d3",
            "4053d1158a693ffcf736f39b5f2fdc7d1ffa66547a8edb44fba341c2a7bbda7b",
            "9bb91cd9257798640a5a9c974cd0e84838a0e48cc9f93198b03782315b40b481",
        )),
    ),
    (
        512,
        0x0123_4567_89ab_cdef_0123_4567_89ab_cdef,
        Expected::Full(concat!(
            "bde976c71af3640051f3520d0cd791a4401e6e34e369712428694c1303da41e0",
            "3a7499af1439660378f9aa725f9a9c0d4a0a2d99d1ad0c6221ffbe69a3ba33b4",
            "4c87fe79644f9914b0ca9c9a0196922258ac309b995fdc804abaa05516dad0f8",
            "a2069c9d2c38eb16c3d0b65a9b97c689450ccdd9a5cbd63b5077cbd96c4fd55d",
            "4aaf1d6b9311fdbd56b879c36d0704f6010a67afa7b7cce4e991e93822c11bbe",
            "c464b005fd83f27cc9aefb291ccba9c85f56504046ceed7bb4fc7cd71604b893",
            "5fd8279555331e596d647c4d08b95382426dc6400c8b0558fb35b75229b3c957",
            "5c56ce31e7fc8971b3582f141b15913a26aedb168297d4ec60de187d77dd0e6c",
            "b942e8ac41f0a222c5a6f3f97321dd046b759816fe9ad10d3b51bf25008674e8",
            "222488a16477caec53d63a64431d645e17fac9dd1e83093c75c7a27da8e7f393",
            "f59530c3693ec2667c862bc97e4d5800c8f91d25b69466813dd9056522367ec7",
            "4d91e95fcc81bcfd8cc4613f7cbf33f4d304ce564ec0564d0a59ba03cae138b7",
            "6368a3259fefdf9b7ab215e31184164c53db70e84f7f67815bd5f39d4fc7050a",
            "e24c73af1a18cd4c1683bbb227add3c7b9fa47aacf386b580bbef6e732ecd3e5",
            "5d9f89770e9a509efee42abca619af1480ca7642e0a47cea8225383f31ec6942",
            "0df910b39f1133644a4ea38adbdb7b1d81b2587eee0de7067edc3360b10eab06",
        )),
    ),
    (
        4096,
        0x0000_0000_0000_0000_0000_0000_0000_0007,
        Expected::Sha256("58c4b6162182df0befaceca6fe10472c0f44edfabe40c4f64e065a020be7bed5"),
    ),
    (
        4096,
        0xffff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
        Expected::Sha256("33789728b18760d125886ae4a851c560056c84dea366ed91c3d5f644e9a75bce"),
    ),
];

/// The same two sector sizes round-trip through [`Xts`] for both key lengths.
#[test]
fn xts_round_trips_both_key_sizes() {
    for key in [&key128()[..], &key256()[..]] {
        let xts = Xts::new(key).unwrap();
        for sector_size in [512usize, 4096] {
            let mut buf = plaintext(sector_size * 3);
            let expected = buf.clone();
            for index in 0..3 {
                let unit = &mut buf[index * sector_size..(index + 1) * sector_size];
                xts.encrypt_sector(unit, 0x1234 + index as u128).unwrap();
            }
            assert_ne!(buf, expected, "{}-byte key, {sector_size}", key.len());
            for index in 0..3 {
                let unit = &mut buf[index * sector_size..(index + 1) * sector_size];
                xts.decrypt_sector(unit, 0x1234 + index as u128).unwrap();
            }
            assert_eq!(buf, expected, "{}-byte key, {sector_size}", key.len());
        }
    }
}

/// A block fragment gets the tweak its position inside the data unit has, so a fragmented
/// transform equals the same bytes of a whole-unit transform.
#[test]
fn xts_fragments_match_whole_units() {
    for key in [&key128()[..], &key256()[..]] {
        let xts = Xts::new(key).unwrap();
        let mut whole = plaintext(4096);
        xts.encrypt_sector(&mut whole, 11).unwrap();
        for (offset, len) in [(0usize, 16usize), (512, 48), (1024, 1024), (4080, 16)] {
            let mut fragment = plaintext(4096)[offset..offset + len].to_vec();
            xts.crypt_blocks(&mut fragment, 11, offset / 16, false)
                .unwrap();
            assert_eq!(
                fragment,
                whole[offset..offset + len],
                "offset {offset}, length {len}"
            );
        }
    }
}

/// Key lengths other than 32 and 64 bytes are refused; equal halves are accepted, because that is
/// the degenerate legacy key the reference exists for.
#[test]
fn xts_key_validation() {
    assert!(matches!(
        Xts::new(&[0u8; 16][..]),
        Err(xts::Error::BadKeySize)
    ));
    assert!(matches!(
        Xts::new(&[0u8; 48][..]),
        Err(xts::Error::BadKeySize)
    ));
    assert!(matches!(
        Xts::new(&[0u8; 65][..]),
        Err(xts::Error::BadKeySize)
    ));
    let mut key = [0u8; 64];
    key[..32].fill(0x11);
    key[32..].fill(0x11);
    assert!(Xts::new(&key).is_ok());
}

/// A data unit must be a whole, non-empty number of AES blocks.
#[test]
fn xts_length_validation() {
    let xts = Xts::new(&key128()).unwrap();
    assert_eq!(xts.encrypt_sector(&mut [], 0), Err(xts::Error::BadLength));
    assert_eq!(
        xts.encrypt_sector(&mut [0u8; 15], 0),
        Err(xts::Error::BadLength)
    );
    assert_eq!(
        xts.crypt_blocks(&mut [0u8; 16], 0, 0, true),
        Ok(()),
        "one AES block is a valid run"
    );
}

/// The AES-256-XTS vectors match AWS-LC's own XTS cipher byte for byte.
#[test]
fn aes256_vectors_match() {
    let xts = Xts256::new(&key256()).unwrap();
    for (sector_size, tweak, expected) in AES256 {
        let mut unit = plaintext(*sector_size);
        xts.encrypt_sector(&mut unit, *tweak).unwrap();
        match expected {
            Expected::Full(ciphertext) => assert_eq!(
                unit,
                unhex(ciphertext),
                "AES-256-XTS, {sector_size}-byte unit, tweak {tweak:#034x}"
            ),
            Expected::Sha256(digest) => assert_eq!(
                hex(&Sha256::digest(&unit)),
                *digest,
                "AES-256-XTS, {sector_size}-byte unit, tweak {tweak:#034x}"
            ),
        }
        xts.decrypt_sector(&mut unit, *tweak).unwrap();
        assert_eq!(unit, plaintext(*sector_size), "decrypt inverts the vector");
    }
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
