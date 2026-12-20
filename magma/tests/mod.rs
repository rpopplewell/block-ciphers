//! Test vectors are from libgcrypt (`tests/basic.c`), converted to big-endian byte order
use cipher::{BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit, consts::U8};
use hex_literal::hex;
use magma::{Gost89CryptoProA, Gost89CryptoProB, Gost89CryptoProC, Gost89CryptoProD, Gost89Test};

const KEY: [u8; 32] = hex!(
    "84838281888786858C8B8A89808F8E8D"
    "D4D3D2D1D8D7D6D5DCDBDAD9D0DFDEDD"
);
const PT: [u8; 8] = hex!("0807060504030201");

fn check<C: KeyInit + BlockCipherEncrypt + BlockCipherDecrypt + BlockSizeUser<BlockSize = U8>>(
    ct: [u8; 8],
) {
    let cipher = C::new_from_slice(&KEY).unwrap();
    let mut block = PT.into();
    cipher.encrypt_block(&mut block);
    assert_eq!(&ct, block.as_slice());
    cipher.decrypt_block(&mut block);
    assert_eq!(&PT, block.as_slice());
}

#[test]
fn test_sbox() {
    check::<Gost89Test>(hex!("D560F2F77F2AD5CE"));
}

#[test]
fn cryptopro_a() {
    check::<Gost89CryptoProA>(hex!("17C948DCAE848166"));
}

#[test]
fn cryptopro_b() {
    check::<Gost89CryptoProB>(hex!("F2B0747B1481EEDB"));
}

#[test]
fn cryptopro_c() {
    check::<Gost89CryptoProC>(hex!("0EB8EE0A9D85A331"));
}

#[test]
fn cryptopro_d() {
    check::<Gost89CryptoProD>(hex!("D1CB73210B3E32B1"));
}
