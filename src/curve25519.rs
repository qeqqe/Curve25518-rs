use std::sync::LazyLock;

use num_bigint::{BigInt, Sign};

static MODULO: LazyLock<BigInt> =
    LazyLock::new(|| BigInt::from(2u32).pow(255) - BigInt::from(19u32));

// (A - 2) / 4
static A24: LazyLock<BigInt> = LazyLock::new(|| BigInt::from(121665));

pub struct Curve25519;

impl Curve25519 {
    pub fn modulo() -> &'static BigInt {
        &MODULO
    }

    pub fn get_shared_secret(private: &[u8; 32], public: &BigInt) -> BigInt {
        let scalar = Self::clamp_key(private);
        Self::montgomery_ladder(&scalar, public)
    }

    pub fn get_public_key(private_key: &[u8; 32]) -> BigInt {
        let scalar = Self::clamp_key(private_key);

        let base_u = BigInt::from(9);

        Self::montgomery_ladder(&scalar, &base_u)
    }

    pub fn montgomery_ladder(scalar: &BigInt, base: &BigInt) -> BigInt {
        let p = Self::modulo();
        let a24 = &*A24;

        let mut x2 = BigInt::from(1u32);
        let mut z2 = BigInt::from(0u32);
        let mut x3 = base.clone();
        let mut z3 = BigInt::from(1u32);
        let mut swap = false;

        for t in (0..255usize).rev() {
            let bit = ((scalar >> t) & BigInt::from(1u32)) == BigInt::from(1u32);

            swap ^= bit;
            if swap {
                std::mem::swap(&mut x2, &mut x3);
                std::mem::swap(&mut z2, &mut z3);
            }
            swap = bit;

            // differential addition + doubling (RFC 7748)
            let a = (&x2 + &z2) % p;
            let aa = (&a * &a) % p;
            let b = (p + &x2 - &z2) % p; // p+ so no negative BigInt
            let bb = (&b * &b) % p;
            let e = (p + &aa - &bb) % p;
            let c = (&x3 + &z3) % p;
            let d = (p + &x3 - &z3) % p;
            let da = (&d * &a) % p;
            let cb = (&c * &b) % p;

            let da_plus_cb = (&da + &cb) % p;
            let da_minus_cb = (p + &da - &cb) % p;

            // (n+1)*P
            x3 = (&da_plus_cb * &da_plus_cb) % p;
            z3 = (base * &da_minus_cb * &da_minus_cb) % p; // x_1 stays fixed as base

            // n*P update (doubling)
            x2 = (&aa * &bb) % p;
            let inner = (&aa + a24 * &e) % p;
            z2 = (&e * &inner) % p;
        }

        if swap {
            std::mem::swap(&mut x2, &mut x3);
            std::mem::swap(&mut z2, &mut z3);
        }

        // recover affine, x2 / z2 = x2 * z2^(p-2) mod p
        // z2^(p-2) is the mod inverse of z2
        let z_inv = z2.modpow(&(p - BigInt::from(2u32)), p);
        (&x2 * &z_inv) % p
    }

    fn clamp_key(key: &[u8; 32]) -> BigInt {
        let mut clamped_key = *key;

        // cofactor of Curve25519 is 8,
        // to avoid the malicious mini clock attack
        // we clamp the bottom bits to force the lowest
        // bits of the private key to be zero and which mathematically
        // guarantees that the private key is a multiple of 8.
        clamped_key[0] &= 248;

        // this makes sure that the private key is strictly less than 2^255.
        clamped_key[31] &= 127;

        // this forces the 255th bit to be 1. this prevents timing
        // side-channel attacks.
        clamped_key[31] |= 64;

        BigInt::from_bytes_le(Sign::Plus, &clamped_key)
    }
}
