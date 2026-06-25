mod curve25519;

use curve25519::Curve25519;
use rand::RngCore;

fn main() {
    let mut private_key_a = [0u8; 32];
    let mut private_key_b = [0u8; 32];

    rand::thread_rng().fill_bytes(&mut private_key_a);
    rand::thread_rng().fill_bytes(&mut private_key_b);

    let public_key_a = Curve25519::get_public_key(&private_key_a);
    let public_key_b = Curve25519::get_public_key(&private_key_b);

    let shared_a = Curve25519::get_shared_secret(&private_key_a, &public_key_b);
    let shared_b = Curve25519::get_shared_secret(&private_key_b, &public_key_a);

    assert_eq!(shared_a, shared_b)
}
