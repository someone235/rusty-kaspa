//! Variable-time BIP340 verification on public inputs with BMI2/ADX point arithmetic.
use super::CHALLENGE;
use ruint::{
    aliases::{U256, U512},
    uint,
};
use secp256k1::{Message, Parity, PublicKey, SECP256K1, Scalar, XOnlyPublicKey, constants, schnorr::Signature};
use sha2::Digest;
use std::sync::LazyLock;

// s2n-bignum uses fully reduced coordinates in four little-endian 64-bit words.
type Field = [u64; 4];
const ZERO: Field = [0; 4];
const ONE: Field = [1, 0, 0, 0];
const P: U256 = uint!(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F_U256);
const N: U256 = uint!(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141_U256);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Affine {
    x: Field,
    y: Field,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Jacobian {
    x: Field,
    y: Field,
    z: Field,
}

unsafe extern "C" {
    fn kaspa_schnorr_secp256k1_jdouble(out: *mut Jacobian, point: *const Jacobian);
    fn kaspa_schnorr_secp256k1_jmixadd(out: *mut Jacobian, a: *const Jacobian, b: *const Affine);
    fn kaspa_schnorr_bignum_sqr_p256k1(out: *mut Field, a: *const Field);
    fn kaspa_schnorr_bignum_mul_p256k1(out: *mut Field, a: *const Field, b: *const Field);
    fn kaspa_schnorr_bignum_modinv(n: u64, out: *mut Field, a: *const Field, p: *const Field, scratch: *mut u64);
}

fn multiply(a: &Field, b: &Field) -> Field {
    let mut result = ZERO;
    // All public entry points guard the assembly with the BMI2 and ADX feature checks.
    unsafe { kaspa_schnorr_bignum_mul_p256k1(&mut result, a, b) };
    result
}

fn square_n<const COUNT: usize>(mut value: Field) -> Field {
    let point = std::ptr::from_mut(&mut value);
    for _ in 0..COUNT {
        unsafe { kaspa_schnorr_bignum_sqr_p256k1(point, point) };
    }
    value
}

pub(super) fn parse_key(bytes: &[u8; 32]) -> Result<XOnlyPublicKey, secp256k1::Error> {
    debug_assert!(supported());
    let x = U256::from_be_bytes(*bytes);
    if x >= P {
        return Err(secp256k1::Error::InvalidPublicKey);
    }
    let x = x.into_limbs();
    let a = U256::from_limbs(multiply(&square_n::<1>(x), &x)).add_mod(U256::from(7), P).into_limbs();
    // For p = 3 mod 4 the square root is a^((p+1)/4). The exponent has runs
    // of 223, 22, and 2 one bits. tN is a^(2^N-1).
    let t2 = multiply(&square_n::<1>(a), &a);
    let t3 = multiply(&square_n::<1>(t2), &a);
    let t6 = multiply(&square_n::<3>(t3), &t3);
    let t9 = multiply(&square_n::<3>(t6), &t3);
    let t11 = multiply(&square_n::<2>(t9), &t2);
    let t22 = multiply(&square_n::<11>(t11), &t11);
    let t44 = multiply(&square_n::<22>(t22), &t22);
    let t88 = multiply(&square_n::<44>(t44), &t44);
    let t176 = multiply(&square_n::<88>(t88), &t88);
    let t220 = multiply(&square_n::<44>(t176), &t44);
    let t223 = multiply(&square_n::<3>(t220), &t3);
    let t = multiply(&square_n::<23>(t223), &t22);
    let y = square_n::<2>(multiply(&square_n::<6>(t), &t2));
    // Libsecp validates the uncompressed point (including the curve equation) and
    // converts either choice of square root to the standard x-only representation.
    let mut encoded = [4; 65];
    encoded[1..33].copy_from_slice(bytes);
    encoded[33..].copy_from_slice(&U256::from_limbs(y).to_be_bytes::<32>());
    PublicKey::from_slice(&encoded).map(|point| point.x_only_public_key().0)
}

fn inverse(a: &Field) -> Field {
    debug_assert_ne!(*a, ZERO);
    let mut result = ZERO;
    let mut scratch = [0; 12]; // Three words of scratch for each word of the modulus.
    unsafe { kaspa_schnorr_bignum_modinv(4, &mut result, a, &P.into_limbs(), scratch.as_mut_ptr()) };
    result
}

fn batch_inverse(values: &mut [Field]) {
    if values.is_empty() {
        return;
    }
    let mut product = ONE;
    let prefixes: Vec<_> = values
        .iter()
        .map(|value| {
            let previous = product;
            product = multiply(&product, value);
            previous
        })
        .collect();
    let mut reciprocal = inverse(&product);
    for (value, prefix) in values.iter_mut().zip(prefixes).rev() {
        let next = multiply(&reciprocal, value);
        *value = multiply(&reciprocal, &prefix);
        reciprocal = next;
    }
}

impl Affine {
    fn from_key(key: PublicKey) -> Self {
        let bytes = key.serialize_uncompressed();
        Self { x: U256::from_be_slice(&bytes[1..33]).into_limbs(), y: U256::from_be_slice(&bytes[33..]).into_limbs() }
    }

    fn negate(self) -> Self {
        // A finite secp256k1 point has nonzero y (the group has odd prime order).
        Self { x: self.x, y: (P - U256::from_limbs(self.y)).into_limbs() }
    }

    fn endomorphism(self) -> Self {
        const BETA: Field = uint!(0x7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee_U256).into_limbs();
        Self { x: multiply(&self.x, &BETA), y: self.y }
    }

    fn jacobian(self) -> Jacobian {
        Jacobian { x: self.x, y: self.y, z: ONE }
    }
}

impl Jacobian {
    fn double(&mut self) {
        let point = std::ptr::from_mut(self);
        // s2n supports the input/output alias. The caller maintains z != 0.
        unsafe { kaspa_schnorr_secp256k1_jdouble(point, point) };
    }

    fn add(&mut self, other: &Affine) -> Option<()> {
        let point = std::ptr::from_mut(self);
        unsafe { kaspa_schnorr_secp256k1_jmixadd(point, point, other) };
        // For nonzero input z, jmixadd computes z' = z * (other.x * z² - x).
        // A zero result detects *both* exceptional cases of the mixed-add formula
        // (equal or inverse points). Repeat the check with libsecp's complete routine.
        (self.z != ZERO).then_some(())
    }

    fn affine(&self, inverse_z: Field) -> Affine {
        let squared = multiply(&inverse_z, &inverse_z);
        Affine { x: multiply(&self.x, &squared), y: multiply(&self.y, &multiply(&squared, &inverse_z)) }
    }
}

// Compute P, 3P, ..., 15P using just one inversion. In coordinates where 2P has
// denominator 1, the successive increments are all mixed adds. Rescale each odd
// multiple by both its denominator and the coordinate change in the same inversion.
struct OddMultiples {
    points: [Jacobian; 8],
    prefixes: [Field; 8],
    denominator: Field,
}

impl OddMultiples {
    fn new(point: Affine) -> Option<Self> {
        let mut double = point.jacobian();
        double.double();
        let squared = multiply(&double.z, &double.z);
        let cubed = multiply(&squared, &double.z);
        let two = Affine { x: double.x, y: double.y };
        let mut odd = Affine { x: multiply(&point.x, &squared), y: multiply(&point.y, &cubed) }.jacobian();
        let mut product = ONE;
        let mut points = [Jacobian::default(); 8];
        let mut prefixes = [ZERO; 8];
        for i in 0..8 {
            points[i] = odd;
            prefixes[i] = product;
            product = multiply(&product, &odd.z);
            if i < 7 {
                odd.add(&two)?;
            }
        }
        Some(Self { points, prefixes, denominator: multiply(&product, &double.z) })
    }

    fn affine(self, mut inverse_product: Field) -> [Affine; 8] {
        let mut table = [Affine::default(); 8];
        for i in (0..8).rev() {
            table[i] = self.points[i].affine(multiply(&inverse_product, &self.prefixes[i]));
            inverse_product = multiply(&inverse_product, &self.points[i].z);
        }
        table
    }
}

const GENERATOR_WIDTH: u32 = 13;
static GENERATOR_TABLES: LazyLock<[Vec<Affine>; 2]> = LazyLock::new(|| {
    let x = XOnlyPublicKey::from_slice(&constants::GENERATOR_X).expect("secp256k1 generator");
    let g = PublicKey::from_x_only_public_key(x, Parity::Even);
    let mut power = [0; 32];
    power[15] = 1;
    let high = g.mul_tweak(SECP256K1, &Scalar::from_be_bytes(power).unwrap()).unwrap();
    [g, high].map(|base| {
        // Advance in Jacobian coordinates. Normalize each group of 32 points with a
        // single inversion, keeping the one-time setup and its scratch space small.
        let two = Affine::from_key(base.combine(&base).unwrap());
        let mut odd = Affine::from_key(base).jacobian();
        let count = 1 << (GENERATOR_WIDTH - 2);
        let mut table = Vec::with_capacity(count);
        let mut points = [Jacobian::default(); 32];
        for _ in 0..count / points.len() {
            for point in &mut points {
                *point = odd;
                odd.add(&two).expect("bounded nonzero generator multiple");
            }
            let mut inverses = points.map(|point| point.z);
            batch_inverse(&mut inverses);
            table.extend(points.iter().zip(inverses).map(|(point, zi)| point.affine(zi)));
        }
        table
    })
});

// GLV decomposition. (A,-B) and (A+B,A) form a lattice basis with determinant n.
// Rounding the inverse-basis coordinates yields a representative (u,v) satisfying
// kP = uP + v*phi(P), with |u| and |v| both below 2^128.
fn split(k: U256) -> Option<[(u128, bool); 2]> {
    const A: U256 = uint!(0x3086d221a7d46bcde86c90e49284eb15_U256);
    const B: U256 = uint!(0xe4437ed6010e88286f547fa90abfe4c3_U256);
    let rounded = |a| {
        let x: U512 = k.widening_mul(a);
        U256::wrapping_from((x + U512::from(N >> 1)) / U512::from(N))
    };
    let c = rounded(A);
    let d = rounded(B);
    let parts =
        [k.wrapping_sub(c.wrapping_mul(A)).wrapping_sub(d.wrapping_mul(A + B)), c.wrapping_mul(B).wrapping_sub(d.wrapping_mul(A))];
    let mut out = [(0, false); 2];
    for (position, value) in out.iter_mut().zip(parts) {
        let negative = value.bit(255);
        let absolute = if negative { value.wrapping_neg() } else { value };
        *position = (absolute.try_into().ok()?, negative);
    }
    Some(out)
}

fn signed_digits(mut value: u128, negative: bool, width: u32) -> [i16; 129] {
    let mut digits = [0; 129];
    let mut position = 0;
    let radix = 1u16 << width;
    while value != 0 {
        let zeros = value.trailing_zeros();
        position += zeros as usize;
        value >>= zeros;
        let bits = value as u16 & (radix - 1);
        let carry = bits >= radix / 2;
        let digit = if carry { bits as i16 - radix as i16 } else { bits as i16 };
        digits[position] = if negative { -digit } else { digit };
        value = (value >> width) + u128::from(carry);
        position += width as usize;
    }
    digits
}

pub(super) fn supported() -> bool {
    is_x86_feature_detected!("bmi2") && is_x86_feature_detected!("adx")
}

type Digits = [[i16; 129]; 4];

fn signature_digits(signature: &Signature, message: &Message, encoding: &[u8; 32]) -> Option<Digits> {
    let (r, s) = signature.as_ref().split_at(32);
    let s = U256::from_be_slice(s);
    if s >= N {
        return None;
    }
    let challenge = CHALLENGE.clone().chain_update(r).chain_update(encoding).chain_update(message.as_ref()).finalize();
    let e = U256::from_be_slice(&challenge);
    let [(a, negative_a), (b, negative_b)] = split(if e >= N { e - N } else { e })?;
    Some([
        signed_digits(a, !negative_a, 5),
        signed_digits(b, !negative_b, 5),
        signed_digits(s.wrapping_to(), false, GENERATOR_WIDTH),
        signed_digits((s >> 128_usize).wrapping_to(), false, GENERATOR_WIDTH),
    ])
}

fn calculate_point(digits: &Digits, table: [Affine; 8]) -> Option<Jacobian> {
    let transformed = table.map(Affine::endomorphism);
    let tables: [&[Affine]; 4] = [&table, &transformed, &GENERATOR_TABLES[0], &GENERATOR_TABLES[1]];
    let mut accumulator: Option<Jacobian> = None;
    for i in (0..129).rev() {
        if let Some(point) = &mut accumulator {
            point.double();
        }
        for (digits, table) in digits.iter().zip(tables) {
            let digit = digits[i];
            if digit != 0 {
                let term = table[(digit.unsigned_abs() >> 1) as usize];
                let term = if digit < 0 { term.negate() } else { term };
                if let Some(point) = &mut accumulator {
                    point.add(&term)?;
                } else {
                    accumulator = Some(term.jacobian());
                }
            }
        }
    }
    accumulator
}

fn matches_r(point: Jacobian, inverse_z: Field, signature: &Signature) -> bool {
    let affine = point.affine(inverse_z);
    affine.y[0] & 1 == 0 && U256::from_limbs(affine.x).to_be_bytes::<32>() == signature.as_ref()[..32]
}

fn prepare_key(key: &XOnlyPublicKey) -> Option<OddMultiples> {
    OddMultiples::new(Affine::from_key(PublicKey::from_x_only_public_key(*key, Parity::Even)))
}

pub(super) fn try_verify(signature: &Signature, message: &Message, key: &XOnlyPublicKey, encoding: &[u8; 32]) -> Option<bool> {
    if !supported() {
        return None;
    }
    let digits = signature_digits(signature, message, encoding)?;
    let key = prepare_key(key)?;
    let zi = inverse(&key.denominator);
    let result = calculate_point(&digits, key.affine(zi))?;
    Some(matches_r(result, inverse(&result.z), signature))
}

/// Invert the independent nonzero denominators in two passes over the group. Each
/// signature retains its own point equation and its own final x/parity comparison.
pub(super) fn verify_many(checks: &[super::ParsedCheck<'_>]) -> Vec<Option<bool>> {
    debug_assert!(supported());
    let mut results = vec![None; checks.len()];
    let prepared: Vec<_> = checks
        .iter()
        .enumerate()
        .filter_map(|(i, c)| {
            let digits = signature_digits(&c.signature, &c.message, &c.check.key)?;
            Some((i, digits, prepare_key(&c.key)?))
        })
        .collect();
    let mut denominators: Vec<_> = prepared.iter().map(|(_, _, key)| key.denominator).collect();
    batch_inverse(&mut denominators);
    let points: Vec<_> = prepared
        .into_iter()
        .zip(denominators.iter())
        .filter_map(|((i, digits, key), zi)| Some((i, calculate_point(&digits, key.affine(*zi))?)))
        .collect();
    denominators.clear();
    denominators.extend(points.iter().map(|(_, point)| point.z));
    batch_inverse(&mut denominators);
    for ((i, point), zi) in points.into_iter().zip(denominators) {
        results[i] = Some(matches_r(point, zi, &checks[i].signature));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Keypair, SecretKey};
    use sha2::Sha256;

    #[test]
    fn exact_x_only_point_decoding() {
        if !supported() {
            return;
        }
        for x in (0..1024u32).map(|i| <[u8; 32]>::from(Sha256::digest(i.to_le_bytes()))).chain([
            [0; 32],
            constants::GENERATOR_X,
            P.to_be_bytes(),
            (P - U256::ONE).to_be_bytes(),
            [255; 32],
        ]) {
            assert_eq!(parse_key(&x), XOnlyPublicKey::from_slice(&x));
        }
    }

    #[test]
    fn differential_verification_with_distinct_keys() {
        if !is_x86_feature_detected!("bmi2") || !is_x86_feature_detected!("adx") {
            return;
        }
        for i in 0..512u32 {
            let seed = Sha256::digest(i.to_le_bytes());
            let pair = Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&seed).unwrap());
            let key = pair.x_only_public_key().0;
            let encoding = key.serialize();
            let mut digest: [u8; 32] = Sha256::digest(seed).into();
            let message = Message::from_digest(digest);
            let sig = SECP256K1.sign_schnorr_no_aux_rand(&message, &pair);
            assert_eq!(try_verify(&sig, &message, &key, &encoding), Some(true));

            let mut altered = sig.serialize();
            altered[i as usize % 64] ^= 1 << (i / 64);
            let altered = Signature::from_slice(&altered).unwrap();
            digest[0] ^= 1;
            for (sig, msg) in [(altered, message), (sig, Message::from_digest(digest))] {
                assert_eq!(try_verify(&sig, &msg, &key, &encoding), Some(sig.verify(&msg, &key).is_ok()));
            }
        }
    }

    #[test]
    fn exceptional_mixed_additions_request_complete_verification() {
        if !is_x86_feature_detected!("bmi2") || !is_x86_feature_detected!("adx") {
            return;
        }
        let g = GENERATOR_TABLES[0][0];
        assert!(g.jacobian().add(&g).is_none());
        assert!(g.jacobian().add(&g.negate()).is_none());
    }

    #[test]
    fn glv_reconstructs_the_scalar_at_boundaries() {
        const LAMBDA: U256 = uint!(0x5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72_U256);
        let partition = U256::ONE << 128usize;
        for k in [U256::ZERO, U256::ONE, partition - U256::ONE, partition, partition + U256::ONE, LAMBDA, N >> 1, N - U256::ONE] {
            let [a, b] = split(k).unwrap().map(|(x, negative)| {
                let x = U256::from(x);
                if negative { N - x } else { x }
            });
            assert_eq!(a.add_mod(b.mul_mod(LAMBDA, N), N), k);
        }
    }
}
