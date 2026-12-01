//! Individual BIP340 signature verification, including fixed-base precomputation for repeated keys.
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod adx;

use parking_lot::{Mutex, RwLock};
use secp256k1::{Message, Parity, PublicKey, XOnlyPublicKey, constants, schnorr::Signature};
use sha2::{Digest, Sha256};
use smallvec::SmallVec;
use std::{cell::Cell, sync::LazyLock};

#[cfg(all(feature = "cuda-schnorr", target_os = "linux", target_arch = "x86_64", not(miri)))]
mod cuda;

/// Begin optional CUDA initialization on a background thread. Repeated calls share the worker.
pub fn start_schnorr_accelerator() {
    #[cfg(all(feature = "cuda-schnorr", target_os = "linux", target_arch = "x86_64", not(miri)))]
    cuda::start();
}

/// Whether bulk validation should skip all device work on this process.
pub fn schnorr_accelerator_unavailable() -> bool {
    #[cfg(all(feature = "cuda-schnorr", target_os = "linux", target_arch = "x86_64", not(miri)))]
    return cuda::unavailable();
    #[cfg(not(all(feature = "cuda-schnorr", target_os = "linux", target_arch = "x86_64", not(miri))))]
    true
}

/// Warm the VM cache with exact, valid signatures verified by an available CUDA device.
/// Every cache miss follows the VM's ordinary individual signature verification path.
pub fn preverify_schnorr_on_device(checks: &[SchnorrCheck], cache: &super::caches::Cache<super::SigCacheKey, bool>) {
    #[cfg(all(feature = "cuda-schnorr", target_os = "linux", target_arch = "x86_64", not(miri)))]
    cuda::preverify(checks, cache);
    #[cfg(not(all(feature = "cuda-schnorr", target_os = "linux", target_arch = "x86_64", not(miri))))]
    let _ = (checks, cache);
}

pub(super) fn parse_key(bytes: &[u8; 32]) -> Result<XOnlyPublicKey, secp256k1::Error> {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    if adx::supported() {
        return adx::parse_key(bytes);
    }
    XOnlyPublicKey::from_slice(bytes)
}

/// An individual BIP340 signature, the 32-byte digest it signs, and its x-only public key.
#[derive(Clone, Copy)]
pub struct SchnorrCheck {
    pub key: [u8; 32],
    pub message: [u8; 32],
    pub signature: [u8; 64],
}

struct ParsedCheck<'a> {
    check: &'a SchnorrCheck,
    key: XOnlyPublicKey,
    signature: Signature,
    message: Message,
}

impl SchnorrCheck {
    /// Given an exact standard P2PK input template, check that its Schnorr equation
    /// has succeeded and the committed budget covers its entire program. The literal
    /// signature and public-key pushes are unmetered. CHECKSIG charges one sigop
    /// and pushes one byte on success.
    pub fn is_cached_standard_p2pk_success(
        &self,
        cache: &super::caches::Cache<super::SigCacheKey, bool>,
        sigop_units: kaspa_consensus_core::mass::ScriptUnits,
        limit: kaspa_consensus_core::mass::ScriptUnits,
    ) -> bool {
        const {
            assert!(super::MAX_SCRIPT_PUBLIC_KEY_VERSION == 0 && super::STANDARD_SCRIPT_PUB_KEY_MAX_SIZE >= 34);
            assert!(super::MAX_SCRIPTS_SIZE >= 66 && super::MAX_SCRIPT_ELEMENT_SIZE >= 65);
            assert!(super::MAX_STACK_SIZE >= 2 && super::MAX_OPS_PER_SCRIPT >= 1);
        }
        let mut meter = super::runtime_resource_meter::RuntimeResourceMeter::new_script_units(sigop_units, limit);
        meter.consume_sig_op_cost(1).is_ok()
            && meter.charge_newly_pushed_bytes(1).is_ok()
            && cache.get(&self.cache_key()) == Some(true)
    }
    fn cache_key(&self) -> super::SigCacheKey {
        super::SigCacheKey {
            signature: super::Signature::Secp256k1(Signature::from_slice(&self.signature).expect("64-byte Schnorr signature")),
            pub_key: super::PublicKey::Schnorr(self.key),
            message: Message::from_digest(self.message),
        }
    }
}

/// Verify individual, fully specified checks and publish their exact results for subsequent
/// script execution. Ill-formed public keys stay out of the cache so the VM reports its
/// ordinary public-key decoding error.
pub fn verify_and_cache_schnorr_signatures(checks: &[SchnorrCheck], cache: &super::caches::Cache<super::SigCacheKey, bool>) {
    for group in checks.chunks(32) {
        let mut pending: Vec<_> = group
            .iter()
            .filter_map(|check| {
                if cache.get(&check.cache_key()).is_some() {
                    return None;
                }
                let (_, key) = super::parse_schnorr_key(&check.key).ok()?;
                Some(ParsedCheck {
                    check,
                    key,
                    signature: Signature::from_slice(&check.signature).expect("64-byte Schnorr signature"),
                    message: Message::from_digest(check.message),
                })
            })
            .collect();
        if let Some(table) = ACTIVE.read().as_ref() {
            pending.retain(|item| {
                if table.encoding == item.check.key {
                    cache.insert(item.check.cache_key(), table.verify(&item.message, &item.signature));
                    false
                } else {
                    true
                }
            });
        }
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        if pending.len() >= 2 && adx::supported() {
            let results = adx::verify_many(&pending);
            for (item, accelerated) in pending.iter().zip(results) {
                let valid = accelerated.unwrap_or_else(|| item.signature.verify(&item.message, &item.key).is_ok());
                if valid {
                    record_cold_success(&item.key, &item.check.key);
                }
                cache.insert(item.check.cache_key(), valid);
            }
            continue;
        }
        for item in pending {
            let valid = verify(&item.signature, &item.message, &item.key, &item.check.key);
            cache.insert(item.check.cache_key(), valid);
        }
    }
}

/// Row i contains 1..=255 times 256^i times a fixed point. The 32 rows cover every 256-bit scalar.
struct Multiples(Box<[PublicKey]>);

#[cfg(not(target_family = "wasm"))]
fn in_worker_pool() -> bool {
    // Checking the current worker first avoids initializing Rayon's global pool.
    rayon::current_thread_index().is_some() && rayon::current_num_threads() > 1
}

impl Multiples {
    fn new(base: PublicKey) -> Self {
        const ROW_SIZE: usize = 255;
        let mut points = vec![base; 32 * ROW_SIZE];
        let fill = |chunk: &mut [PublicKey], mut base: PublicKey| {
            for row in chunk.chunks_exact_mut(ROW_SIZE) {
                let mut multiple = base;
                for entry in row {
                    *entry = multiple;
                    // 1..=256 times a nonzero point is nonzero in this prime-order group.
                    multiple = multiple.combine(&base).expect("nonzero multiple of a secp256k1 point");
                }
                base = multiple;
            }
        };
        #[cfg(not(target_family = "wasm"))]
        if in_worker_pool() {
            use rayon::prelude::*;
            use secp256k1::{SECP256K1, Scalar};

            // Row i starts at 256^i times the base. The scalar has just one nonzero byte.
            const ROWS_PER_JOB: usize = 4;
            points.par_chunks_mut(ROWS_PER_JOB * ROW_SIZE).enumerate().for_each(|(job, chunk)| {
                let mut scalar = [0u8; 32];
                scalar[31 - job * ROWS_PER_JOB] = 1;
                let scalar = Scalar::from_be_bytes(scalar).expect("power of 256 within the curve order");
                let start = base.mul_tweak(SECP256K1, &scalar).expect("nonzero multiple of a secp256k1 point");
                fill(chunk, start);
            });
            return Self(points.into_boxed_slice());
        }
        fill(&mut points, base);
        Self(points.into_boxed_slice())
    }

    fn append_terms<'a>(&'a self, scalar: &[u8; 32], terms: &mut SmallVec<[&'a PublicKey; 64]>) {
        for (row, &digit) in self.0.chunks_exact(255).zip(scalar.iter().rev()) {
            if digit != 0 {
                terms.push(&row[usize::from(digit) - 1]);
            }
        }
    }
}

static GENERATOR: LazyLock<Multiples> = LazyLock::new(|| {
    let generator = XOnlyPublicKey::from_slice(&constants::GENERATOR_X).expect("canonical secp256k1 generator");
    Multiples::new(PublicKey::from_x_only_public_key(generator, Parity::Even))
});

static CHALLENGE: LazyLock<Sha256> = LazyLock::new(|| {
    let tag = Sha256::digest(b"BIP0340/challenge");
    let mut state = Sha256::new();
    state.update(tag);
    state.update(tag);
    state
});

struct RepeatedKey {
    encoding: [u8; 32],
    negative_public_key: Multiples,
}

impl RepeatedKey {
    fn new(key: XOnlyPublicKey) -> Self {
        // BIP340 lifts an x-only P to even y. The other point with the same x is -P.
        Self { encoding: key.serialize(), negative_public_key: Multiples::new(PublicKey::from_x_only_public_key(key, Parity::Odd)) }
    }

    fn with_generator(key: XOnlyPublicKey) -> Self {
        #[cfg(not(target_family = "wasm"))]
        if in_worker_pool() {
            return rayon::join(|| Self::new(key), || LazyLock::force(&GENERATOR)).0;
        }
        LazyLock::force(&GENERATOR);
        Self::new(key)
    }

    fn verify(&self, message: &Message, signature: &Signature) -> bool {
        let (r, s) = signature.as_ref().split_at(32);
        let s: &[u8; 32] = s.try_into().expect("fixed-width Schnorr scalar");
        if s >= &constants::CURVE_ORDER {
            return false;
        }
        let challenge = CHALLENGE.clone().chain_update(r).chain_update(self.encoding).chain_update(message.as_ref()).finalize();
        // BIP340 requires R = sG - eP. Libsecp adds the selected public points, thereby
        // reducing the 256-bit challenge modulo the group order, including when e >= n.
        let mut terms = SmallVec::new();
        GENERATOR.append_terms(s, &mut terms);
        self.negative_public_key.append_terms(&challenge.into(), &mut terms);
        let Ok(point) = PublicKey::combine_keys(&terms) else { return false }; // R is infinity
        let (x, parity) = point.x_only_public_key();
        // x.serialize() is canonical, so this comparison also rejects r >= field modulus.
        parity == Parity::Even && x.serialize() == r
    }
}

// One shared table, with a second held temporarily by its sole builder during replacement.
static ACTIVE: RwLock<Option<RepeatedKey>> = RwLock::new(None);
static ADMISSION: Mutex<Admission> = Mutex::new(Admission { candidate: [0; 32], score: 0, building: false });

struct Admission {
    candidate: [u8; 32],
    score: usize,
    building: bool,
}

impl Admission {
    // Count the candidate's surplus over other keys. With one vote per 32 cold successes,
    // a table costs roughly 4096 successful verifications of a dominant key.
    fn admit(&mut self, key: &[u8; 32]) -> bool {
        if self.building {
            return false;
        }
        if self.score == 0 {
            self.candidate = *key;
        }
        if self.candidate != *key {
            self.score -= 1;
            return false;
        }
        self.score += 1;
        if self.score < 128 {
            return false;
        }
        self.score = 0;
        self.building = true;
        true
    }
}

// Take one sample per 32 successes. Vary its offset to avoid aliasing periodic key rotation.
fn sample_success() -> bool {
    thread_local! { static SAMPLER: Cell<(u8, u32)> = const { Cell::new((0, 0x9e37_79b9)) }; }
    SAMPLER.with(|sampler| {
        let (offset, state) = sampler.get();
        let chosen = offset == (state >> 27) as u8;
        let next = (offset + 1) % 32;
        let state = if next == 0 { state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223) } else { state };
        sampler.set((next, state));
        chosen
    })
}

pub(crate) fn verify(signature: &Signature, message: &Message, key: &XOnlyPublicKey, encoding: &[u8; 32]) -> bool {
    if let Some(table) = ACTIVE.read().as_ref()
        && &table.encoding == encoding
    {
        return table.verify(message, signature);
    }
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    let accelerated = adx::try_verify(signature, message, key, encoding);
    #[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
    let accelerated: Option<bool> = None;
    if !accelerated.unwrap_or_else(|| signature.verify(message, key).is_ok()) {
        return false;
    }

    record_cold_success(key, encoding);
    true
}

fn record_cold_success(key: &XOnlyPublicKey, encoding: &[u8; 32]) {
    if sample_success() && ADMISSION.lock().admit(encoding) {
        let table = RepeatedKey::with_generator(*key);
        *ACTIVE.write() = Some(table);
        ADMISSION.lock().building = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Keypair, Secp256k1, SecretKey};
    use std::collections::HashMap;

    #[test]
    fn bip340_vectors() {
        // All 32-byte-message cases from https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv.
        let mut tables = HashMap::new();
        for line in include_str!("../static/bip340-verify.csv").lines().skip(1) {
            let fields: Vec<_> = line.split(',').collect();
            let [index, pubkey, message, signature, expected] = fields.as_slice() else { panic!("invalid test vector") };
            let expected = *expected == "TRUE";
            let Ok(key) = pubkey.parse::<XOnlyPublicKey>() else {
                assert!(!expected, "vector {index}");
                continue;
            };
            let table = tables.entry(key).or_insert_with(|| RepeatedKey::new(key));
            let mut digest = [0; 32];
            faster_hex::hex_decode(message.as_bytes(), &mut digest).unwrap();
            let message = Message::from_digest(digest);
            let signature: Signature = signature.parse().unwrap();
            assert_eq!(signature.verify(&message, &key).is_ok(), expected, "libsecp vector {index}");
            assert_eq!(table.verify(&message, &signature), expected, "table vector {index}");
            #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
            if let Some(valid) = adx::try_verify(&signature, &message, &key, &key.serialize()) {
                assert_eq!(valid, expected, "ADX vector {index}");
            }
        }
    }

    #[test]
    fn grouped_checks_populate_only_the_exact_tuples_and_leave_invalid_keys_to_the_vm() {
        let secp = Secp256k1::new();
        let mut checks = Vec::new();
        for i in 0..83u32 {
            let seed = Sha256::digest(i.to_le_bytes());
            let pair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&seed).unwrap());
            let key = pair.x_only_public_key().0.serialize();
            let mut message: [u8; 32] = Sha256::digest(seed).into();
            let mut signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(message), &pair).serialize();
            if i % 5 == 1 {
                message[0] ^= 1;
            }
            if i % 5 == 2 {
                signature[32..].copy_from_slice(&constants::CURVE_ORDER);
            }
            if i % 5 == 3 {
                signature[0] ^= 1;
            }
            checks.push(SchnorrCheck { key, message, signature });
        }
        checks[19].key = [0xff; 32];
        checks.push(checks[0]); // duplicate tuple in a different group
        let cache = crate::caches::Cache::new(64_000);
        verify_and_cache_schnorr_signatures(&[], &cache);
        // Mix cache hits with signatures from previously unseen keys.
        verify_and_cache_schnorr_signatures(&checks[..5], &cache);
        for _ in 0..2 {
            verify_and_cache_schnorr_signatures(&checks, &cache);
            for check in &checks {
                let native = XOnlyPublicKey::from_slice(&check.key).ok().map(|key| {
                    Signature::from_slice(&check.signature).unwrap().verify(&Message::from_digest(check.message), &key).is_ok()
                });
                if native.is_some() && cache.get(&check.cache_key()).is_none() {
                    // A collision can evict a prior tuple even with a large cache.
                    verify_and_cache_schnorr_signatures(std::slice::from_ref(check), &cache);
                }
                assert_eq!(cache.get(&check.cache_key()), native);
            }
        }
    }

    #[test]
    fn matches_individual_verification() {
        let secp = Secp256k1::new();
        for seed in [1, 2, 3, 4] {
            let keypair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap());
            let (pubkey, _) = keypair.x_only_public_key();
            let table = RepeatedKey::new(pubkey);
            for i in 0u8..64 {
                let message = Message::from_digest(Sha256::digest([seed, i]).into());
                let sig = secp.sign_schnorr_no_aux_rand(&message, &keypair);
                assert!(table.verify(&message, &sig));
                let mut bytes = sig.serialize();
                bytes[usize::from(i)] ^= 1;
                let changed = Signature::from_slice(&bytes).unwrap();
                assert_eq!(table.verify(&message, &changed), changed.verify(&message, &pubkey).is_ok());
            }
        }
    }

    #[test]
    fn promoted_keys_match_native_verification() {
        let secp = Secp256k1::new();
        let pool = rayon::ThreadPoolBuilder::new().num_threads(4).build().unwrap();
        pool.install(|| {
            for parity in [Parity::Odd, Parity::Even] {
                let pair = (0u32..)
                    .map(|i| {
                        let bytes = Sha256::digest(i.to_be_bytes());
                        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&bytes).unwrap())
                    })
                    .find(|pair| pair.x_only_public_key().1 == parity)
                    .unwrap();
                let (key, _) = pair.x_only_public_key();
                let encoding = key.serialize();
                let message = Message::from_digest(Sha256::digest(encoding).into());
                let signature = secp.sign_schnorr_no_aux_rand(&message, &pair);
                let wrong_message = Message::from_digest([0; 32]);
                for _ in 0..(32 * 256) {
                    assert!(verify(&signature, &message, &key, &encoding));
                    if ACTIVE.read().as_ref().is_some_and(|table| table.encoding == encoding) {
                        break;
                    }
                }
                assert_eq!(ACTIVE.read().as_ref().unwrap().encoding, encoding);
                assert!(!verify(&signature, &wrong_message, &key, &encoding));
                assert!(verify(&signature, &message, &key, &encoding));
            }
        });
    }

    #[test]
    fn scalar_windows_reduce_modulo_group_order() {
        let mut terms = SmallVec::new();
        GENERATOR.append_terms(&[0; 32], &mut terms);
        assert!(terms.is_empty());
        GENERATOR.append_terms(&constants::CURVE_ORDER, &mut terms);
        assert!(PublicKey::combine_keys(&terms).is_err());
        terms.clear();
        let mut successor = constants::CURVE_ORDER;
        successor[31] += 1;
        GENERATOR.append_terms(&successor, &mut terms);
        let generator = PublicKey::combine_keys(&terms).unwrap();
        let (x, parity) = generator.x_only_public_key();
        assert_eq!((x.serialize(), parity), (constants::GENERATOR_X, Parity::Even));
    }

    #[test]
    fn admission_bounds_replacement_work() {
        let mut admission = Admission { candidate: [0; 32], score: 0, building: false };
        for i in 0..32_768 {
            assert!(!admission.admit(&[(i % 8) as u8; 32]));
        }
        let mut votes = [0; 8];
        for i in 0..32_768 {
            if sample_success() {
                votes[i % 8] += 1;
                assert!(!admission.admit(&[(i % 8) as u8; 32]));
            }
        }
        assert_eq!(votes.iter().sum::<usize>(), 1024);
        assert!(votes.iter().all(|&count| (64..192).contains(&count)));

        let mut admission = Admission { candidate: [0; 32], score: 0, building: false };
        for _ in 0..127 {
            assert!(!admission.admit(&[42; 32]));
        }
        assert!(admission.admit(&[42; 32]));
        for _ in 0..512 {
            assert!(!admission.admit(&[55; 32]));
        }
        admission.building = false;
        for _ in 0..127 {
            assert!(!admission.admit(&[55; 32]));
        }
        assert!(admission.admit(&[55; 32]));
    }
}
