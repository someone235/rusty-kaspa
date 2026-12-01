//! Opt-in exact BIP340 verification on a CUDA device. The worker is the sole
//! owner of the CUDA context, stream and fixed-size staging buffers.
use super::{CHALLENGE, SchnorrCheck};
use crate::{SigCacheKey, caches::Cache};
use flate2::read::GzDecoder;
use parking_lot::Mutex;
use sha2::Digest;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_uint, c_void},
    io::Read,
    ptr::{self, NonNull},
    sync::{
        Once, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    time::Duration,
};

const MIN_CHECKS: usize = 128;
const MAX_CHECKS: usize = 32_768;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const PTX: &[u8] = include_bytes!("../../static/cuda-schnorr/kernel.ptx.gz");

unsafe extern "C" {
    fn kaspa_cuda_schnorr_open(ptx: *const c_char, capacity: c_uint, failure: *mut *const c_char) -> *mut c_void;
    fn kaspa_cuda_schnorr_close(device: *mut c_void);
    fn kaspa_cuda_schnorr_name(device: *mut c_void, output: *mut c_char, len: c_int);
    fn kaspa_cuda_schnorr_verify(device: *mut c_void, records: *const [u8; 128], results: *mut u8, count: c_uint) -> c_int;
}

struct Device(NonNull<c_void>);

impl Device {
    fn open() -> Option<Self> {
        let mut module = Vec::new();
        GzDecoder::new(PTX).read_to_end(&mut module).ok()?;
        let module = CString::new(module).ok()?;
        let mut reason = ptr::null();
        // The driver consumes this PTX string synchronously and retains its own module.
        let device = unsafe { kaspa_cuda_schnorr_open(module.as_ptr(), MAX_CHECKS as c_uint, &mut reason) };
        if let Some(device) = NonNull::new(device) {
            static LOG_DEVICE: Once = Once::new();
            LOG_DEVICE.call_once(|| {
                let mut name = [0; 256];
                // The driver writes at most name.len() bytes and always terminates the string.
                unsafe { kaspa_cuda_schnorr_name(device.as_ptr(), name.as_mut_ptr(), name.len() as c_int) };
                log::info!("Initialized CUDA Schnorr verifier on {}", unsafe { CStr::from_ptr(name.as_ptr()) }.to_string_lossy());
            });
            Some(Self(device))
        } else {
            if !reason.is_null() {
                // Failure descriptions are NUL-terminated string literals in driver.c.
                log::info!("CUDA Schnorr verification unavailable while {}", unsafe { CStr::from_ptr(reason) }.to_string_lossy());
            }
            None
        }
    }

    fn verify(&mut self, records: &[[u8; 128]]) -> Option<Vec<u8>> {
        if records.is_empty() || records.len() > MAX_CHECKS {
            return None;
        }
        let mut results = vec![0; records.len()];
        // Both slices cover count records. The worker owns this context exclusively and
        // the call synchronizes its stream before exposing any result bytes.
        let ok =
            unsafe { kaspa_cuda_schnorr_verify(self.0.as_ptr(), records.as_ptr(), results.as_mut_ptr(), records.len() as c_uint) };
        (ok != 0).then_some(results)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // The driver's allocation and CUDA context are released on their owning thread.
        unsafe { kaspa_cuda_schnorr_close(self.0.as_ptr()) };
    }
}

struct Request {
    records: Vec<[u8; 128]>,
    results: SyncSender<Vec<u8>>,
}

struct Accelerator {
    requests: SyncSender<Request>,
    // Bound host staging as well as device buffers, even with concurrent consensus instances.
    submission: Mutex<()>,
}

static ACCELERATOR: OnceLock<Option<Accelerator>> = OnceLock::new();
static UNAVAILABLE: AtomicBool = AtomicBool::new(false);

fn run(requests: &Receiver<Request>) -> Option<()> {
    let mut device = Device::open()?;
    loop {
        let request = match requests.recv_timeout(IDLE_TIMEOUT) {
            Ok(request) => request,
            Err(RecvTimeoutError::Disconnected) => return Some(()),
            Err(RecvTimeoutError::Timeout) => {
                // Return GPU memory, page-locked host memory and the primary context between IBDs.
                drop(device);
                let Ok(request) = requests.recv() else { return Some(()) };
                device = Device::open()?;
                request
            }
        };
        let results = device.verify(&request.records)?;
        static LOG_FIRST_BATCH: Once = Once::new();
        LOG_FIRST_BATCH.call_once(|| log::info!("CUDA Schnorr verifier completed its first batch of {} signatures", results.len()));
        let _ = request.results.send(results);
    }
}

pub(super) fn start() {
    ACCELERATOR.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel(0);
        let result = std::thread::Builder::new().name("schnorr-cuda".into()).spawn(move || {
            if run(&rx).is_none() {
                UNAVAILABLE.store(true, Ordering::Release);
                log::debug!("CUDA Schnorr verification disabled. Subsequent scripts use the CPU verifier.");
            }
        });
        if result.is_err() {
            UNAVAILABLE.store(true, Ordering::Release);
            return None;
        }
        Some(Accelerator { requests: tx, submission: Mutex::new(()) })
    });
}

pub(super) fn unavailable() -> bool {
    UNAVAILABLE.load(Ordering::Acquire)
}

fn record(check: &SchnorrCheck) -> [u8; 128] {
    let mut record = [0; 128];
    record[..64].copy_from_slice(&check.signature);
    record[64..96].copy_from_slice(&check.key);
    let challenge =
        CHALLENGE.clone().chain_update(&check.signature[..32]).chain_update(check.key).chain_update(check.message).finalize();
    record[96..].copy_from_slice(&challenge);
    record
}

pub(super) fn preverify(checks: &[SchnorrCheck], cache: &Cache<SigCacheKey, bool>) {
    if checks.len() < MIN_CHECKS || unavailable() {
        return;
    }
    start();
    let Some(Some(accelerator)) = ACCELERATOR.get() else { return };
    let _guard = accelerator.submission.lock();
    if unavailable() {
        return;
    }
    for group in checks.chunks(MAX_CHECKS) {
        let (results, rx) = mpsc::sync_channel(1);
        let request = Request { records: group.iter().map(record).collect(), results };
        if accelerator.requests.send(request).is_err() {
            return;
        }
        let Ok(results) = rx.recv() else { return };
        for (check, valid) in group.iter().zip(results) {
            // An invalid encoding still needs the VM's normal error semantics.
            if valid == 1 {
                cache.insert(check.cache_key(), true);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Keypair, Message, SECP256K1, SecretKey, XOnlyPublicKey, constants, schnorr::Signature};
    use sha2::Sha256;

    fn check(index: u32) -> SchnorrCheck {
        let seed = Sha256::digest(index.to_le_bytes());
        let pair = Keypair::from_secret_key(SECP256K1, &SecretKey::from_slice(&seed).unwrap());
        let key = pair.x_only_public_key().0.serialize();
        let message = Sha256::digest(seed).into();
        let signature = SECP256K1.sign_schnorr_no_aux_rand(&Message::from_digest(message), &pair).serialize();
        SchnorrCheck { key, message, signature }
    }

    fn compare_to_libsecp(device: &mut Device) {
        let mut checks: Vec<_> = (0..513)
            .map(|i| {
                let mut c = check(i);
                match i % 7 {
                    1 => c.message[13] ^= 1,
                    2 => c.signature[32..].copy_from_slice(&constants::CURVE_ORDER),
                    3 => c.signature[..32].copy_from_slice(&[0xff; 32]),
                    4 => c.key = [0xff; 32],
                    5 => c.signature[63] ^= 2,
                    _ => {}
                }
                c
            })
            .collect();
        for row in include_str!("../../static/bip340-verify.csv").lines().skip(1) {
            let fields: Vec<_> = row.split(',').collect();
            let mut c = SchnorrCheck { key: [0; 32], message: [0; 32], signature: [0; 64] };
            faster_hex::hex_decode(fields[1].as_bytes(), &mut c.key).unwrap();
            faster_hex::hex_decode(fields[2].as_bytes(), &mut c.message).unwrap();
            faster_hex::hex_decode(fields[3].as_bytes(), &mut c.signature).unwrap();
            checks.push(c);
        }
        let records: Vec<_> = checks.iter().map(record).collect();
        let expected: Vec<_> = checks
            .iter()
            .map(|c| {
                let sig = Signature::from_slice(&c.signature).unwrap();
                u8::from(XOnlyPublicKey::from_slice(&c.key).is_ok_and(|k| sig.verify(&Message::from_digest(c.message), &k).is_ok()))
            })
            .collect();
        for size in [1, 63, 64, 65, records.len()] {
            assert_eq!(device.verify(&records[..size]).unwrap(), &expected[..size]);
        }

        start();
        start();
        let cache = Cache::new(64);
        let mut malformed = checks[0];
        malformed.key = [0xff; 32];
        let mixed: Vec<_> = [checks[0], checks[1], malformed].into_iter().cycle().take(MIN_CHECKS).collect();
        preverify(&mixed, &cache);
        assert_eq!(cache.get(&checks[0].cache_key()), Some(true));
        assert_eq!(cache.get(&checks[1].cache_key()), None);
        assert_eq!(cache.get(&malformed.cache_key()), None);
    }

    #[test]
    fn device_matches_individual_libsecp_when_available() {
        if let Some(mut device) = Device::open() {
            compare_to_libsecp(&mut device);
        }
    }

    #[test]
    fn missing_device_leaves_verification_to_the_cpu() {
        if Device::open().is_some() {
            return;
        }
        let valid = check(19);
        let mut invalid = valid;
        invalid.message[8] ^= 1;
        let checks: Vec<_> = [valid, invalid].into_iter().cycle().take(MIN_CHECKS).collect();
        let cache = Cache::new(32);
        preverify(&checks, &cache);
        assert!(unavailable());
        assert_eq!(cache.get(&valid.cache_key()), None);
        assert_eq!(cache.get(&invalid.cache_key()), None);
        super::super::verify_and_cache_schnorr_signatures(&checks[..2], &cache);
        assert_eq!(cache.get(&valid.cache_key()), Some(true));
        assert_eq!(cache.get(&invalid.cache_key()), Some(false));
    }

    #[test]
    #[ignore = "requires an NVIDIA CUDA driver and an sm_75 or newer device"]
    fn require_device_matches_individual_libsecp() {
        compare_to_libsecp(&mut Device::open().expect("a supported CUDA device is required"));
    }
}
