// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Checks the vendor identity the TPM reports through `TPM2_GetCapability`.

use ms_tcg_tpm_sys::DynResult;
use ms_tcg_tpm_sys::InitKind;
use ms_tcg_tpm_sys::MsTpm185Platform;
use ms_tcg_tpm_sys::PlatformCallbacks;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::PoisonError;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;

const TPM_RC_SUCCESS: u32 = 0;
const TPM_RC_FAILURE: u32 = 0x101;
const TPM_PT_MANUFACTURER: u32 = 0x105;
const TPM_PT_VENDOR_STRING_1: u32 = 0x106;

const DEFAULT_IDENTITY: ([u8; 4], [u8; 16]) = (*b"MSFT", *b"TPM Simulator   ");
const CUSTOM_IDENTITY: ([u8; 4], [u8; 16]) = (*b"ACME", *b"Example vTPM\0\0\0\0");

/// The platform is a process-wide singleton, so only one test may own it at a
/// time.
fn lock_platform() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Callbacks whose NV storage can be made to fail, which is what puts the TPM
/// library into failure mode.
#[derive(Default)]
struct TestCallbacks {
    counter: u32,
    fail_nv_commit: Arc<AtomicBool>,
}

impl PlatformCallbacks for TestCallbacks {
    fn commit_nv_state(&mut self, _state: &[u8]) -> DynResult<()> {
        if self.fail_nv_commit.load(Ordering::Relaxed) {
            return Err("NV storage failed".into());
        }
        Ok(())
    }

    fn get_crypt_random(&mut self, buf: &mut [u8]) -> DynResult<usize> {
        // Not random, but no two consecutive blocks are equal.
        for chunk in buf.chunks_mut(4) {
            self.counter = self.counter.wrapping_add(0x9e37_79b9);
            chunk.copy_from_slice(&self.counter.to_le_bytes()[..chunk.len()]);
        }
        Ok(buf.len())
    }

    fn monotonic_timer(&mut self) -> Duration {
        Duration::ZERO
    }

    fn get_unique_value(&self) -> &'static [u8] {
        b"vendor identity test"
    }
}

/// Runs a command and returns its response code and response parameters.
fn send(platform: &mut MsTpm185Platform, code: u32, params: &[u8]) -> (u32, Vec<u8>) {
    let mut request = vec![0x80, 0x01];
    request.extend((10 + params.len() as u32).to_be_bytes());
    request.extend(code.to_be_bytes());
    request.extend(params);

    let mut response = vec![0; 4096];
    let len = platform
        .execute_command(&mut request, &mut response)
        .unwrap();
    let rc = u32::from_be_bytes(response[6..10].try_into().unwrap());
    (rc, response[10..len].to_vec())
}

fn startup(platform: &mut MsTpm185Platform) -> u32 {
    send(platform, 0x144, &[0, 0]).0
}

/// Reads one TPM property. Asks for a single value, which is all the TPM
/// returns in failure mode.
fn property(platform: &mut MsTpm185Platform, property: u32) -> [u8; 4] {
    let mut params = 6u32.to_be_bytes().to_vec(); // TPM_CAP_TPM_PROPERTIES
    params.extend(property.to_be_bytes());
    params.extend(1u32.to_be_bytes());
    let (rc, response) = send(platform, 0x17a, &params);
    assert_eq!(rc, TPM_RC_SUCCESS);

    // moreData, capability, count, property, value
    assert_eq!(response[5..9], 1u32.to_be_bytes());
    assert_eq!(response[9..13], property.to_be_bytes());
    response[13..17].try_into().unwrap()
}

fn identity(platform: &mut MsTpm185Platform) -> ([u8; 4], [u8; 16]) {
    let manufacturer = property(platform, TPM_PT_MANUFACTURER);
    let mut vendor_string = [0; 16];
    for (i, chunk) in vendor_string.chunks_mut(4).enumerate() {
        chunk.copy_from_slice(&property(platform, TPM_PT_VENDOR_STRING_1 + i as u32));
    }
    (manufacturer, vendor_string)
}

fn custom_platform(callbacks: TestCallbacks) -> MsTpm185Platform {
    MsTpm185Platform::builder()
        .manufacturer(CUSTOM_IDENTITY.0)
        .vendor_string(CUSTOM_IDENTITY.1)
        .initialize(Box::new(callbacks), InitKind::ColdInit)
        .unwrap()
}

#[test]
fn default_identity_is_unchanged() {
    let _guard = lock_platform();

    let mut platform =
        MsTpm185Platform::initialize(Box::new(TestCallbacks::default()), InitKind::ColdInit)
            .unwrap();
    assert_eq!(startup(&mut platform), TPM_RC_SUCCESS);
    assert_eq!(identity(&mut platform), DEFAULT_IDENTITY);
    drop(platform);

    let mut platform = MsTpm185Platform::builder()
        .initialize(Box::new(TestCallbacks::default()), InitKind::ColdInit)
        .unwrap();
    assert_eq!(startup(&mut platform), TPM_RC_SUCCESS);
    assert_eq!(identity(&mut platform), DEFAULT_IDENTITY);
}

#[test]
fn each_value_is_overridden_on_its_own() {
    let _guard = lock_platform();

    let mut platform = MsTpm185Platform::builder()
        .manufacturer(CUSTOM_IDENTITY.0)
        .initialize(Box::new(TestCallbacks::default()), InitKind::ColdInit)
        .unwrap();
    assert_eq!(startup(&mut platform), TPM_RC_SUCCESS);
    assert_eq!(
        identity(&mut platform),
        (CUSTOM_IDENTITY.0, DEFAULT_IDENTITY.1)
    );
    drop(platform);

    let mut platform = MsTpm185Platform::builder()
        .vendor_string(CUSTOM_IDENTITY.1)
        .initialize(Box::new(TestCallbacks::default()), InitKind::ColdInit)
        .unwrap();
    assert_eq!(startup(&mut platform), TPM_RC_SUCCESS);
    assert_eq!(
        identity(&mut platform),
        (DEFAULT_IDENTITY.0, CUSTOM_IDENTITY.1)
    );
}

#[test]
fn identity_lasts_as_long_as_the_platform() {
    let _guard = lock_platform();

    let mut platform = custom_platform(TestCallbacks::default());
    assert_eq!(startup(&mut platform), TPM_RC_SUCCESS);
    assert_eq!(identity(&mut platform), CUSTOM_IDENTITY);
    let state = platform.save_state();

    platform.reset(None).unwrap();
    assert_eq!(startup(&mut platform), TPM_RC_SUCCESS);
    assert_eq!(identity(&mut platform), CUSTOM_IDENTITY);
    drop(platform);

    // The identity belongs to the platform instance, not to its saved state.
    let mut platform =
        MsTpm185Platform::initialize(Box::new(TestCallbacks::default()), InitKind::ColdInit)
            .unwrap();
    platform.restore_state(state).unwrap();
    assert_eq!(identity(&mut platform), DEFAULT_IDENTITY);
}

#[test]
fn identity_is_reported_in_failure_mode() {
    let _guard = lock_platform();

    let fail_nv_commit = Arc::new(AtomicBool::new(false));
    let mut platform = custom_platform(TestCallbacks {
        fail_nv_commit: fail_nv_commit.clone(),
        ..Default::default()
    });

    fail_nv_commit.store(true, Ordering::Relaxed);
    assert_eq!(startup(&mut platform), TPM_RC_FAILURE);
    // Only failure mode refuses a second startup with this code.
    assert_eq!(startup(&mut platform), TPM_RC_FAILURE);

    assert_eq!(identity(&mut platform), CUSTOM_IDENTITY);
}
