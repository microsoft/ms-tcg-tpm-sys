// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! VendorInfo.c
//!
//! Vendor- and platform-identifying constants reported through GetCapability.
//! The TPM core library always invokes these, even in failure mode, so the
//! values must not change while the platform is initialized.

use super::super::MsTpm185PlatformImpl;

/// Vendor identity, fixed when the platform is initialized.
///
/// This is configuration rather than runtime state, so it is not part of the
/// saved state.
#[derive(Clone, Debug)]
pub struct VendorIdentity {
    pub manufacturer: [u8; 4],
    pub vendor_string: [u8; 16],
}

impl Default for VendorIdentity {
    fn default() -> VendorIdentity {
        VendorIdentity {
            manufacturer: *b"MSFT",
            vendor_string: *b"TPM Simulator   ",
        }
    }
}

impl MsTpm185PlatformImpl {
    fn manufacturer_capability_code(&self) -> u32 {
        u32::from_be_bytes(self.vendor_identity.manufacturer)
    }

    /// `index` is 1-based, matching `TPM_PT_VENDOR_STRING_1` through `_4`.
    fn vendor_capability_code(&self, index: i32) -> u32 {
        let (parts, _) = self.vendor_identity.vendor_string.as_chunks();
        match index {
            1..=4 => u32::from_be_bytes(parts[index as usize - 1]),
            _ => 0,
        }
    }
}

// Firmware version.
const FIRMWARE_V1: u32 = 0x20200312;
const FIRMWARE_V2: u32 = 0x00120005;

// Vendor TPM type. Matches the reference code's historical return value.
const VENDOR_TPM_TYPE: u32 = 1;

/// Mirror of the C `SPEC_CAPABILITY_VALUE` struct in
/// `tpm_to_platform_interface.h`.
#[repr(C)]
struct SpecCapabilityValue {
    tpm_spec_level: u32,
    tpm_spec_version: u32,
    tpm_spec_errata: u32,

    platform_family: u32,
    platform_level: u32,
    platform_revision: u32,
    platform_year: u32,
    platform_day_of_year: u32,
}

mod c_api {
    use super::SpecCapabilityValue;

    #[unsafe(export_name = "ms_tcg_tpm_185__plat__GetManufacturerCapabilityCode")]
    #[tracing::instrument(level = "trace")]
    pub unsafe extern "C" fn plat_get_manufacturer_capability_code() -> u32 {
        platform!().manufacturer_capability_code()
    }

    #[unsafe(export_name = "ms_tcg_tpm_185__plat__GetVendorCapabilityCode")]
    #[tracing::instrument(level = "trace")]
    pub unsafe extern "C" fn plat_get_vendor_capability_code(index: i32) -> u32 {
        platform!().vendor_capability_code(index)
    }

    #[unsafe(export_name = "ms_tcg_tpm_185__plat__GetTpmFirmwareVersionHigh")]
    #[tracing::instrument(level = "trace")]
    pub unsafe extern "C" fn plat_get_tpm_firmware_version_high() -> u32 {
        super::FIRMWARE_V1
    }

    #[unsafe(export_name = "ms_tcg_tpm_185__plat__GetTpmFirmwareVersionLow")]
    #[tracing::instrument(level = "trace")]
    pub unsafe extern "C" fn plat_get_tpm_firmware_version_low() -> u32 {
        super::FIRMWARE_V2
    }

    #[unsafe(export_name = "ms_tcg_tpm_185__plat__GetVendorTpmType")]
    #[tracing::instrument(level = "trace")]
    pub unsafe extern "C" fn plat_get_vendor_tpm_type() -> u32 {
        super::VENDOR_TPM_TYPE
    }

    /// Current TPM firmware SVN. We do not implement SVN-limited objects
    /// (`SVN_LIMITED_SUPPORT NO` in TpmProfile_Common.h), but the core
    /// library still queries this.
    #[unsafe(export_name = "ms_tcg_tpm_185__plat__GetTpmFirmwareSvn")]
    #[tracing::instrument(level = "trace")]
    pub unsafe extern "C" fn plat_get_tpm_firmware_svn() -> u16 {
        0
    }

    /// Maximum SVN value the firmware can ever report.
    #[unsafe(export_name = "ms_tcg_tpm_185__plat__GetTpmFirmwareMaxSvn")]
    #[tracing::instrument(level = "trace")]
    pub unsafe extern "C" fn plat_get_tpm_firmware_max_svn() -> u16 {
        0
    }

    /// Provide platform-supplied bytes for the persistent-data area during
    /// manufacture / Clear. The reference implementation fills with 0xFF; we
    /// have no platform-side data to inject, so we mirror that.
    #[unsafe(export_name = "ms_tcg_tpm_185__plat__GetPlatformManufactureData")]
    #[tracing::instrument(level = "trace")]
    pub unsafe extern "C" fn plat_get_platform_manufacture_data(
        platform_persistent_data: *mut u8,
        buffer_size: u32,
    ) {
        if buffer_size == 0 || platform_persistent_data.is_null() {
            return;
        }
        // SAFETY: caller asserts `platform_persistent_data` points to at least
        // `buffer_size` writable bytes.
        unsafe {
            core::ptr::write_bytes(platform_persistent_data, 0xFF, buffer_size as usize);
        }
    }

    /// Fill in the spec-version capability struct (`SPEC_CAPABILITY_VALUE`).
    /// Values mirror what the upstream reference platform reports for v1.85.
    #[unsafe(export_name = "ms_tcg_tpm_185__plat_GetSpecCapabilityValue")]
    #[tracing::instrument(level = "trace")]
    pub unsafe extern "C" fn plat_get_spec_capability_value(return_data: *mut SpecCapabilityValue) {
        if return_data.is_null() {
            return;
        }
        // SAFETY: caller asserts `return_data` is a valid, writable pointer.
        unsafe {
            *return_data = SpecCapabilityValue {
                // From part 1 of the TPM spec.
                tpm_spec_level: 0,
                // From part 2 of the TPM spec (v1.85, 2025-03-20).
                tpm_spec_version: 185,
                tpm_spec_errata: 0,
                // From the PC Client Platform TPM Profile Specification.
                platform_family: 1,
                platform_level: 0,
                // Matching the reference library
                platform_revision: 0x107,
                platform_year: 0,
                platform_day_of_year: 0,
            };
        }
    }
}
