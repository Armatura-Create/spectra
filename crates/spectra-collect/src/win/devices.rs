//! `devices` (DESIGN §9.9): present PCI, HID and USB devices through SetupAPI.

use spectra_protocol::report::DeviceEntry;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_ALLCLASSES, DIGCF_PRESENT, HDEVINFO, SETUP_DI_REGISTRY_PROPERTY, SP_DEVINFO_DATA,
    SPDRP_DEVICEDESC, SPDRP_SERVICE, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW,
};
use windows::core::PCWSTR;

use super::{from_wide, wide};
use crate::Collected;
use crate::devices::{self, MAX_DEVICES};

/// Destroys a device information set once.
struct DeviceSet(HDEVINFO);

impl Drop for DeviceSet {
    fn drop(&mut self) {
        // SAFETY: the set came from SetupDiGetClassDevsW and is destroyed exactly once.
        let _ = unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

fn instance_id(set: &DeviceSet, data: &SP_DEVINFO_DATA) -> Option<String> {
    let mut buffer = vec![0u16; 512];
    // SAFETY: valid set and device data; the buffer length is the slice length.
    unsafe { SetupDiGetDeviceInstanceIdW(set.0, data, Some(&mut buffer), None) }.ok()?;
    Some(from_wide(&buffer))
}

fn property(
    set: &DeviceSet,
    data: &SP_DEVINFO_DATA,
    which: SETUP_DI_REGISTRY_PROPERTY,
) -> Option<String> {
    let mut buffer = vec![0u8; 1024];
    // SAFETY: valid set and device data; the buffer length is the slice length.
    unsafe { SetupDiGetDeviceRegistryPropertyW(set.0, data, which, None, Some(&mut buffer), None) }
        .ok()?;
    let units: Vec<u16> = buffer
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(from_wide(&units))
}

pub fn collect() -> Collected<Vec<DeviceEntry>> {
    let mut collected = Collected::completed(Vec::new());
    for enumerator in ["PCI", "HID", "USB"] {
        let name = wide(enumerator);
        // SAFETY: `name` is NUL-terminated; no class GUID and no window.
        let set = match unsafe {
            SetupDiGetClassDevsW(
                None,
                PCWSTR(name.as_ptr()),
                None,
                DIGCF_ALLCLASSES | DIGCF_PRESENT,
            )
        } {
            Ok(set) => DeviceSet(set),
            Err(e) => {
                collected.note("setupapi", format!("{enumerator}: {e}"));
                continue;
            }
        };
        for index in 0u32.. {
            let mut data = SP_DEVINFO_DATA {
                cbSize: u32::try_from(std::mem::size_of::<SP_DEVINFO_DATA>()).unwrap_or(0),
                ..Default::default()
            };
            // SAFETY: valid set; `data.cbSize` is set as the API requires.
            if unsafe { SetupDiEnumDeviceInfo(set.0, index, &mut data) }.is_err() {
                break; // ERROR_NO_MORE_ITEMS
            }
            let Some(id) = instance_id(&set, &data) else {
                continue;
            };
            let description = property(&set, &data, SPDRP_DEVICEDESC);
            let service = property(&set, &data, SPDRP_SERVICE);
            collected
                .value
                .extend(devices::entry(&id, description, service));
            if collected.value.len() > MAX_DEVICES {
                break;
            }
        }
    }
    collected
        .value
        .sort_by(|a, b| (&a.class, &a.instance_id).cmp(&(&b.class, &b.instance_id)));
    collected
        .value
        .dedup_by(|a, b| a.instance_id == b.instance_id);
    if collected.value.len() > MAX_DEVICES {
        collected.value.truncate(MAX_DEVICES);
        collected.mark_truncated();
    }
    // DMA boards that pose as ordinary devices, and hardware on a second PC,
    // are invisible from here (DESIGN §9.9).
    collected
        .limitations
        .push("dma_and_external_hardware_not_detectable".into());
    collected
}
