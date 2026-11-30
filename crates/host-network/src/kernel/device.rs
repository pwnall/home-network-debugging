//! The hardware behind an adapter, as sysfs describes it.
//!
//! Everything here can be missing: virtual adapters have no hardware, and some containers have no sysfs.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

/// The hardware behind an adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Device {
    /// Its place among the devices, such as `pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0`.
    pub path: String,
    /// The bus that it is attached to, such as `usb` or `pci`.
    pub bus: Option<String>,
    /// The kernel's driver for it.
    pub driver: Option<String>,
    /// The vendor's and the product's number, such as `1209:0001`.
    pub id: Option<String>,
    /// The manufacturer's name. Only for USB.
    pub manufacturer: Option<String>,
    /// The product's name. Only for USB.
    pub product: Option<String>,
    /// The speed of the USB connection.
    pub usb_speed_mbps: Option<u32>,
    /// `on` if the device always has power, `auto` if the kernel can suspend it when it is not in use.
    pub power_control: Option<String>,
    /// Whether it is suspended, such as `active` or `suspended`. `unsupported` if the kernel does not suspend it.
    pub power_status: Option<String>,
}

/// What sysfs tells about an adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Hardware {
    /// Whether it is a WiFi adapter.
    pub is_wifi: bool,
    /// The device. Virtual adapters have none.
    pub device: Option<Device>,
}

impl Hardware {
    /// Reads what is known about an adapter. `sysfs` is usually `/sys`.
    pub fn read(sysfs: &Path, adapter: &str) -> Self {
        let directory = sysfs.join("class/net").join(adapter);
        Self {
            // The kernel's older interface for WiFi has only the second one.
            is_wifi: ["phy80211", "wireless"]
                .iter()
                .any(|name| directory.join(name).exists()),
            device: Device::read(sysfs, &directory.join("device")),
        }
    }
}

impl Device {
    fn read(sysfs: &Path, link: &Path) -> Option<Self> {
        let directory = fs::canonicalize(link).ok()?;
        let devices = fs::canonicalize(sysfs.join("devices")).ok();
        let path = devices
            .and_then(|devices| Some(directory.strip_prefix(devices).ok()?.to_owned()))
            .unwrap_or_else(|| directory.clone());
        let bus = link_target(&directory.join("subsystem"));
        let device = Self {
            path: path.to_string_lossy().into_owned(),
            driver: link_target(&directory.join("driver")),
            bus,
            ..Self::default()
        };
        Some(match device.bus.as_deref() {
            Some("usb") => device.with_usb(&directory),
            Some("pci") => Self {
                id: id(&directory, "vendor", "device"),
                ..device.with_power(&directory)
            },
            _ => device.with_power(&directory),
        })
    }

    /// An adapter is usually one function of a USB device. Product and power belong to the device, which is the
    /// directory above. Some WiFi drivers attach the adapter to the device itself.
    fn with_usb(self, directory: &Path) -> Self {
        let is_device = |directory: &&Path| directory.join("idVendor").exists();
        let mut candidates = [Some(directory), directory.parent()].into_iter().flatten();
        let Some(directory) = candidates.find(is_device) else {
            return self;
        };
        Self {
            id: id(directory, "idVendor", "idProduct"),
            manufacturer: text(directory.join("manufacturer")),
            product: text(directory.join("product")),
            usb_speed_mbps: text(directory.join("speed")).and_then(|speed| speed.parse().ok()),
            ..self.with_power(directory)
        }
    }

    fn with_power(self, directory: &Path) -> Self {
        Self {
            power_control: text(directory.join("power/control")),
            power_status: text(directory.join("power/runtime_status")),
            ..self
        }
    }
}

/// The vendor's and the product's number.
fn id(directory: &Path, vendor: &str, product: &str) -> Option<String> {
    let number = |name| {
        let number = text(directory.join(name))?;
        Some(number.trim_start_matches("0x").to_owned())
    };
    Some(format!("{}:{}", number(vendor)?, number(product)?))
}

/// The content of a file, if there is any.
fn text(path: PathBuf) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    Some(text.trim())
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

/// The name of what a symbolic link leads to.
fn link_target(path: &Path) -> Option<String> {
    let target = fs::read_link(path).ok()?;
    Some(target.file_name()?.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn directory(root: &TempDir, path: &str) -> PathBuf {
        let path = root.path().join(path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn file(root: &TempDir, path: &str, content: &str) {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn link(root: &TempDir, path: &str, target: PathBuf) {
        let path = root.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        symlink(target, path).unwrap();
    }

    #[test]
    fn usb_adapters_are_described_by_the_device_above() {
        let root = TempDir::new().unwrap();
        let usb = "devices/pci0000:00/0000:00:14.0/usb2/2-1";
        let function = directory(&root, &format!("{usb}/2-1:1.0"));
        link(&root, "class/net/lan0/device", function.clone());
        symlink("../../../../../bus/usb", function.join("subsystem")).unwrap();
        symlink("../../bus/usb/drivers/r8152", function.join("driver")).unwrap();
        for (name, content) in [
            ("idVendor", "1209\n"),
            ("idProduct", "0001\n"),
            ("manufacturer", "Example\n"),
            ("product", "USB Ethernet \n"),
            ("speed", "5000\n"),
            ("power/control", "auto\n"),
            ("power/runtime_status", "active\n"),
            ("2-1:1.0/power/runtime_status", "suspended\n"),
        ] {
            file(&root, &format!("{usb}/{name}"), content);
        }
        let hardware = Hardware::read(root.path(), "lan0");
        assert!(!hardware.is_wifi);
        assert_eq!(
            hardware.device.unwrap(),
            Device {
                path: "pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0".into(),
                bus: Some("usb".into()),
                driver: Some("r8152".into()),
                id: Some("1209:0001".into()),
                manufacturer: Some("Example".into()),
                product: Some("USB Ethernet".into()),
                usb_speed_mbps: Some(5000),
                power_control: Some("auto".into()),
                power_status: Some("active".into()),
            }
        );
    }

    #[test]
    fn usb_adapters_without_a_function_are_not_described_by_the_hub() {
        let root = TempDir::new().unwrap();
        let device = directory(&root, "devices/usb1/1-1/1-1.4");
        link(&root, "class/net/wifi0/device", device.clone());
        symlink("../../../../bus/usb", device.join("subsystem")).unwrap();
        file(&root, "devices/usb1/1-1/idVendor", "1209\n");
        file(&root, "devices/usb1/1-1/product", "USB Hub\n");
        file(&root, "devices/usb1/1-1/1-1.4/idVendor", "1209\n");
        file(&root, "devices/usb1/1-1/1-1.4/product", "USB WiFi\n");
        let found = Hardware::read(root.path(), "wifi0").device.unwrap();
        assert_eq!(found.product.as_deref(), Some("USB WiFi"));
    }

    #[test]
    fn pci_adapters_have_numbers() {
        let root = TempDir::new().unwrap();
        let pci = "devices/pci0000:00/0000:00:1d.0/0000:02:00.0";
        let function = directory(&root, pci);
        link(&root, "class/net/wifi0/device", function.clone());
        directory(&root, "class/net/wifi0/phy80211");
        symlink("../../../bus/pci", function.join("subsystem")).unwrap();
        file(&root, &format!("{pci}/vendor"), "0x1234\n");
        file(&root, &format!("{pci}/device"), "0xabcd\n");
        file(&root, &format!("{pci}/power/control"), "on\n");
        let hardware = Hardware::read(root.path(), "wifi0");
        assert!(hardware.is_wifi);
        assert_eq!(
            hardware.device.unwrap(),
            Device {
                path: "pci0000:00/0000:00:1d.0/0000:02:00.0".into(),
                bus: Some("pci".into()),
                id: Some("1234:abcd".into()),
                power_control: Some("on".into()),
                ..Device::default()
            }
        );
    }

    #[test]
    fn strange_devices_are_described_partly() {
        let root = TempDir::new().unwrap();
        let function = directory(&root, "devices/usb1/1-1/1-1:1.0");
        link(&root, "class/net/old0/device", function.clone());
        directory(&root, "class/net/old0/wireless");
        symlink("../../../bus/usb", function.join("subsystem")).unwrap();
        file(&root, "devices/usb1/1-1/speed", "1.5\n");
        file(&root, "devices/usb1/1-1/idVendor", "1209\n");
        file(&root, "devices/usb1/1-1/product", "\n");
        let hardware = Hardware::read(root.path(), "old0");
        assert!(hardware.is_wifi);
        assert_eq!(
            hardware.device.unwrap(),
            Device {
                path: "usb1/1-1/1-1:1.0".into(),
                bus: Some("usb".into()),
                ..Device::default()
            }
        );
    }

    #[test]
    fn virtual_adapters_have_no_hardware() {
        let root = TempDir::new().unwrap();
        directory(&root, "class/net/br0");
        for adapter in ["br0", "missing0"] {
            assert_eq!(Hardware::read(root.path(), adapter), Hardware::default());
        }
        assert_eq!(
            Hardware::read(Path::new("/nonexistent"), "lan0"),
            Hardware::default()
        );
    }
}
