#![cfg(all(
    feature = "system-protector",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]

use xsec::protector;
#[cfg(target_os = "macos")]
use xsec::{XSec, XSecError, XSecStorage, XSecStorageError, XSecStorageResult};
use xsec::{XSecProtector, XSecProtectorError, XSecProtectorResult};

// The Windows handoff only depends on Tokio and can run without Windows Hello.
mod enrollment {
    include!("../src/protector/system/windows/enrollment.rs");

    mod checks {
        include!("system/windows_enrollment.rs");
    }
}

// Exercise private helpers from the same source without test branches in the library.
mod system {
    #[path = "../../src/protector/system/identity.rs"]
    mod identity;

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    use identity::key_name;
    use identity::{KIND, hash_identity};

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    mod names {
        include!("system/key_name.rs");
    }

    #[cfg(target_os = "macos")]
    mod macos {
        include!("../src/protector/system/macos/mod.rs");
        mod checks {
            include!("system/macos.rs");
        }
    }

    #[cfg(target_os = "macos")]
    mod macos_envelope {
        include!("../src/protector/system/macos/crypto.rs");
        mod checks {
            include!("system/macos_envelope.rs");
        }
    }

    #[cfg(target_os = "windows")]
    mod windows {
        include!("../src/protector/system/windows/mod.rs");
        mod checks {
            include!("system/windows.rs");
        }
    }

    #[cfg(target_os = "windows")]
    mod windows_envelope {
        include!("../src/protector/system/windows/crypto.rs");
        mod checks {
            include!("system/windows_envelope.rs");
        }
    }

    #[cfg(target_os = "linux")]
    mod linux {
        include!("../src/protector/system/linux/mod.rs");
        mod checks {
            include!("system/linux.rs");
        }
    }
}
