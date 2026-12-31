use super::*;

#[test]
fn key_name_hashes_the_original_identity() {
    assert_eq!(
        key_name("account"),
        "xsec:system-protector-9af211329b2fc82e5efe906062c730082819b23fe8394bc435e0b1bf0458eb54"
    );
    assert_ne!(key_name("account"), key_name("other-account"));
}
