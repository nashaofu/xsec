use xsec::{XSec, XSecError, XSecFileStorage, XSecProtectorError, XSecResult, XSecSystemProtector};

#[tokio::main]
async fn main() -> XSecResult<()> {
    let storage = XSecFileStorage::new("target/system.xsec.keys");

    let protector = XSecSystemProtector::new("xsec-example-system")?;
    let mut xsec = XSec::new();
    xsec.load(storage).await?;

    if std::env::args().any(|arg| arg == "--delete") {
        if xsec.is_initialized() {
            xsec.unlock(&protector).await?;
            xsec.destroy().await?;
            #[cfg(any(target_os = "macos", target_os = "windows"))]
            protector.delete().await?;
            println!("Deleted the example storage.");
        }
        return Ok(());
    }
    let result = if xsec.is_initialized() {
        xsec.unlock(&protector).await
    } else {
        xsec.create(&protector).await
    };
    if let Err(error) = result {
        match error {
            XSecError::Protector(
                XSecProtectorError::Unsupported
                | XSecProtectorError::NotConfigured
                | XSecProtectorError::Unavailable,
            ) => {
                println!(
                    "System protector is unavailable: configure the platform authentication service before running this example."
                );
                return Ok(());
            }
            XSecError::Protector(XSecProtectorError::KeyNotFound) => {
                println!(
                    "The platform system key is unavailable; unlock with another protector or recreate the example storage."
                );
                return Ok(());
            }
            error => {
                return Err(error);
            }
        }
    }

    let ciphertext = xsec.encrypt_with_aad(b"secret data", b"example:record")?;
    let plaintext = xsec.decrypt_with_aad(&ciphertext, b"example:record")?;
    println!("Decrypted: {} bytes", plaintext.len());

    Ok(())
}
