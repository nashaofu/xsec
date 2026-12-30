#[cfg(not(target_os = "linux"))]
use crate::storage::password_protector;
use xsec::{XSecError, XSecSystemProtector};

use crate::{
    cli::{
        AddSystemProtectorArgs, ProtectorAddCommand, ProtectorArgs, ProtectorCommand,
        ProtectorKind, RemoveProtectorArgs,
    },
    error::{CliError, CliResult},
    storage::{load_initialized_storage, protector_names, unlock_with},
};

pub(super) async fn execute(args: ProtectorArgs) -> CliResult<()> {
    match args.command {
        ProtectorCommand::List(args) => list(&args.storage).await,
        ProtectorCommand::Add(args) => match args.protector {
            ProtectorAddCommand::System(args) => add_system(args).await,
        },
        ProtectorCommand::Remove(args) => remove(args).await,
    }
}

async fn add_system(args: AddSystemProtectorArgs) -> CliResult<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = args;
        return Err(CliError::UnsupportedProtector(
            "system (Linux system unlock is session-only and cannot survive CLI exit)".to_owned(),
        ));
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut xsec = load_initialized_storage(&args.storage).await?;
        let configured = protector_names(&xsec);
        if !configured.iter().any(|kind| kind == "password") {
            return Err(CliError::ProtectorNotConfigured("password".to_owned()));
        }

        let password = password_protector(args.password, false)?;
        xsec.unlock(&password).await?;

        let protector = XSecSystemProtector::new(args.identity)?;
        protector.check_availability().await?;
        if let Err(error) = xsec.add_key_protector_with_revoker(&protector).await {
            if let XSecError::EnrollmentRollback { revocation, .. } = &error {
                revocation.revoke().await?;
            }
            return Err(error.into());
        }
        println!(
            "Added system protector to XSec storage at {}",
            args.storage.display()
        );
        Ok(())
    }
}

async fn remove(args: RemoveProtectorArgs) -> CliResult<()> {
    let mut xsec = load_initialized_storage(&args.storage).await?;
    let configured = protector_names(&xsec);
    let target = args.kind.as_str();
    if !configured.iter().any(|kind| kind == target) {
        return Err(CliError::ProtectorNotConfigured(target.to_owned()));
    }
    if configured.len() == 1 {
        return Err(XSecError::LastProtector.into());
    }
    if matches!(args.kind, ProtectorKind::Password) {
        return Err(XSecError::ProtectorChangeRequiresKeyRotation.into());
    }
    let identity = args
        .identity
        .as_deref()
        .ok_or(CliError::SystemIdentityRequired)?;

    let alternatives = configured
        .iter()
        .filter(|kind| kind.as_str() != target)
        .collect::<Vec<_>>();
    let unlock_kind = match args.unlock_with {
        Some(kind) => kind,
        None if alternatives.len() == 1 => ProtectorKind::from_kind(alternatives[0])?,
        None => {
            return Err(CliError::UnlockProtectorSelectionRequired(
                alternatives
                    .iter()
                    .map(|kind| kind.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            ));
        }
    };
    if !configured.iter().any(|kind| kind == unlock_kind.as_str()) {
        return Err(CliError::ProtectorNotConfigured(
            unlock_kind.as_str().to_owned(),
        ));
    }

    unlock_with(
        &mut xsec,
        unlock_kind,
        args.password,
        matches!(unlock_kind, ProtectorKind::System).then_some(identity),
    )
    .await?;
    let protector = XSecSystemProtector::new(identity)?;
    let revocation = xsec.remove_key_protector(&protector).await?;
    revocation
        .revoke()
        .await
        .map_err(CliError::RevocationAfterRemoval)?;
    println!(
        "Removed {target} protector from XSec storage at {}",
        args.storage.display()
    );
    Ok(())
}

async fn list(path: &std::path::Path) -> CliResult<()> {
    let xsec = load_initialized_storage(path).await?;
    for kind in protector_names(&xsec) {
        println!("{kind}");
    }
    Ok(())
}
