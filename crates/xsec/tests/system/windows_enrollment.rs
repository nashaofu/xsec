use std::{cell::Cell, future::ready};

use super::*;

#[tokio::test]
async fn cancellation_during_wrapping_rolls_back_after_wrapping_finishes() {
    let (reply, result) = oneshot::channel::<EnrollmentResult>();
    let (wrapping, wrapping_started) = oneshot::channel();
    let (resume, resume_wrapping) = oneshot::channel();
    let deleted = Cell::new(false);

    let wrap = async {
        wrapping.send(()).unwrap();
        resume_wrapping.await.unwrap();
        Ok(vec![1])
    };
    let cancel = async {
        wrapping_started.await.unwrap();
        drop(result);
        assert!(!deleted.get());
        resume.send(()).unwrap();
    };

    tokio::join!(
        finish(wrap, reply, async {
            deleted.set(true);
            Ok(())
        }),
        cancel,
    );
    assert!(deleted.get());
}

#[tokio::test]
async fn cancellation_after_delivery_rolls_back_unaccepted_payload() {
    let (reply, result) = oneshot::channel::<EnrollmentResult>();
    let deleted = Cell::new(false);
    let cancel = async {
        let (payload, accepted) = result.await.unwrap().unwrap();
        assert_eq!(payload, vec![1]);
        assert!(!deleted.get());
        drop(accepted);
    };

    tokio::join!(
        finish(ready(Ok(vec![1])), reply, async {
            deleted.set(true);
            Ok(())
        }),
        cancel,
    );
    assert!(deleted.get());
}

#[tokio::test]
async fn acceptance_preserves_the_credential() {
    let (reply, result) = oneshot::channel::<EnrollmentResult>();
    let accept = async {
        let (_, accepted) = result.await.unwrap().unwrap();
        assert!(accepted.send(Decision::Commit).is_ok());
    };

    tokio::join!(
        finish(ready(Ok(vec![1])), reply, async {
            panic!("accepted enrollment must not roll back")
        }),
        accept,
    );
}

#[tokio::test]
async fn rollback_failure_preserves_both_errors() {
    let (reply, result) = oneshot::channel::<EnrollmentResult>();
    finish(
        ready(Err(XSecProtectorError::AuthenticationCancelled)),
        reply,
        ready(Err(XSecProtectorError::AccessDenied)),
    )
    .await;
    assert!(matches!(
        result.await.unwrap(),
        Err(XSecProtectorError::EnrollmentRollbackFailed { enrollment, rollback })
            if matches!(*enrollment, XSecProtectorError::AuthenticationCancelled)
                && matches!(*rollback, XSecProtectorError::AccessDenied)
    ));
}

#[tokio::test]
async fn explicit_rollback_reports_cleanup_result() {
    let (reply, result) = oneshot::channel::<EnrollmentResult>();
    let rollback = async {
        let (_, decision) = result.await.unwrap().unwrap();
        let (reply, result) = oneshot::channel();
        assert!(decision.send(Decision::Rollback(reply)).is_ok());
        assert!(matches!(
            result.await.unwrap(),
            Err(XSecProtectorError::AccessDenied)
        ));
    };

    tokio::join!(
        finish(ready(Ok(vec![1])), reply, ready(Err(XSecProtectorError::AccessDenied))),
        rollback,
    );
}
