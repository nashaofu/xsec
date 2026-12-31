use std::future::Future;

use tokio::sync::oneshot;

use crate::{XSecProtectorError, XSecProtectorResult};

pub(super) enum Decision {
    Commit,
    Rollback(oneshot::Sender<XSecProtectorResult<()>>),
}

type EnrollmentResult = XSecProtectorResult<(Vec<u8>, oneshot::Sender<Decision>)>;

pub(super) async fn finish(
    wrap: impl Future<Output = XSecProtectorResult<Vec<u8>>>,
    reply: oneshot::Sender<EnrollmentResult>,
    rollback: impl Future<Output = XSecProtectorResult<()>>,
) {
    match wrap.await {
        Ok(payload) => {
            let (decision, outcome) = oneshot::channel();
            if reply.send(Ok((payload, decision))).is_err() {
                let _ = rollback.await;
                return;
            }
            match outcome.await {
                Ok(Decision::Commit) => {}
                Ok(Decision::Rollback(result)) => {
                    let _ = result.send(rollback.await);
                }
                Err(_) => {
                    let _ = rollback.await;
                }
            }
        }
        Err(enrollment) => {
            let error = match rollback.await {
                Ok(()) => enrollment,
                Err(rollback) => XSecProtectorError::EnrollmentRollbackFailed {
                    enrollment: Box::new(enrollment),
                    rollback: Box::new(rollback),
                },
            };
            let _ = reply.send(Err(error));
        }
    }
}
