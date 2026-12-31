use std::future::Future;

use tokio::sync::oneshot;

use crate::{XSecProtectorError, XSecProtectorResult};

type EnrollmentResult = XSecProtectorResult<(Vec<u8>, oneshot::Sender<()>)>;

pub(super) async fn finish(
    wrap: impl Future<Output = XSecProtectorResult<Vec<u8>>>,
    reply: oneshot::Sender<EnrollmentResult>,
    rollback: impl Future<Output = XSecProtectorResult<()>>,
) {
    match wrap.await {
        Ok(payload) => {
            let (accepted, acceptance) = oneshot::channel();
            if reply.send(Ok((payload, accepted))).is_err() || acceptance.await.is_err() {
                // Cancellation can also occur after sending and before acceptance.
                let _ = rollback.await;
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
