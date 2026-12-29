//! S05-FORWARD-003: body errors preserve connection health and bound repair retries.

use std::sync::Arc;

use hickory_net::NetError;

fn assert_same_policy(original: h2::Error, body: h2::Error) {
    let original = NetError::H2(Arc::new(original));
    let body = NetError::H2Body(Arc::new(body));
    assert_eq!(body.is_connection_closed(), original.is_connection_closed());
    assert_eq!(body.is_transport_error(), original.is_transport_error());
    assert_eq!(body.as_metrics_label(), original.as_metrics_label());
}

#[test]
fn s05_forward_003_body_errors_preserve_connection_health_and_metrics() {
    for reason in [
        h2::Reason::REFUSED_STREAM,
        h2::Reason::INTERNAL_ERROR,
        h2::Reason::CANCEL,
    ] {
        assert_same_policy(reason.into(), reason.into());
    }
}

#[test]
fn s05_forward_003_h2_body_failure_cannot_use_implicit_connection_repair() {
    for reason in [
        h2::Reason::REFUSED_STREAM,
        h2::Reason::INTERNAL_ERROR,
        h2::Reason::CANCEL,
    ] {
        let body = NetError::H2Body(Arc::new(reason.into()));
        assert!(!body.can_retry_on_reused_connection());
    }
    let before_headers = NetError::H2(Arc::new(h2::Reason::REFUSED_STREAM.into()));
    assert!(before_headers.can_retry_on_reused_connection());
    assert!(NetError::ConnectionClosed.can_retry_on_reused_connection());
    assert!(!NetError::Timeout.can_retry_on_reused_connection());
}
