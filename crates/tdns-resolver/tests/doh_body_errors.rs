//! S05-FORWARD-003: body error attribution preserves native retry classification.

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
fn s05_forward_003_body_errors_preserve_connection_retry_policy() {
    for reason in [
        h2::Reason::REFUSED_STREAM,
        h2::Reason::INTERNAL_ERROR,
        h2::Reason::CANCEL,
    ] {
        assert_same_policy(reason.into(), reason.into());
    }
}
