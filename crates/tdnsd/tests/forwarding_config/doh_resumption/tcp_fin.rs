//! S05-FORWARD-003: bounded failure after TCP FIN on HTTP-incomplete DNS DATA.
use super::*;

#[test]
fn s05_forward_003_explicit_tls13_tickets_tcp_fin_retires_incomplete_response() {
    explicit_interruption_trial(Sessions::Tls13Tickets(2), Interruption::TcpFin);
}

#[test]
fn s05_forward_003_native_managed_default_tls13_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Default,
        Sessions::Tls13Tickets(2),
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_managed_conditional_tls13_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Conditional,
        Sessions::Tls13Tickets(2),
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_managed_named_tls13_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Named,
        Sessions::Tls13Tickets(2),
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_default_tls13_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Default,
        Sessions::Tls13Tickets(2),
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_conditional_tls13_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Conditional,
        Sessions::Tls13Tickets(2),
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_named_tls13_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Named,
        Sessions::Tls13Tickets(2),
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_explicit_tls12_stateful_tcp_fin_retires_incomplete_response() {
    explicit_interruption_trial(Sessions::Tls12Cache(8), Interruption::TcpFin);
}

#[test]
fn s05_forward_003_native_managed_default_tls12_stateful_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Default,
        Sessions::Tls12Cache(8),
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_managed_conditional_tls12_stateful_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Conditional,
        Sessions::Tls12Cache(8),
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_managed_named_tls12_stateful_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Named,
        Sessions::Tls12Cache(8),
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_default_tls12_stateful_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Default,
        Sessions::Tls12Cache(8),
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_conditional_tls12_stateful_tcp_fin_retires_incomplete_response()
{
    native_interruption_trial(
        Route::Conditional,
        Sessions::Tls12Cache(8),
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_named_tls12_stateful_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Named,
        Sessions::Tls12Cache(8),
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_explicit_tls12_tickets_tcp_fin_retires_incomplete_response() {
    explicit_interruption_trial(Sessions::Tls12Tickets, Interruption::TcpFin);
}

#[test]
fn s05_forward_003_native_managed_default_tls12_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Default,
        Sessions::Tls12Tickets,
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_managed_conditional_tls12_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Conditional,
        Sessions::Tls12Tickets,
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_managed_named_tls12_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Named,
        Sessions::Tls12Tickets,
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_default_tls12_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Default,
        Sessions::Tls12Tickets,
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_conditional_tls12_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Conditional,
        Sessions::Tls12Tickets,
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_named_tls12_tickets_tcp_fin_retires_incomplete_response() {
    native_interruption_trial(
        Route::Named,
        Sessions::Tls12Tickets,
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_explicit_tls13_without_tickets_tcp_fin_retires_incomplete_response() {
    explicit_interruption_trial(Sessions::Tls13Tickets(0), Interruption::TcpFin);
}

#[test]
fn s05_forward_003_native_managed_default_tls13_without_tickets_tcp_fin_retires_incomplete_response()
 {
    native_interruption_trial(
        Route::Default,
        Sessions::Tls13Tickets(0),
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_default_tls13_without_tickets_tcp_fin_retires_incomplete_response()
 {
    native_interruption_trial(
        Route::Default,
        Sessions::Tls13Tickets(0),
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_explicit_tls12_without_cache_tcp_fin_retires_incomplete_response() {
    explicit_interruption_trial(Sessions::Tls12Cache(0), Interruption::TcpFin);
}

#[test]
fn s05_forward_003_native_managed_default_tls12_without_cache_tcp_fin_retires_incomplete_response()
{
    native_interruption_trial(
        Route::Default,
        Sessions::Tls12Cache(0),
        Pooling::Managed,
        Interruption::TcpFin,
    );
}

#[test]
fn s05_forward_003_native_unpooled_default_tls12_without_cache_tcp_fin_retires_incomplete_response()
{
    native_interruption_trial(
        Route::Default,
        Sessions::Tls12Cache(0),
        Pooling::Hickory,
        Interruption::TcpFin,
    );
}
