use std::{error::Error, fmt, io};

#[derive(Debug)]
pub(super) enum BodyError {
    H2(h2::Error),
    H1(hyper::Error),
}

impl fmt::Display for BodyError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("DoH response body could not be read completely")
    }
}

impl Error for BodyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(match self {
            Self::H2(error) => error,
            Self::H1(error) => error,
        })
    }
}

/// Identify a failed HTTP body read after response headers were received.
/// Setup, request writes, deadlines and DNS validation errors are not marked.
/// The underlying error remains available through the standard source chain.
pub fn is_doh_body_error(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|error| error.is::<BodyError>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_diagnostics_require_the_read_phase_marker() {
        let body = io::Error::other(BodyError::H2(h2::Reason::CANCEL.into()));
        assert!(is_doh_body_error(&body));
        let marker = body.get_ref().unwrap().downcast_ref::<BodyError>().unwrap();
        assert!(marker.source().unwrap().is::<h2::Error>());

        for error in [
            io::Error::other(h2::Error::from(h2::Reason::CANCEL)),
            io::Error::other(body.to_string()),
            io::Error::from(io::ErrorKind::TimedOut),
            io::Error::from(io::ErrorKind::InvalidData),
        ] {
            assert!(!is_doh_body_error(&error));
        }
    }
}
