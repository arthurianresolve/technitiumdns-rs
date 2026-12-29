/// Render the pinned original's HTTP body-copy failure diagnostics.
/// `question` is the canonical DNS question, never a backend error message.
/// The original emits EDE 13 even on the first failure; this pair does not
/// imply that the current request was served from a failure cache.
pub fn doh_body_failure_ede(question: &str) -> [Vec<u8>; 2] {
    [
        (
            0u16,
            format!("Resolver exception for {question}: Error while copying content to a stream."),
        ),
        (13, question.to_owned()),
    ]
    .map(|(code, text)| {
        let mut data = Vec::with_capacity(2 + text.len());
        data.extend_from_slice(&code.to_be_bytes());
        data.extend_from_slice(text.as_bytes());
        data
    })
}
