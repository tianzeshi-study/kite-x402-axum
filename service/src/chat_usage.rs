//! Optional per-route counts of model work, independent of payment outcome.

use std::{
    fmt::Write as _,
    sync::atomic::{AtomicU64, Ordering},
};

use axum::{
    body::{to_bytes, Body},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;

#[derive(Default, Debug)]
pub(super) struct ChatUsage {
    prompt: AtomicU64,
    completion: AtomicU64,
    unavailable: AtomicU64,
}

#[derive(Deserialize)]
struct Completion {
    object: String,
    usage: Usage,
}

#[derive(Deserialize)]
struct Usage {
    prompt_tokens: u32,
    completion_tokens: u32,
    total_tokens: u32,
}

fn counts(bytes: &[u8]) -> Option<Usage> {
    let Completion { object, usage } = serde_json::from_slice(bytes).ok()?;
    (object == "chat.completion"
        && usage.prompt_tokens.checked_add(usage.completion_tokens)? == usage.total_tokens)
        .then_some(usage)
}

impl ChatUsage {
    // The proxy has already buffered the entire upstream body (maximum 16 MiB).
    // Inspect it before settlement since even a failed payment consumed GPU time.
    pub(super) async fn observe(&self, response: Response) -> Response {
        if response.status() != StatusCode::OK {
            return response;
        }
        if response.headers().contains_key(header::CONTENT_ENCODING) {
            self.unavailable.fetch_add(1, Ordering::Relaxed);
            return response;
        }
        let (parts, body) = response.into_parts();
        let Ok(bytes) = to_bytes(body, usize::MAX).await else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        if let Some(usage) = (bytes.len() <= 1024 * 1024)
            .then(|| counts(&bytes))
            .flatten()
        {
            self.prompt
                .fetch_add(u64::from(usage.prompt_tokens), Ordering::Relaxed);
            self.completion
                .fetch_add(u64::from(usage.completion_tokens), Ordering::Relaxed);
        } else {
            self.unavailable.fetch_add(1, Ordering::Relaxed);
        }
        Response::from_parts(parts, Body::from(bytes))
    }
}

pub(super) fn append(out: &mut String, mut routes: Vec<(&str, &ChatUsage)>) {
    if routes.is_empty() {
        return;
    }
    routes.sort_unstable_by_key(|(labels, _)| *labels);
    out.push_str(concat!(
        "# HELP kite_x402_chat_tokens_total Tokens reported by upstream chat completions before settlement.\n",
        "# TYPE kite_x402_chat_tokens_total counter\n",
    ));
    for (labels, usage) in &routes {
        for (kind, counter) in [("prompt", &usage.prompt), ("completion", &usage.completion)] {
            let count = counter.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "kite_x402_chat_tokens_total{{{labels},kind=\"{kind}\"}} {count}"
            );
        }
    }
    out.push_str(concat!(
        "# HELP kite_x402_chat_usage_unavailable_total HTTP 200 responses without usable chat token counts.\n",
        "# TYPE kite_x402_chat_usage_unavailable_total counter\n",
    ));
    for (labels, usage) in routes {
        let count = usage.unavailable.load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "kite_x402_chat_usage_unavailable_total{{{labels}}} {count}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_inconsistent_or_ambiguous_counts() {
        for fields in [
            r#""prompt_tokens":1,"completion_tokens":2,"total_tokens":4"#,
            r#""prompt_tokens":1,"prompt_tokens":1,"completion_tokens":2,"total_tokens":3"#,
            r#""prompt_tokens":4294967295,"completion_tokens":1,"total_tokens":0"#,
            r#""prompt_tokens":true,"completion_tokens":2,"total_tokens":3"#,
        ] {
            let body = format!(r#"{{"object":"chat.completion","usage":{{{fields}}}}}"#);
            assert!(counts(body.as_bytes()).is_none());
        }
    }
}
