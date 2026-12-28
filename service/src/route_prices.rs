use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt::Write as _,
    sync::Arc,
};

use axum::{
    extract::{OriginalUri, Query, Request, State},
    http::{header, uri::PathAndQuery, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use kite_x402_axum::{
    kite::kite_chain_by_name,
    middleware::{
        x402_payment, x402_payment_multi, MultiPaymentConfig, PaymentConfig, ResourceMimeType,
    },
    payment_options::{requirements_all, PaymentOption},
    PaymentMetrics,
};

use super::chat_usage::{self, ChatUsage};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use std::borrow::Cow;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    method: String,
    path: String,
    price: String,
    description: Option<String>,
    mime_type: Option<String>,
    #[serde(default)]
    chat_usage: bool,
    #[serde(default, deserialize_with = "deserialize_extra_options")]
    extra_payment_options: Option<Vec<ExtraOption>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExtraOption {
    network: String,
    price: String,
}

fn deserialize_extra_options<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<ExtraOption>>, D::Error> {
    // An omitted field inherits defaults. Require an explicit array when present.
    Vec::deserialize(deserializer).map(Some)
}

#[derive(Debug)]
struct RoutePrice {
    primary: Arc<PaymentConfig>,
    extras: Option<Vec<PaymentOption>>,
    mime_type: Option<ResourceMimeType>,
    metric_labels: Option<String>,
    usage: Option<Arc<ChatUsage>>,
}

struct ResolvedPrice<'a> {
    config: &'a Arc<PaymentConfig>,
    extras: &'a [PaymentOption],
    mime_type: Option<&'a ResourceMimeType>,
    usage: Option<&'a Arc<ChatUsage>>,
}

#[derive(Debug)]
struct RoutePattern {
    segments: Vec<Option<String>>,
    price: RoutePrice,
}

impl RoutePattern {
    fn matches(&self, path: &str) -> bool {
        let mut segments = path.split('/');
        self.segments.iter().all(|expected| {
            segments.next().is_some_and(|actual| match expected {
                Some(literal) => literal == actual,
                None => !actual.is_empty(),
            })
        }) && segments.next().is_none()
    }

    fn overlaps(&self, segments: &[Option<String>]) -> bool {
        self.segments.len() == segments.len()
            && self
                .segments
                .iter()
                .zip(segments)
                .all(|(left, right)| match (left, right) {
                    (Some(left), Some(right)) => left == right,
                    (Some(literal), None) | (None, Some(literal)) => !literal.is_empty(),
                    (None, None) => true,
                })
    }
}

#[derive(Debug)]
pub(super) struct RoutePrices {
    default: Arc<PaymentConfig>,
    require_match: bool,
    overrides: HashMap<String, HashMap<Method, RoutePrice>>,
    patterns: HashMap<Method, Vec<RoutePattern>>,
    /// Default extras for routes without an explicit list.
    extras: Vec<PaymentOption>,
}

impl RoutePrices {
    pub(super) fn parse(
        value: &str,
        require_match: bool,
        default: Arc<PaymentConfig>,
        default_extras: Vec<PaymentOption>,
        route_metrics: bool,
    ) -> Result<Self, String> {
        if !default_extras.is_empty() {
            let default_option = PaymentOption::new(default.chain, default.price_usd.clone());
            validate_payment_options(&default_option, &default_extras, "default payment options")?;
        }

        let mut overrides: HashMap<String, HashMap<Method, RoutePrice>> = HashMap::new();
        let mut patterns: HashMap<Method, Vec<RoutePattern>> = HashMap::new();
        if !value.trim().is_empty() {
            let rules: Vec<Rule> = serde_json::from_str(value).map_err(|err| err.to_string())?;
            for (index, rule) in rules.into_iter().enumerate() {
                // HTTP methods are case-sensitive and this router only ever sees
                // the canonical uppercase tokens, so a lowercase rule can never
                // match a request: it would silently fall back to the default
                // price. Reject it at parse time instead of mispricing traffic.
                if rule.method != rule.method.to_ascii_uppercase() {
                    return Err(format!(
                        "rule {} method must be an uppercase HTTP method token",
                        index + 1
                    ));
                }
                let method = Method::from_bytes(rule.method.as_bytes())
                    .map_err(|_| format!("rule {} has an invalid HTTP method", index + 1))?;
                let invalid_path = || {
                    format!(
                        "rule {} must specify a concrete HTTP method and a valid path under /v1/",
                        index + 1
                    )
                };
                if rule.method == "*" {
                    return Err(invalid_path());
                }
                let segments = if rule.path.contains(['{', '}']) {
                    Some(
                        parse_path_pattern(&rule.path)
                            .ok_or_else(invalid_path)?
                            .into_iter()
                            // Same canonical form as the request side.
                            .filter(|segment| segment.as_deref() != Some(""))
                            .map(|segment| {
                                segment.map(|literal| {
                                    canonical_price_path(&format!("/{literal}"))[1..].to_owned()
                                })
                            })
                            .collect::<Vec<_>>(),
                    )
                } else {
                    if !is_paid_path(&rule.path) {
                        return Err(invalid_path());
                    }
                    None
                };
                default
                    .chain
                    .parse_price(&rule.price)
                    .map_err(|err| format!("rule {} has an invalid USD price: {err}", index + 1))?;

                let description = match rule.description {
                    Some(description)
                        if description.trim().is_empty()
                            || description.len() > 500
                            || description.chars().any(char::is_control) =>
                    {
                        return Err(format!(
                            "rule {} description must be nonblank, up to 500 UTF-8 bytes, and free of control characters",
                            index + 1
                        ));
                    }
                    Some(description) => description,
                    None => default.description.clone(),
                };
                let mime_type = if let Some(value) = rule.mime_type {
                    Some(ResourceMimeType::parse(&value).ok_or_else(|| {
                        format!(
                            "rule {} mime_type must be a concrete type/subtype without parameters",
                            index + 1
                        )
                    })?)
                } else {
                    None
                };
                let extras = rule
                    .extra_payment_options
                    .map(|extras| parse_extra_options(extras, index + 1))
                    .transpose()?;
                let metrics = if route_metrics {
                    default.metrics.as_ref().map(|aggregate| {
                        Arc::new(PaymentMetrics::with_aggregate(Arc::clone(aggregate)))
                    })
                } else {
                    default.metrics.clone()
                };
                let primary = Arc::new(PaymentConfig {
                    price_usd: rule.price,
                    description,
                    metrics,
                    ..default.as_ref().clone()
                });
                let effective_extras = extras.as_deref().unwrap_or(&default_extras);
                if !effective_extras.is_empty() {
                    let primary_option =
                        PaymentOption::new(primary.chain, primary.price_usd.clone());
                    validate_payment_options(
                        &primary_option,
                        effective_extras,
                        &format!("rule {} payment options", index + 1),
                    )?;
                }
                // The validated method and path exclude characters that need label escaping.
                let metric_labels = (route_metrics && primary.metrics.is_some())
                    .then(|| format!(r#"method="{method}",route="{}""#, rule.path));
                let price = RoutePrice {
                    primary,
                    extras,
                    mime_type,
                    usage: (rule.chat_usage && metric_labels.is_some())
                        .then(|| Arc::new(ChatUsage::default())),
                    metric_labels,
                };
                if let Some(segments) = segments {
                    let method_patterns = patterns.entry(method).or_default();
                    if method_patterns
                        .iter()
                        .any(|pattern| pattern.overlaps(&segments))
                    {
                        return Err(format!(
                            "rule {} overlaps an earlier path template for the same HTTP method",
                            index + 1
                        ));
                    }
                    method_patterns.push(RoutePattern { segments, price });
                } else if overrides
                    .entry(canonical_price_path(&rule.path).into_owned())
                    .or_default()
                    .insert(method, price)
                    .is_some()
                {
                    return Err(format!("rule {} duplicates a method and path", index + 1));
                }
            }
        }
        let prices = Self {
            default,
            require_match,
            overrides,
            patterns,
            extras: default_extras,
        };
        if require_match && !prices.has_overrides() {
            return Err("ROUTE_PRICES_REQUIRE_MATCH=true requires at least one route rule".into());
        }
        Ok(prices)
    }

    fn rules(&self) -> impl Iterator<Item = &RoutePrice> {
        self.overrides.values().flat_map(HashMap::values).chain(
            self.patterns
                .values()
                .flatten()
                .map(|pattern| &pattern.price),
        )
    }

    pub(super) fn append_prometheus(&self, out: &mut String) {
        let mut snapshots: Vec<_> = self
            .rules()
            .filter_map(|rule| {
                let labels = rule.metric_labels.as_deref()?;
                let metrics = rule.primary.metrics.as_ref()?;
                Some((labels, metrics.snapshot()))
            })
            .collect();
        if snapshots.is_empty() {
            return;
        }
        chat_usage::append(
            out,
            self.rules()
                .filter_map(|rule| Some((rule.metric_labels.as_deref()?, rule.usage.as_deref()?)))
                .collect(),
        );
        snapshots.sort_unstable_by_key(|(labels, _)| *labels);
        out.push_str(concat!(
            "# HELP kite_x402_route_challenges_total Payment challenges issued per configured route.\n",
            "# TYPE kite_x402_route_challenges_total counter\n",
        ));
        for (labels, snapshot) in &snapshots {
            let _ = writeln!(
                out,
                "kite_x402_route_challenges_total{{{labels}}} {}",
                snapshot.challenges_total
            );
        }
        out.push_str(concat!(
            "# HELP kite_x402_route_settlements_total Payment settlement attempts per configured route and result.\n",
            "# TYPE kite_x402_route_settlements_total counter\n",
        ));
        for (labels, snapshot) in snapshots {
            for (result, count) in [
                ("success", snapshot.settlements_success),
                ("failed", snapshot.settlements_failed),
            ] {
                let _ = writeln!(
                    out,
                    "kite_x402_route_settlements_total{{{labels},result=\"{result}\"}} {count}"
                );
            }
        }
    }

    pub(super) fn advertised_networks(&self) -> Vec<&'static str> {
        let mut networks = BTreeSet::from([self.default.chain.network]);
        let mut include_default_extras = !self.require_match;
        for route in self.rules() {
            if let Some(extras) = &route.extras {
                networks.extend(extras.iter().map(|option| option.chain.network));
            } else {
                include_default_extras = true;
            }
        }
        if include_default_extras {
            networks.extend(self.extras.iter().map(|option| option.chain.network));
        }
        networks.into_iter().collect()
    }

    pub(super) fn has_overrides(&self) -> bool {
        !self.overrides.is_empty() || !self.patterns.is_empty()
    }

    pub(super) fn discovery_routes(&self, value: &str) -> Result<Vec<QuoteTarget>, String> {
        if value.trim().is_empty() {
            return Ok(Vec::new());
        }
        let targets: Vec<QuoteTarget> = serde_json::from_str(value)
            .map_err(|_| "expected a JSON array of method/path pairs")?;
        let mut seen = HashSet::new();
        for (index, target) in targets.iter().enumerate() {
            let entry = index + 1;
            let Some(method) = target.validated_method() else {
                return Err(format!(
                    "entry {entry} must specify an uppercase HTTP method and a concrete URL-encoded path under /v1/"
                ));
            };
            if self.price_for(&method, &target.path).is_none() {
                return Err(format!("entry {entry} must match a ROUTE_PRICES_USD rule"));
            }
            if !seen.insert((&target.method, &target.path)) {
                return Err(format!(
                    "entry {entry} duplicates an earlier method/path pair"
                ));
            }
        }
        Ok(targets)
    }

    fn resolve(&self, method: &Method, path: &str) -> Option<ResolvedPrice<'_>> {
        let route = self.price_for(method, path);
        if self.require_match && route.is_none() {
            return None;
        }
        let config = route.map_or(&self.default, |route| &route.primary);
        let extras = route
            .and_then(|route| route.extras.as_deref())
            .unwrap_or(&self.extras);
        Some(ResolvedPrice {
            config,
            extras,
            usage: route.and_then(|rule| rule.usage.as_ref()),
            mime_type: route.and_then(|route| route.mime_type.as_ref()),
        })
    }

    fn price_for(&self, method: &Method, path: &str) -> Option<&RoutePrice> {
        let path = canonical_price_path(path);
        let path = path.as_ref();
        self.overrides
            .get(path)
            .and_then(|methods| methods.get(method))
            .or_else(|| {
                let path = path.strip_prefix("/v1/")?;
                self.patterns
                    .get(method)?
                    .iter()
                    .find(|pattern| pattern.matches(path))
                    .map(|pattern| &pattern.price)
            })
    }
}

/// Reject duplicate wire-level payment requirements before serving a 402 challenge.
///
/// Prices are normalized to asset units so equivalent values such as `"0.05"`
/// and `"$0.05"` cannot appear as separate choices. Invalid prices are left to
/// the request-time validation used by the existing payment middleware.
pub(super) fn validate_payment_options(
    primary: &PaymentOption,
    extras: &[PaymentOption],
    context: &str,
) -> Result<(), String> {
    let mut seen = HashSet::new();
    for (index, option) in std::iter::once(primary).chain(extras.iter()).enumerate() {
        let Ok(amount) = option.chain.parse_price(&option.price_usd) else {
            continue;
        };
        let key = (option.chain.network, amount.asset, amount.amount);
        if !seen.insert(key) {
            return Err(format!(
                "{context} option {} duplicates an earlier payment option",
                index + 1
            ));
        }
    }
    Ok(())
}

fn parse_extra_options(
    extras: Vec<ExtraOption>,
    rule: usize,
) -> Result<Vec<PaymentOption>, String> {
    extras
        .into_iter()
        .enumerate()
        .map(|(index, extra)| {
            let network = extra.network.trim();
            let location = || format!("rule {rule} extra_payment_options entry {}", index + 1);
            if network.is_empty() {
                return Err(format!("{} needs a network", location()));
            }
            let chain =
                kite_chain_by_name(network).map_err(|err| format!("{}: {err}", location()))?;
            chain
                .parse_price(&extra.price)
                .map_err(|err| format!("{} has an invalid USD price: {err}", location()))?;
            Ok(PaymentOption::new(chain, extra.price))
        })
        .collect()
}

/// The form of a path used **only to look up its price**.
///
/// The proxy forwards the request path byte for byte, and common upstream
/// servers treat several spellings as the same resource: unreserved
/// characters may be percent-encoded (`%70remium` is `premium`), repeated
/// slashes are often merged, and a trailing slash is often ignored. If the
/// price lookup compared raw bytes, `GET /v1/%70remium` would miss the rule for
/// `/v1/premium` and be charged the default price for the premium resource.
///
/// Canonicalization therefore (1) decodes percent-escapes of unreserved
/// characters (`A-Z a-z 0-9 - . _ ~`, RFC 3986 section 2.3), (2) upper-cases the
/// hex digits of the escapes it keeps, (3) removes empty segments and (4) drops
/// a trailing slash. Encoded separators (`%2f`, `%5c`) are deliberately kept
/// as they are: whether they act as separators depends on the upstream.
/// Case is significant, as it is for almost every upstream.
fn canonical_price_path(path: &str) -> Cow<'_, str> {
    let canonical_segment = |segment: &str| -> String {
        let bytes = segment.as_bytes();
        let mut out = String::with_capacity(segment.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                let value = (hex_value(bytes[i + 1]) << 4) | hex_value(bytes[i + 2]);
                if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
                    out.push(char::from(value));
                } else {
                    out.push('%');
                    out.push(char::from(bytes[i + 1].to_ascii_uppercase()));
                    out.push(char::from(bytes[i + 2].to_ascii_uppercase()));
                }
                i += 3;
            } else {
                // `segment` is valid UTF-8; copy the whole character.
                let ch = segment[i..]
                    .chars()
                    .next()
                    .expect("index is on a char boundary");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    };

    let mut canonical = String::with_capacity(path.len());
    for segment in path.split('/').filter(|segment| !segment.is_empty()) {
        canonical.push('/');
        canonical.push_str(&canonical_segment(segment));
    }
    if canonical.is_empty() {
        canonical.push('/');
    }
    if canonical == path {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(canonical)
    }
}

fn hex_value(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        _ => digit - b'A' + 10,
    }
}

fn is_paid_path(path: &str) -> bool {
    path.strip_prefix("/v1/")
        .is_some_and(|suffix| !suffix.is_empty())
        && is_encoded_path(path)
        && !path.contains('*')
        && path.parse::<PathAndQuery>().is_ok()
        && !path.split('/').any(|segment| {
            let decoded = segment.replace("%2e", ".").replace("%2E", ".");
            matches!(decoded.as_str(), "." | "..")
        })
}

fn parse_path_pattern(path: &str) -> Option<Vec<Option<String>>> {
    let mut validation_path = String::from("/v1");
    let mut segments = Vec::new();
    for segment in path.strip_prefix("/v1/")?.split('/') {
        validation_path.push('/');
        if let Some(name) = segment
            .strip_prefix('{')
            .and_then(|part| part.strip_suffix('}'))
        {
            let mut bytes = name.bytes();
            if !bytes
                .next()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
                || !bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return None;
            }
            validation_path.push('x');
            segments.push(None);
        } else {
            validation_path.push_str(segment);
            segments.push(Some(segment.to_owned()));
        }
    }
    is_paid_path(&validation_path).then_some(segments)
}

fn is_encoded_path(path: &str) -> bool {
    // Reject characters that URL parsing would encode, strip, or treat as delimiters.
    path.bytes().all(|byte| {
        byte.is_ascii_graphic()
            && !matches!(
                byte,
                b'"' | b'<' | b'>' | b'`' | b'{' | b'}' | b'\\' | b'?' | b'#'
            )
    }) && path.match_indices('%').all(|(index, _)| {
        path.as_bytes()
            .get(index + 1..index + 3)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    })
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct QuoteTarget {
    method: String,
    path: String,
}

impl QuoteTarget {
    fn validated_method(&self) -> Option<Method> {
        let method = Method::from_bytes(self.method.as_bytes()).ok()?;
        (method != "*"
            && !self.method.bytes().any(|byte| byte.is_ascii_lowercase())
            && is_paid_path(&self.path))
        .then_some(method)
    }
}

pub(super) async fn route_quote(
    State(prices): State<Arc<RoutePrices>>,
    Query(target): Query<QuoteTarget>,
) -> Response {
    let no_store = [(header::CACHE_CONTROL, "no-store")];
    let Some(method) = target.validated_method() else {
        return invalid_quote_target();
    };
    let Some(ResolvedPrice { config, extras, .. }) = prices.resolve(&method, &target.path) else {
        return (no_store, super::not_found().await).into_response();
    };
    match requirements_all(&payment_options(config, extras), &config.pay_to) {
        Ok(accepts) => (
            no_store,
            Json(json!({
                "x402Version": 2,
                "method": target.method,
                "path": target.path,
                "accepts": accepts,
            })),
        )
            .into_response(),
        Err(error) => {
            tracing::error!(%error, "Failed to compute route quote");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                no_store,
                Json(json!({"error": "invalid_payment_configuration"})),
            )
                .into_response()
        }
    }
}

fn invalid_quote_target() -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": "invalid_quote_target",
            "message": "specify an uppercase HTTP method and a concrete URL-encoded path under /v1/",
        })),
    ).into_response()
}

fn payment_options(config: &PaymentConfig, extras: &[PaymentOption]) -> Vec<PaymentOption> {
    let mut options = vec![PaymentOption::new(config.chain, config.price_usd.clone())];
    options.extend_from_slice(extras);
    options
}

pub(super) async fn route_payment(
    State(prices): State<Arc<RoutePrices>>,
    OriginalUri(uri): OriginalUri,
    mut req: Request,
    next: Next,
) -> Response {
    // Reject raw paths the proxy would rewrite before forwarding.
    if prices.has_overrides() && !is_encoded_path(uri.path()) {
        return (
            StatusCode::BAD_REQUEST,
            "request path must use URL encoding",
        )
            .into_response();
    }
    // Match the full public path before Axum strips the /v1 prefix.
    let Some(ResolvedPrice {
        config,
        extras,
        mime_type,
        usage,
    }) = prices.resolve(req.method(), uri.path())
    else {
        return super::not_found().await.into_response();
    };
    if let Some(usage) = usage {
        req.extensions_mut().insert(Arc::clone(usage));
    }
    if let Some(mime_type) = mime_type {
        req.extensions_mut().insert(mime_type.clone());
    }
    if extras.is_empty() {
        return x402_payment(State(Arc::clone(config)), req, next).await;
    }
    // Use the same route options for the challenge, verification and settlement.
    let multi = Arc::new(MultiPaymentConfig {
        pay_to: config.pay_to.clone(),
        options: payment_options(config, extras),
        description: config.description.clone(),
        facilitator: config.facilitator.clone(),
        expiration_guard: config.expiration_guard,
        metrics: config.metrics.clone(),
        nonce_guard: config.nonce_guard.clone(),
        settlement_ledger: config.settlement_ledger.clone(),
        webhooks: config.webhooks.clone(),
    });
    x402_payment_multi(State(multi), req, next).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_config() -> Arc<PaymentConfig> {
        Arc::new(PaymentConfig::new(
            "0x2222222222222222222222222222222222222222",
            kite_chain_by_name("testnet").expect("testnet chain"),
            "0.01",
            "test",
            kite_x402_axum::facilitator::FacilitatorClient::new("http://127.0.0.1:9"),
        ))
    }

    fn parse(rules: &str) -> Result<RoutePrices, String> {
        RoutePrices::parse(rules, false, default_config(), Vec::new(), false)
    }

    #[test]
    fn uppercase_methods_keep_their_override() {
        let prices = parse(r#"[{"method":"GET","path":"/v1/premium","price":"0.05"}]"#)
            .expect("uppercase rule parses");
        let matched = prices
            .price_for(&Method::GET, "/v1/premium")
            .expect("GET /v1/premium has a rule");
        assert_eq!(matched.primary.price_usd, "0.05");
    }

    /// `Method::from_bytes` accepts any token, so `"get"` used to parse into a
    /// method no real request can carry: the rule silently never matched and
    /// the route was charged the default price. Fail at startup instead.
    #[test]
    fn lowercase_methods_are_rejected_instead_of_never_matching() {
        for method in ["get", "Get", "pOsT", "delete"] {
            let rules = format!(r#"[{{"method":"{method}","path":"/v1/premium","price":"0.05"}}]"#);
            let error = parse(&rules).expect_err(method);
            assert!(error.contains("uppercase HTTP method"), "{method}: {error}");
        }
    }

    /// The uppercase check must not reject the tokens that are already valid.
    #[test]
    fn standard_and_extension_methods_still_parse() {
        let rules = r#"[
            {"method":"POST","path":"/v1/jobs","price":"0.05"},
            {"method":"PURGE","path":"/v1/cache","price":"0.05"}
        ]"#;
        let prices = parse(rules).expect("uppercase methods parse");
        assert!(prices.price_for(&Method::POST, "/v1/jobs").is_some());
        assert!(prices
            .price_for(&Method::from_bytes(b"PURGE").unwrap(), "/v1/cache")
            .is_some());
    }

    // ---- randomized tests ---------------------------------------------------

    use crate::test_util::Rng;
    use serde_json::json;

    /// A generated rule: an exact path or a one-wildcard template.
    #[derive(Clone, Debug)]
    struct GenRule {
        method: &'static str,
        /// `Some(literal)` or `None` for a `{id}` wildcard, per path segment.
        segments: Vec<Option<&'static str>>,
        price: String,
    }

    impl GenRule {
        fn is_template(&self) -> bool {
            self.segments.iter().any(Option::is_none)
        }
        fn path(&self) -> String {
            let parts: Vec<&str> = self.segments.iter().map(|s| s.unwrap_or("{id}")).collect();
            format!("/v1/{}", parts.join("/"))
        }
    }

    const LITERALS: [&str; 3] = ["a", "b", "c"];

    fn random_rule(rng: &mut Rng, number: usize) -> GenRule {
        let len = 1 + rng.index(3);
        GenRule {
            method: ["GET", "POST"][rng.index(2)],
            segments: (0..len)
                .map(|_| {
                    if rng.chance(3) {
                        None
                    } else {
                        Some(LITERALS[rng.index(LITERALS.len())])
                    }
                })
                .collect(),
            // Distinct, valid prices so the winning rule can be identified.
            price: format!("0.{:03}", number + 1),
        }
    }

    /// Whether two templates of the same length could match one request path.
    fn templates_overlap(a: &GenRule, b: &GenRule) -> bool {
        a.segments.len() == b.segments.len()
            && a.segments
                .iter()
                .zip(&b.segments)
                .all(|(x, y)| match (x, y) {
                    (Some(x), Some(y)) => x == y,
                    _ => true,
                })
    }

    #[test]
    fn rule_sets_are_accepted_or_rejected_exactly_like_a_reference_and_price_the_right_route() {
        let mut rng = Rng::new(0x9071);
        let mut accepted = 0;
        let mut rejected = 0;
        for round in 0..1_500 {
            let rules: Vec<GenRule> = (0..1 + rng.index(5))
                .map(|i| random_rule(&mut rng, i))
                .collect();

            // Reference verdict, rule by rule.
            let mut verdict_ok = true;
            for (i, rule) in rules.iter().enumerate() {
                let earlier = &rules[..i];
                let clash = if rule.is_template() {
                    earlier.iter().any(|e| {
                        e.is_template() && e.method == rule.method && templates_overlap(e, rule)
                    })
                } else {
                    earlier.iter().any(|e| {
                        !e.is_template() && e.method == rule.method && e.segments == rule.segments
                    })
                };
                if clash {
                    verdict_ok = false;
                    break;
                }
            }

            let json_rules: Vec<_> = rules
                .iter()
                .map(|r| json!({"method": r.method, "path": r.path(), "price": r.price}))
                .collect();
            let parsed = parse(&serde_json::to_string(&json_rules).unwrap());
            assert_eq!(
                parsed.is_ok(),
                verdict_ok,
                "round {round}: {rules:?} -> {:?}",
                parsed.as_ref().err()
            );
            let Ok(prices) = parsed else {
                rejected += 1;
                continue;
            };
            accepted += 1;

            // Price lookups against a reference over a path space that includes
            // empty segments, wrong case and extra/missing segments.
            let method_pool = [Method::GET, Method::POST, Method::DELETE];
            let segment_pool = ["a", "b", "c", "A", "", "d", "a%2Fb"];
            for _ in 0..40 {
                let method = &method_pool[rng.index(method_pool.len())];
                let count = 1 + rng.index(4);
                let segments: Vec<&str> = (0..count)
                    .map(|_| segment_pool[rng.index(segment_pool.len())])
                    .collect();
                let path = format!("/v1/{}", segments.join("/"));

                // Price lookup canonicalizes the request: empty segments (repeated
                // or trailing slashes) do not count.
                let canon: Vec<&str> = segments.iter().copied().filter(|s| !s.is_empty()).collect();
                let canon_path = format!("/v1/{}", canon.join("/"));
                let exact = rules.iter().find(|r| {
                    !canon.is_empty()
                        && !r.is_template()
                        && r.method == method.as_str()
                        && r.path() == canon_path
                });
                let template = || {
                    rules.iter().find(|r| {
                        r.is_template()
                            && r.method == method.as_str()
                            && r.segments.len() == canon.len()
                            && r.segments.iter().zip(&canon).all(|(want, got)| match want {
                                Some(literal) => literal == got,
                                None => !got.is_empty(),
                            })
                    })
                };
                let expected = exact.or_else(template).map(|r| r.price.clone());
                let got = prices
                    .price_for(method, &path)
                    .map(|p| p.primary.price_usd.clone());
                assert_eq!(
                    got, expected,
                    "round {round}: {method} {path} with {rules:?}"
                );
            }
        }
        assert!(
            accepted > 800 && rejected > 150,
            "unbalanced: {accepted} accepted, {rejected} rejected"
        );
    }

    #[test]
    fn rule_parsing_never_panics_on_hostile_input() {
        let mut rng = Rng::new(0x51AB);
        let valid = r#"[{"method":"GET","path":"/v1/a/{id}","price":"0.01","extra_payment_options":[{"network":"mainnet","price":"0.02"}]}]"#;
        for _ in 0..20_000 {
            let text = match rng.below(4) {
                0 => rng.hostile_string(60),
                1 => {
                    // One-character edit of a valid document.
                    let mut chars: Vec<char> = valid.chars().collect();
                    let at = rng.index(chars.len());
                    chars[at] = rng.hostile_string(1).chars().next().unwrap_or('x');
                    chars.into_iter().collect()
                }
                2 => valid[..rng.index(valid.len())].to_owned(),
                _ => format!(
                    r#"[{{"method":{:?},"path":{:?},"price":{:?}}}]"#,
                    rng.hostile_string(8),
                    format!("/v1/{}", rng.hostile_string(12)),
                    rng.hostile_string(8)
                ),
            };
            for require_match in [false, true] {
                let _ =
                    RoutePrices::parse(&text, require_match, default_config(), Vec::new(), false);
            }
        }
    }

    /// Whatever a rule accepts as a paid path must survive the checks the
    /// request side applies to real paths: no dot segments, encoded or not.
    #[test]
    fn accepted_rule_paths_never_contain_dot_segments_or_encoding_tricks() {
        let mut rng = Rng::new(0xD07);
        let pieces = [
            "a", ".", "..", "%2e", "%2E", "%2e%2e", "%2f", "%5c", "%zz", "%", "//", "{id}", "{",
            "}", "?", "#", "é", " ", "*",
        ];
        for _ in 0..20_000 {
            let count = 1 + rng.index(5);
            let path = format!(
                "/v1/{}",
                (0..count)
                    .map(|_| pieces[rng.index(pieces.len())])
                    .collect::<Vec<_>>()
                    .join("/")
            );
            let text =
                serde_json::to_string(&json!([{"method": "GET", "path": path, "price": "0.01"}]))
                    .unwrap();
            if parse(&text).is_ok() {
                for segment in path.split('/') {
                    let decoded = segment.replace("%2e", ".").replace("%2E", ".");
                    assert!(
                        decoded != "." && decoded != "..",
                        "dot segment accepted in {path:?}"
                    );
                }
                assert!(
                    !path.contains(['?', '#', '*', '\\', ' ', '"', '<', '>']),
                    "{path:?}"
                );
            }
        }
    }

    /// A route with a premium price must not be reachable at the default price
    /// through an alias that an upstream server treats as the same resource.
    #[test]
    fn aliases_of_a_priced_path_are_charged_the_priced_amount() {
        let prices = parse(
            r#"[{"method":"GET","path":"/v1/premium","price":"0.50"},
                {"method":"GET","path":"/v1/reports/{id}","price":"0.25"}]"#,
        )
        .unwrap();
        let price = |path: &str| {
            prices
                .price_for(&Method::GET, path)
                .map(|p| p.primary.price_usd.clone())
        };
        for alias in [
            "/v1/premium",
            "/v1/%70remium",
            "/v1/p%72emium",
            "/v1/%70%72%65%6d%69%75%6d",
            "/v1//premium",
            "/v1///premium",
            "/v1/premium/",
            "/v1/premium//",
            "/v1//%70remium/",
        ] {
            assert_eq!(price(alias).as_deref(), Some("0.50"), "{alias}");
        }
        for alias in [
            "/v1/reports/42",
            "/v1/reports/%34%32",
            "/v1/reports//42",
            "/v1/reports/42/",
            "/v1//reports/42//",
        ] {
            assert_eq!(price(alias).as_deref(), Some("0.25"), "{alias}");
        }
        // Not aliases: different case, different resource, encoded separators
        // (left alone because their meaning depends on the upstream).
        for other in [
            "/v1/Premium",
            "/v1/%50remium",
            "/v1/premium2",
            "/v1/premium%2f",
            "/v1/a/premium",
        ] {
            assert_eq!(price(other), None, "{other}");
        }
    }

    /// Pricing must be invariant under spellings an upstream treats as the same
    /// resource: percent-encoded unreserved characters (any hex case), repeated
    /// slashes and trailing slashes.
    #[test]
    fn price_lookup_is_invariant_under_equivalent_spellings() {
        let mut rng = Rng::new(0xA11A5);
        for round in 0..2_000 {
            let rules: Vec<GenRule> = (0..1 + rng.index(5))
                .map(|i| random_rule(&mut rng, i))
                .collect();
            let json_rules: Vec<_> = rules
                .iter()
                .map(|r| json!({"method": r.method, "path": r.path(), "price": r.price}))
                .collect();
            let Ok(prices) = parse(&serde_json::to_string(&json_rules).unwrap()) else {
                continue;
            };
            for _ in 0..20 {
                let method = if rng.chance(2) {
                    Method::GET
                } else {
                    Method::POST
                };
                let count = 1 + rng.index(3);
                let segments: Vec<&str> = (0..count)
                    .map(|_| ["a", "b", "c", "d"][rng.index(4)])
                    .collect();
                let plain = format!("/v1/{}", segments.join("/"));

                let mut alias = String::from("/v1");
                for segment in &segments {
                    for _ in 0..1 + rng.index(3) {
                        alias.push('/');
                    }
                    for ch in segment.chars() {
                        if rng.chance(2) {
                            let escaped = format!("%{:02x}", ch as u32);
                            alias.push_str(&if rng.chance(2) {
                                escaped.to_uppercase()
                            } else {
                                escaped
                            });
                        } else {
                            alias.push(ch);
                        }
                    }
                }
                for _ in 0..rng.index(3) {
                    alias.push('/');
                }

                let price = |p: &str| {
                    prices
                        .price_for(&method, p)
                        .map(|r| r.primary.price_usd.clone())
                };
                assert_eq!(
                    price(&alias),
                    price(&plain),
                    "round {round}: {alias} vs {plain} with {rules:?}"
                );
            }
        }
    }

    #[test]
    fn hostile_paths_never_reach_the_prometheus_labels() {
        let mut rng = crate::test_util::Rng::new(0x1abe1);
        let atoms = [
            "a", "7", "/", "{id}", "{", "}", "\"", "\\", "\n", "%22", "%5C", "%0A", "%", "é", " ",
            "?", "#", "..", "%2e", "v1",
        ];
        let mut accepted = 0;
        for _ in 0..20_000 {
            let tail: String = (0..rng.below(6))
                .map(|_| atoms[rng.index(atoms.len())])
                .collect();
            let rules =
                json!([{ "method": "GET", "path": format!("/v1/{tail}"), "price": "0.01" }]);
            let default = Arc::new(
                default_config()
                    .as_ref()
                    .clone()
                    .with_metrics(Arc::new(PaymentMetrics::new())),
            );
            let Ok(prices) =
                RoutePrices::parse(&rules.to_string(), false, default, Vec::new(), true)
            else {
                continue;
            };
            accepted += 1;
            let mut out = String::new();
            prices.append_prometheus(&mut out);
            // One challenge sample and two settlement samples, each on one line,
            // with only the quotes that delimit the label values.
            let samples: Vec<_> = out.lines().filter(|l| !l.starts_with('#')).collect();
            assert_eq!(samples.len(), 3, "{tail:?}: {out}");
            for line in &samples {
                let quotes = line.matches('"').count();
                assert!(quotes == 4 || quotes == 6, "{tail:?}: {line}");
                assert!(!line.contains('\\'), "{tail:?}: {line}");
            }
        }
        assert!(
            accepted > 100,
            "the generator must reach the accepted cases"
        );
    }
}
