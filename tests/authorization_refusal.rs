//! The Rust SDK against the shared refusal and withdrawal contract
//! (packages/mcp-schemas/vectors/authorization-refusal-vectors.json): the `x-intyga-refusal` code on
//! a refused `consume` or `withdraw`, the closed lists, the withdraw request, and the WITHDRAWN
//! status. Every SDK runs the same file.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::OnceLock;
use std::time::Duration;

use intyga_sdk::{
    ApprovalGuard, ApprovalGuardError, ApprovalGuardOptions, ApprovalStatus, ApproverTrustAnchor,
    AuthorizeOptions, Client, ClientOptions, ConsumeResult, GatewayError, HttpResponse,
    RequireApprovalOptions, Transport, TransportError, AUTHORIZATION_REFUSALS, WITHDRAW_REASONS,
};
use serde_json::{json, Value};

/// The committed contract file — never a copy of it, so a change to the contract fails here.
/// The `/vectors/` spelling is what scripts/build-public-tree.sh rewrites to the copy
/// vendored into the public sdk-rust repository.
const VECTORS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/vectors/authorization-refusal-vectors.json"
);

fn v() -> &'static Value {
    static CELL: OnceLock<Value> = OnceLock::new();
    CELL.get_or_init(|| {
        let text =
            std::fs::read_to_string(VECTORS).expect("read authorization-refusal-vectors.json");
        serde_json::from_str(&text).expect("parse authorization-refusal-vectors.json")
    })
}

fn text(value: &'static Value, what: &str) -> &'static str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("{what} is not a string"))
}

const GATEWAY: &str = "https://gateway.example";

/// The gateway's public error envelope: a refusal's body never says why.
const CONFLICT: &str = r#"{"error":{"code":"CONFLICT","message":"Conflict.","requestId":"req-1"}}"#;

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

fn reply(status: u16, body: &str) -> Reply {
    Reply {
        status,
        headers: Vec::new(),
        body: body.into(),
    }
}

fn refused(status: u16, headers: &[(&str, &str)]) -> Reply {
    Reply {
        status,
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        body: CONFLICT.into(),
    }
}

/// What the transport was asked for: (method, url, JSON body).
type Seen = (String, String, Option<Value>);

struct Wire {
    /// (method, path suffix, reply) — the first match answers every matching call.
    routes: Vec<(String, String, Reply)>,
    seen: Vec<Seen>,
}

impl Wire {
    fn answer(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&str>,
    ) -> Result<Reply, TransportError> {
        self.seen.push((
            method.to_string(),
            url.to_string(),
            body.map(|b| serde_json::from_str(b).expect("the client sends JSON")),
        ));
        self.routes
            .iter()
            .find(|(m, suffix, _)| m == method && url.ends_with(suffix.as_str()))
            .map(|(_, _, reply)| reply.clone())
            .ok_or_else(|| TransportError::Other(format!("no mock route for {method} {url}")))
    }
}

/// A transport that passes response headers through.
struct Mock(Rc<RefCell<Wire>>);

impl Transport for Mock {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<HttpResponse, TransportError> {
        self.request_with_headers(method, url, headers, body)
            .map(|(res, _)| res)
    }

    fn request_with_headers(
        &self,
        method: &str,
        url: &str,
        _: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<(HttpResponse, Vec<(String, String)>), TransportError> {
        let reply = self.0.borrow_mut().answer(method, url, body)?;
        Ok((
            HttpResponse {
                status: reply.status,
                body: reply.body,
            },
            reply.headers,
        ))
    }
}

/// A transport written before `request_with_headers` existed: it implements `request` alone.
struct HeaderlessMock(Rc<RefCell<Wire>>);

impl Transport for HeaderlessMock {
    fn request(
        &self,
        method: &str,
        url: &str,
        _: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<HttpResponse, TransportError> {
        let reply = self.0.borrow_mut().answer(method, url, body)?;
        Ok(HttpResponse {
            status: reply.status,
            body: reply.body,
        })
    }
}

fn wire(routes: Vec<(&str, &str, Reply)>) -> Rc<RefCell<Wire>> {
    Rc::new(RefCell::new(Wire {
        routes: routes
            .into_iter()
            .map(|(method, suffix, reply)| (method.to_string(), suffix.to_string(), reply))
            .collect(),
        seen: Vec::new(),
    }))
}

fn options() -> ClientOptions {
    ClientOptions {
        gateway_url: GATEWAY.into(),
        token: Some("test-token".into()),
        ..ClientOptions::default()
    }
}

fn client(routes: Vec<(&str, &str, Reply)>) -> (Client<Mock>, Rc<RefCell<Wire>>) {
    let wire = wire(routes);
    let client = Client::with_transport(options(), Mock(wire.clone())).unwrap();
    (client, wire)
}

fn consume(client: &mut Client<impl Transport>) -> Result<ConsumeResult, GatewayError> {
    client.consume(
        "n_1",
        "prod-payments",
        "wire_transfer",
        Some(json!({ "amount": 5000 })),
    )
}

#[test]
fn the_exported_lists_are_the_contracts() {
    for list in ["refusals", "withdrawReasons"] {
        // An emptied list would otherwise match an emptied constant.
        assert!(
            v()[list].as_array().is_some_and(|l| !l.is_empty()),
            "the contract's {list} is missing or empty"
        );
    }
    assert_eq!(json!(AUTHORIZATION_REFUSALS), v()["refusals"]);
    assert_eq!(json!(WITHDRAW_REASONS), v()["withdrawReasons"]);
}

#[test]
fn a_refused_consume_carries_the_contracts_refusal() {
    let cases = v()["cases"].as_array().expect("cases");
    // An emptied section would otherwise pass by running nothing.
    assert!(!cases.is_empty(), "the contract has no cases");
    let header = text(&v()["header"], "header");
    for case in cases {
        let name = case["name"].as_str().unwrap_or("(unnamed)");
        let status = u16::try_from(case["status"].as_u64().expect("case.status")).unwrap();
        // `refusal: null` and a missing member must not read the same.
        let expected = match case.get("refusal") {
            Some(Value::Null) => None,
            Some(Value::String(code)) => Some(code.as_str()),
            other => panic!("{name}: case.refusal is {other:?}"),
        };
        // The contract's spelling of the header name and another case of it: names are
        // case-insensitive, codes are not.
        for header_name in [header.to_string(), header.to_ascii_uppercase()] {
            let headers = match case.get("header") {
                Some(Value::Null) => Vec::new(),
                Some(Value::String(value)) => vec![(header_name.as_str(), value.as_str())],
                other => panic!("{name}: case.header is {other:?}"),
            };
            let (mut c, wire) = client(vec![(
                "POST",
                "/authorize/verify",
                refused(status, &headers),
            )]);
            let err = consume(&mut c).expect_err(&format!("{name}: a refused consume returned Ok"));
            assert_eq!(err.refusal, expected, "{name} ({header_name})");
            assert_eq!(err.status, Some(status), "{name}");
            assert!(err.message.contains(&status.to_string()), "{name}: {err}");
            assert_eq!(wire.borrow().seen.len(), 1, "{name}");
        }
    }
}

#[test]
fn a_repeated_refusal_header_is_not_a_code() {
    for headers in [
        [
            ("x-intyga-refusal", "already_used"),
            ("x-intyga-refusal", "already_used"),
        ],
        [
            ("x-intyga-refusal", "already_used"),
            ("X-Intyga-Refusal", "expired"),
        ],
    ] {
        let (mut c, _) = client(vec![("POST", "/authorize/verify", refused(409, &headers))]);
        let err = consume(&mut c).expect_err("a refused consume returned Ok");
        assert_eq!((err.status, err.refusal), (Some(409), None), "{headers:?}");
    }
    // Other headers around a single one change nothing.
    let (mut c, _) = client(vec![(
        "POST",
        "/authorize/verify",
        refused(
            409,
            &[
                ("content-type", "application/json"),
                ("x-intyga-refusal", "standing_lost"),
                ("x-request-id", "already_used"),
            ],
        ),
    )]);
    let err = consume(&mut c).expect_err("a refused consume returned Ok");
    assert_eq!(err.refusal, Some("standing_lost"));
}

#[test]
fn a_transport_without_response_headers_still_refuses_with_no_code() {
    let wire = wire(vec![(
        "POST",
        "/authorize/verify",
        refused(409, &[("x-intyga-refusal", "already_used")]),
    )]);
    let mut c = Client::with_transport(options(), HeaderlessMock(wire.clone())).unwrap();
    let err = consume(&mut c).expect_err("a refused consume returned Ok");
    assert_eq!((err.status, err.refusal), (Some(409), None));
    assert_eq!(wire.borrow().seen.len(), 1);
}

#[test]
fn a_gateway_error_is_still_usable_as_text() {
    let (mut c, _) = client(vec![(
        "POST",
        "/authorize/verify",
        refused(409, &[("x-intyga-refusal", "withdrawn")]),
    )]);
    // `?` into the `String` error the rest of the client returns.
    let as_string = |c: &mut Client<Mock>| -> Result<bool, String> { Ok(consume(c)?.ok) };
    let message = as_string(&mut c).expect_err("a refused consume returned Ok");
    assert!(
        message.starts_with("POST /authorize/verify failed: 409 "),
        "{message}"
    );
    let err = consume(&mut c).unwrap_err();
    assert_eq!(err.to_string(), message);
    // A successful redemption is unchanged.
    let (mut c, _) = client(vec![(
        "POST",
        "/authorize/verify",
        reply(200, r#"{"ok":true}"#),
    )]);
    assert!(consume(&mut c).unwrap().ok);
}

#[test]
fn withdraw_sends_the_contracts_request_and_returns_the_reply() {
    let w = &v()["withdraw"];
    let method = text(&w["method"], "withdraw.method");
    // A nonce that needs escaping, so the path segment is seen to be percent-encoded.
    let path = text(&w["path"], "withdraw.path").replace("{nonce}", "n%201%2Fx");
    let (mut c, wire) = client(vec![(
        method,
        path.as_str(),
        reply(200, &w["response"].to_string()),
    )]);
    let out = c
        .withdraw("n 1/x", text(&w["body"]["reason"], "withdraw.body.reason"))
        .unwrap();
    assert_eq!(out, w["response"]);
    let wire = wire.borrow();
    assert_eq!(wire.seen.len(), 1);
    let (sent_method, sent_url, sent_body) = &wire.seen[0];
    assert_eq!(sent_method, method);
    assert_eq!(sent_url, &format!("{GATEWAY}{path}"));
    assert_eq!(sent_body.as_ref(), Some(&w["body"]));
}

#[test]
fn withdraw_refuses_an_unknown_reason_before_any_request() {
    let (mut c, wire) = client(vec![(
        "POST",
        "/authorize/n_1/withdraw",
        reply(200, r#"{"ok":true,"status":"WITHDRAWN"}"#),
    )]);
    for reason in [
        "changed_my_mind",
        "",
        "NOT_NEEDED",
        " not_needed",
        "already_used",
    ] {
        let err = c
            .withdraw("n_1", reason)
            .expect_err(&format!("withdraw accepted the reason {reason:?}"));
        assert_eq!((err.status, err.refusal), (None, None), "{reason:?}");
        assert!(err.message.contains("reason"), "{err}");
    }
    assert!(
        wire.borrow().seen.is_empty(),
        "an unknown reason reached the gateway"
    );
    // Every reason in the contract is sent as written.
    let reasons = v()["withdrawReasons"].as_array().expect("withdrawReasons");
    for reason in reasons {
        c.withdraw("n_1", text(reason, "withdrawReasons[]"))
            .unwrap();
        let wire = wire.borrow();
        let (_, _, body) = wire.seen.last().expect("a request");
        assert_eq!(body.as_ref(), Some(&json!({ "reason": reason })));
    }
    assert_eq!(wire.borrow().seen.len(), reasons.len());
}

#[test]
fn a_refused_withdrawal_carries_the_refusal() {
    for code in ["already_used", "not_withdrawable"] {
        let (mut c, _) = client(vec![(
            "POST",
            "/authorize/n_1/withdraw",
            refused(409, &[("x-intyga-refusal", code)]),
        )]);
        let err = c
            .withdraw("n_1", "execution_refused")
            .expect_err("a refused withdrawal returned Ok");
        assert_eq!((err.status, err.refusal), (Some(409), Some(code)));
    }
    // No header: still a refusal, with no reason.
    let (mut c, _) = client(vec![("POST", "/authorize/n_1/withdraw", refused(409, &[]))]);
    let err = c.withdraw("n_1", "not_needed").unwrap_err();
    assert_eq!((err.status, err.refusal), (Some(409), None));
}

fn withdrawn_gateway() -> (Client<Mock>, Rc<RefCell<Wire>>) {
    let status = text(&v()["statusWithdrawn"], "statusWithdrawn");
    client(vec![
        (
            "POST",
            "/authorize",
            reply(200, r#"{"nonce":"n_1","status":"PENDING"}"#),
        ),
        (
            "GET",
            "/authorize/n_1",
            reply(200, &json!({ "status": status }).to_string()),
        ),
    ])
}

fn polls(wire: &Rc<RefCell<Wire>>) -> usize {
    wire.borrow()
        .seen
        .iter()
        .filter(|(method, ..)| method == "GET")
        .count()
}

#[test]
fn a_withdrawn_challenge_ends_polling_and_is_not_approved() {
    let (mut c, wire) = withdrawn_gateway();
    assert_eq!(
        serde_json::to_value(ApprovalStatus::Withdrawn).unwrap(),
        v()["statusWithdrawn"]
    );
    assert_eq!(c.status("n_1").unwrap().status, ApprovalStatus::Withdrawn);
    assert_eq!(polls(&wire), 1);

    let r = c
        .require_approval(
            "Restart the primary database",
            &RequireApprovalOptions {
                authorize: AuthorizeOptions {
                    target: Some("prod-db".into()),
                    action_type: Some("db.restart".into()),
                    ..AuthorizeOptions::default()
                },
                timeout: Duration::from_secs(5),
                interval: Duration::from_millis(1),
            },
        )
        .expect("a WITHDRAWN status is an answer, not an unreadable response");
    assert_eq!(r.status, ApprovalStatus::Withdrawn);
    assert_ne!(r.status, ApprovalStatus::Approved);
    assert_eq!(r.nonce.as_deref(), Some("n_1"));
    // The first WITHDRAWN poll ended the wait.
    assert_eq!(polls(&wire), 2);
}

#[test]
fn the_guard_refuses_a_withdrawn_challenge() {
    let (c, wire) = withdrawn_gateway();
    let mut options = ApprovalGuardOptions::new(
        "prod-db",
        "db.restart",
        ApproverTrustAnchor::PublicKeys(vec!["approver-key".into()]),
    );
    options.timeout = Duration::from_secs(5);
    options.interval = Duration::from_millis(1);
    options.report_dispatch = Some(60);
    let mut guarded = ApprovalGuard::new(options)
        .unwrap()
        .wrap(c, |_| -> Result<(), String> {
            panic!("a withdrawn approval ran the tool")
        });
    let result = guarded(json!({ "cluster": "prod-db-1" }));
    assert!(
        matches!(
            result,
            Err(ApprovalGuardError::Refused(ApprovalStatus::Withdrawn))
        ),
        "{result:?}"
    );
    // Refused before redemption: nothing was consumed and no dispatch was reported.
    let wire = wire.borrow();
    let sent: Vec<&str> = wire.seen.iter().map(|(_, url, _)| url.as_str()).collect();
    assert_eq!(
        sent,
        [
            format!("{GATEWAY}/authorize"),
            format!("{GATEWAY}/authorize/n_1")
        ]
    );
}
