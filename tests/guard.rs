use intyga_sdk::{
    ApprovalGuard, ApprovalGuardError, ApprovalGuardOptions, ApproverTrustAnchor, Client,
    ClientOptions, HttpResponse, RequirementFloor, Transport, TransportError,
};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;
use std::time::Duration;

const VECTOR: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/vectors/webauthn-vector.json"
));

struct Gateway {
    receipt: Value,
    nonce: String,
    status: String,
    consume_ok: bool,
    dispatch_ok: bool,
    fail_path: String,
    events: Vec<&'static str>,
    bodies: Vec<Value>,
}

struct Mock(Rc<RefCell<Gateway>>);

impl Transport for Mock {
    fn request(
        &self,
        method: &str,
        url: &str,
        _headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<HttpResponse, TransportError> {
        let path = url.strip_prefix("https://gateway.example").unwrap();
        let mut gateway = self.0.borrow_mut();
        let response = match path {
            "/authorize" => {
                assert_eq!(method, "POST");
                gateway.events.push("authorize");
                gateway
                    .bodies
                    .push(serde_json::from_str(body.unwrap()).unwrap());
                json!({"status":"PENDING", "nonce":gateway.nonce})
            }
            "/authorize/verify" => {
                gateway.events.push("consume");
                gateway
                    .bodies
                    .push(serde_json::from_str(body.unwrap()).unwrap());
                json!({"ok":gateway.consume_ok, "reason":"already consumed"})
            }
            p if p.ends_with("/dispatched") => {
                gateway.events.push("dispatch");
                assert_eq!(
                    serde_json::from_str::<Value>(body.unwrap()).unwrap()["evidenceWithinSeconds"],
                    60
                );
                json!({"ok":gateway.dispatch_ok})
            }
            _ => {
                assert_eq!(method, "GET");
                gateway.events.push("status");
                json!({"status":gateway.status, "receipt":gateway.receipt})
            }
        };
        Ok(HttpResponse {
            status: if path == gateway.fail_path { 403 } else { 200 },
            body: response.to_string(),
        })
    }
}

fn fixture() -> (
    ApprovalGuardOptions,
    Value,
    Client<Mock>,
    Rc<RefCell<Gateway>>,
) {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    let expected = &vector["expected"];
    let mut options = ApprovalGuardOptions::new(
        expected["target"].as_str().unwrap(),
        expected["actionType"].as_str().unwrap(),
        ApproverTrustAnchor::PublicKeys(vec![vector["receipt"]["signerPublicKey"]
            .as_str()
            .unwrap()
            .into()]),
    );
    options.expected_origin = Some(vector["origin"].as_str().unwrap().into());
    options.expected_rp_id = Some(vector["rpId"].as_str().unwrap().into());
    options.timeout = Duration::from_secs(1);
    options.interval = Duration::from_millis(1);
    options.report_dispatch = Some(60);
    let gateway = Rc::new(RefCell::new(Gateway {
        receipt: vector["receipt"].clone(),
        nonce: expected["nonce"].as_str().unwrap().into(),
        status: "APPROVED".into(),
        consume_ok: true,
        dispatch_ok: true,
        fail_path: String::new(),
        events: vec![],
        bodies: vec![],
    }));
    let client = Client::with_transport(
        ClientOptions {
            gateway_url: "https://gateway.example".into(),
            token: Some("test-token".into()),
            ..ClientOptions::default()
        },
        Mock(gateway.clone()),
    )
    .unwrap();
    (options, expected["params"].clone(), client, gateway)
}

#[test]
fn wraps_callback_with_verified_bound_arguments_and_consume_before_execution() {
    let (options, params, client, gateway) = fixture();
    let action = options.action_type.clone();
    let target = options.target.clone();
    let expected = params.clone();
    let tool_gateway = gateway.clone();
    let mut guarded = ApprovalGuard::new(options)
        .unwrap()
        .wrap(client, move |mut args: Value| {
            assert_eq!(args, expected);
            tool_gateway.borrow_mut().events.push("tool");
            // The callback owns its snapshot, never the caller's nested values.
            args["meta"]["ok"] = json!(false);
            Ok::<_, String>("sent")
        });
    assert_eq!(guarded(params.clone()).unwrap(), "sent");
    assert_eq!(params["meta"]["ok"], true);
    let gateway = gateway.borrow();
    assert_eq!(
        gateway.events,
        ["authorize", "status", "consume", "tool", "dispatch"]
    );
    for body in &gateway.bodies {
        assert_eq!(body["params"], params);
        assert_eq!(body["target"], target);
        assert_eq!(body["actionType"], action);
    }
}

#[test]
fn refuses_without_execution_or_dispatch() {
    for case in [
        "denied",
        "expired",
        "consumed",
        "offline",
        "no receipt",
        "nonce",
        "target",
        "action",
        "params",
        "signer",
        "signature",
        "origin",
        "rpId",
        "missing pins",
        "tenant",
        "floor",
        "consume false",
        "consume HTTP",
        "authorize HTTP",
        "non object",
    ] {
        let (mut options, mut params, mut client, gateway) = fixture();
        {
            let mut g = gateway.borrow_mut();
            match case {
                "denied" => g.status = "DENIED".into(),
                "expired" => g.status = "EXPIRED".into(),
                "consumed" => g.status = "CONSUMED".into(),
                "offline" => g.status = "OFFLINE_APPROVED".into(),
                "no receipt" => g.receipt = Value::Null,
                "nonce" => g.nonce = "another-challenge".into(),
                "target" => options.target = "another-service".into(),
                "action" => options.action_type = "another-action".into(),
                "params" => params["amount"] = json!(1),
                "signer" => {
                    options.approvers = ApproverTrustAnchor::PublicKeys(vec!["untrusted".into()])
                }
                "signature" => g.receipt["signature"] = json!("invalid"),
                "origin" => options.expected_origin = Some("https://wrong.example".into()),
                "rpId" => options.expected_rp_id = Some("wrong.example".into()),
                "missing pins" => {
                    options.expected_origin = None;
                    options.expected_rp_id = None;
                }
                // The vector's receipt is v1: an expected tenant reaches the verifier, which refuses it.
                "tenant" => options.tenant_id = Some("another-workspace".into()),
                "floor" => {
                    options.requirement = Some(RequirementFloor {
                        required_approvals: 2,
                        ..RequirementFloor::default()
                    })
                }
                "consume false" => g.consume_ok = false,
                "consume HTTP" => g.fail_path = "/authorize/verify".into(),
                "authorize HTTP" => g.fail_path = "/authorize".into(),
                "non object" => params = json!([]),
                _ => unreachable!(),
            }
        }
        let mut guard = ApprovalGuard::new(options).unwrap();
        let result = guard.call(&mut client, &params, |_| -> Result<(), String> {
            panic!("refused tool ran: {}", case)
        });
        assert!(result.is_err(), "{}", case);
        let g = gateway.borrow();
        assert!(!g.events.contains(&"dispatch"), "{}", case);
        if !case.starts_with("consume") {
            assert!(!g.events.contains(&"consume"), "{}", case);
        }
        if case == "consume false" {
            assert!(matches!(result, Err(ApprovalGuardError::NotConsumed(_))));
        }
    }
}

#[test]
fn dispatch_and_diagnostic_failures_cannot_replace_tool_outcome() {
    for outcome in ["success", "error", "panic"] {
        let (mut options, params, mut client, gateway) = fixture();
        let nonce = gateway.borrow().nonce.clone();
        gateway.borrow_mut().fail_path = format!("/authorize/{}/dispatched", nonce);
        let diagnosed = Rc::new(RefCell::new(false));
        let signal = diagnosed.clone();
        options.on_dispatch_error = Some(Box::new(move |failure| {
            assert_eq!(failure.nonce, nonce);
            assert!(!failure.reason.is_empty());
            *signal.borrow_mut() = true;
            panic!("diagnostic failed");
        }));
        let mut guard = ApprovalGuard::new(options).unwrap();
        let result = catch_unwind(AssertUnwindSafe(|| {
            guard.call(&mut client, &params, |_| {
                if outcome == "panic" {
                    panic!("original tool panic");
                }
                if outcome == "error" {
                    Err("original tool error")
                } else {
                    Ok("sent")
                }
            })
        }));
        match outcome {
            "success" => assert_eq!(result.unwrap().unwrap(), "sent"),
            "error" => assert!(matches!(
                result.unwrap(),
                Err(ApprovalGuardError::Tool("original tool error"))
            )),
            "panic" => assert_eq!(
                result.unwrap_err().downcast_ref::<&str>(),
                Some(&"original tool panic")
            ),
            _ => unreachable!(),
        }
        assert!(*diagnosed.borrow());
    }
}

#[test]
fn reporting_is_opt_in_and_can_report_a_failed_tool() {
    for enabled in [false, true] {
        let (mut options, params, mut client, gateway) = fixture();
        options.report_dispatch = if enabled { Some(60) } else { None };
        let mut guard = ApprovalGuard::new(options).unwrap();
        let result = guard.call(&mut client, &params, |_| Err::<(), _>("tool failed"));
        assert!(matches!(
            result,
            Err(ApprovalGuardError::Tool("tool failed"))
        ));
        assert_eq!(gateway.borrow().events.contains(&"dispatch"), enabled);
    }
}

#[test]
fn requires_valid_configuration() {
    for case in [
        "target",
        "action",
        "trust",
        "window zero",
        "window short",
        "window long",
    ] {
        let (mut options, _, _, _) = fixture();
        match case {
            "target" => options.target = " ".into(),
            "action" => options.action_type = "".into(),
            "trust" => options.approvers = ApproverTrustAnchor::PublicKeys(vec![]),
            "window zero" => options.report_dispatch = Some(0),
            "window short" => options.report_dispatch = Some(9),
            "window long" => options.report_dispatch = Some(86401),
            _ => unreachable!(),
        }
        assert!(ApprovalGuard::new(options).is_err(), "{}", case);
    }
}

#[test]
fn unacknowledged_dispatch_is_reported_without_retrying_the_tool() {
    let (mut options, params, mut client, gateway) = fixture();
    gateway.borrow_mut().dispatch_ok = false;
    let diagnosed = Rc::new(RefCell::new(0));
    let signal = diagnosed.clone();
    let nonce = gateway.borrow().nonce.clone();
    options.on_dispatch_error = Some(Box::new(move |failure| {
        assert_eq!(failure.nonce, nonce);
        *signal.borrow_mut() += 1;
    }));
    let mut calls = 0;
    let result = ApprovalGuard::new(options)
        .unwrap()
        .call(&mut client, &params, |_| {
            calls += 1;
            Ok::<_, String>("sent")
        });
    assert_eq!(result.unwrap(), "sent");
    assert_eq!(calls, 1);
    assert_eq!(*diagnosed.borrow(), 1);
}
