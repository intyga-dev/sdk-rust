//! Framework-neutral, locally verified human-approval guards for tool callbacks.

use crate::{
    verify_approval_receipt_with_options, ApprovalStatus, ApproverTrustAnchor, AuthorizeOptions,
    Client, Expected, RequireApprovalOptions, RequirementFloor, Transport, VerifyOptions,
};
use serde_json::Value;
use std::fmt;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::time::Duration;

/// A failed post-execution report. Retain the nonce to retry without executing the tool again.
pub struct DispatchReportError {
    pub nonce: String,
    pub reason: String,
}

pub type DispatchErrorHandler = Box<dyn Fn(&DispatchReportError)>;

/// Caller-owned identity and trust for one guarded tool. No verification bypass options.
pub struct ApprovalGuardOptions {
    pub target: String,
    pub action_type: String,
    pub description: String,
    pub approvers: ApproverTrustAnchor,
    /// Recommended: the minimum quorum and restrictions required by your deployment.
    pub requirement: Option<RequirementFloor>,
    pub expected_origin: Option<String>,
    pub expected_rp_id: Option<String>,
    /// The independently trusted tenant expected on DIV v2 receipts: supply it from your trust
    /// anchor or other independently trusted configuration; it is never inferred from the gateway
    /// response or the receipt. `None` keeps v1-only verification, which refuses every v2 receipt
    /// the hosted gateway issues.
    pub tenant_id: Option<String>,
    /// RP-owned enrolled approver device keys (DIV §4.3.2), e.g. a trust-anchor file's
    /// `enrolledDeviceKeys` via `trust_anchor_enrolled_device_keys`. Required for a receipt whose
    /// signed policy demands an enrolled device; passed to verification as
    /// `Expected::enrolled_device_keys`. Every entry must be a non-empty base64 key.
    pub enrolled_device_keys: Option<Vec<String>>,
    pub timeout: Duration,
    pub interval: Duration,
    /// Evidence window in seconds (10..=86400). None disables post-execution reporting.
    pub report_dispatch: Option<u32>,
    pub on_dispatch_error: Option<DispatchErrorHandler>,
}

impl ApprovalGuardOptions {
    pub fn new(
        target: impl Into<String>,
        action_type: impl Into<String>,
        approvers: ApproverTrustAnchor,
    ) -> Self {
        let action_type = action_type.into();
        Self {
            target: target.into(),
            description: format!("Execute {}", action_type),
            action_type,
            approvers,
            requirement: None,
            expected_origin: None,
            expected_rp_id: None,
            tenant_id: None,
            enrolled_device_keys: None,
            timeout: Duration::from_secs(120),
            interval: Duration::from_secs(2),
            report_dispatch: None,
            on_dispatch_error: None,
        }
    }
}

/// Guard failures occur before execution. Tool failures retain the original error value.
#[derive(Debug)]
pub enum ApprovalGuardError<E> {
    InvalidArguments(String),
    Gateway(String),
    Refused(ApprovalStatus),
    Unverified(String),
    NotConsumed(String),
    Tool(E),
}

impl<E: fmt::Display> fmt::Display for ApprovalGuardError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArguments(s) => write!(f, "intyga: invalid tool arguments: {}", s),
            Self::Gateway(s) => write!(f, "intyga: approval gateway failed: {}", s),
            Self::Refused(s) => write!(f, "intyga: tool approval refused: {:?}", s),
            Self::Unverified(s) => write!(f, "intyga: tool approval unverified: {}", s),
            Self::NotConsumed(s) => write!(f, "intyga: tool approval not consumed: {}", s),
            Self::Tool(e) => e.fmt(f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for ApprovalGuardError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tool(e) => Some(e),
            _ => None,
        }
    }
}

/// Blocking approval -> local verification -> successful consume -> callback -> optional dispatch.
/// Only the detached, approved JSON object reaches the callback. Use it as the execution input.
pub struct ApprovalGuard {
    expected: Expected,
    verify_options: VerifyOptions,
    description: String,
    timeout: Duration,
    interval: Duration,
    report_dispatch: Option<u32>,
    on_dispatch_error: Option<DispatchErrorHandler>,
}

impl ApprovalGuard {
    pub fn new(options: ApprovalGuardOptions) -> Result<Self, String> {
        if options.target.trim().is_empty() || options.action_type.trim().is_empty() {
            return Err("intyga: approval guard requires target and action_type".into());
        }
        let empty = match &options.approvers {
            ApproverTrustAnchor::PublicKeys(keys) => keys.is_empty(),
            ApproverTrustAnchor::Dids { dids, .. }
            | ApproverTrustAnchor::DidsMultiKey { dids, .. } => dids.is_empty(),
        };
        if empty {
            return Err("intyga: approval guard requires caller-provisioned approvers".into());
        }
        if options
            .enrolled_device_keys
            .as_ref()
            .is_some_and(|keys| keys.iter().any(String::is_empty))
        {
            return Err(
                "intyga: approval guard enrolled_device_keys must be an array of non-empty base64 keys"
                    .into(),
            );
        }
        if options
            .report_dispatch
            .is_some_and(|s| !(10..=86400).contains(&s))
        {
            return Err("intyga: report_dispatch must be 10..=86400 seconds".into());
        }
        Ok(Self {
            expected: Expected {
                target: options.target,
                action_type: options.action_type,
                nonce: String::new(),
                params: Value::Null,
                approvers: options.approvers,
                requirement: options.requirement,
                requester_did: None,
                tenant_id: options.tenant_id,
                enrolled_device_keys: options.enrolled_device_keys,
            },
            verify_options: VerifyOptions {
                expected_origin: options.expected_origin,
                expected_rp_id: options.expected_rp_id,
                ..VerifyOptions::default()
            },
            description: options.description,
            timeout: options.timeout,
            interval: options.interval,
            report_dispatch: options.report_dispatch,
            on_dispatch_error: options.on_dispatch_error,
        })
    }

    pub fn call<T: Transport, R, E>(
        &mut self,
        client: &mut Client<T>,
        params: &Value,
        tool: impl FnOnce(Value) -> Result<R, E>,
    ) -> Result<R, ApprovalGuardError<E>> {
        if !params.is_object() {
            return Err(ApprovalGuardError::InvalidArguments(
                "expected a JSON object".into(),
            ));
        }
        intyga_verify::stable_stringify(params).map_err(ApprovalGuardError::InvalidArguments)?;
        let bound = params.clone();
        let approval = client
            .require_approval(
                &self.description,
                &RequireApprovalOptions {
                    authorize: AuthorizeOptions {
                        target: Some(self.expected.target.clone()),
                        action_type: Some(self.expected.action_type.clone()),
                        params: Some(bound.clone()),
                        ..AuthorizeOptions::default()
                    },
                    timeout: self.timeout,
                    interval: self.interval,
                },
            )
            .map_err(ApprovalGuardError::Gateway)?;
        if approval.status != ApprovalStatus::Approved {
            return Err(ApprovalGuardError::Refused(approval.status));
        }
        let receipt = approval
            .receipt
            .as_ref()
            .ok_or_else(|| ApprovalGuardError::Unverified("approval has no receipt".into()))?;
        self.expected.nonce = approval
            .nonce
            .filter(|n| !n.is_empty())
            .ok_or_else(|| ApprovalGuardError::Unverified("approval has no nonce".into()))?;
        self.expected.params = bound.clone();
        verify_approval_receipt_with_options(receipt, &self.expected, &self.verify_options)
            .map_err(ApprovalGuardError::Unverified)?;
        let consumed = client
            .consume(
                &self.expected.nonce,
                &self.expected.target,
                &self.expected.action_type,
                Some(bound.clone()),
            )
            .map_err(|e| ApprovalGuardError::Gateway(e.message))?;
        if !consumed.ok {
            return Err(ApprovalGuardError::NotConsumed(
                consumed
                    .reason
                    .unwrap_or_else(|| "gateway refused consumption".into()),
            ));
        }
        // Reporting happens even if the callback panics (with panic=unwind). Its own failures
        // must never mask the action's outcome and cause a framework to execute it again.
        let outcome = catch_unwind(AssertUnwindSafe(|| tool(bound)));
        self.report_best_effort(client);
        match outcome {
            Ok(result) => result.map_err(ApprovalGuardError::Tool),
            Err(panic) => resume_unwind(panic),
        }
    }

    pub fn wrap<T: Transport, R, E>(
        mut self,
        mut client: Client<T>,
        mut tool: impl FnMut(Value) -> Result<R, E>,
    ) -> impl FnMut(Value) -> Result<R, ApprovalGuardError<E>> {
        move |params| self.call(&mut client, &params, &mut tool)
    }

    fn report_best_effort<T: Transport>(&self, client: &mut Client<T>) {
        let Some(seconds) = self.report_dispatch else {
            return;
        };
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let reported = client
                .report_dispatched(&self.expected.nonce, seconds)
                .and_then(|reply| {
                    if reply.get("ok").and_then(Value::as_bool) == Some(true) {
                        Ok(())
                    } else {
                        Err("intyga: dispatch report was not acknowledged".into())
                    }
                });
            if let Err(reason) = reported {
                if let Some(handler) = &self.on_dispatch_error {
                    handler(&DispatchReportError {
                        nonce: self.expected.nonce.clone(),
                        reason,
                    });
                } else {
                    eprintln!("INTYGA: dispatch reporting failed; retry report_dispatched for the consumed approval");
                }
            }
        }));
    }
}
