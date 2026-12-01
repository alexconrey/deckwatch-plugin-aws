//! IAM role management via the AWS IAM Query API.
//!
//! Raw API calls only. Which role an application gets and which policies go on
//! it is decided in [`crate::identity`].
//!
//! IAM endpoint and Sig V4 signing region are partition-aware:
//! - Commercial:  `iam.amazonaws.com`,        signing region `us-east-1`
//! - GovCloud:    `iam.us-gov.amazonaws.com`, signing region `us-gov-west-1`
//!
//! ## Trust policy
//!
//! When `OIDC_PROVIDER_ARN` is configured in the plugin config, `ensure_role`
//! generates a proper IRSA trust policy scoped to the workload's service account:
//!
//! ```json
//! {
//!   "Version": "2012-10-17",
//!   "Statement": [{
//!     "Effect": "Allow",
//!     "Principal": {"Federated": "arn:aws:iam::<account>:oidc-provider/<url>"},
//!     "Action": "sts:AssumeRoleWithWebIdentity",
//!     "Condition": {
//!       "StringEquals": {
//!         "<oidc-url>:sub": "system:serviceaccount:<ns>:<sa>",
//!         "<oidc-url>:aud": "sts.amazonaws.com"
//!       }
//!     }
//!   }]
//! }
//! ```
//!
//! The trust policy is compared with the role's current one on every
//! reconcile, and `UpdateAssumeRolePolicy` is called when they differ, so
//! adding `OIDC_PROVIDER_ARN` after the role was created takes effect
//! automatically.
//!
//! ## Writes only when something changed
//!
//! deckwatch can reconcile every few seconds, so `ensure_role` and
//! `put_role_policy` read first (`GetRole`, `GetRolePolicy`) and only write
//! when the trust policy, tags or a policy document differ. If a read fails,
//! they write as before.

use extism_pdk::*;

use crate::{aws_sign, AwsCredentials};

/// Returns `(endpoint, iam_signing_region)` for the given workload region.
///
/// Precedence: `IAM_ENDPOINT` (hostname, HTTPS) → `AWS_ENDPOINT_URL` →
/// the partition's global IAM endpoint.
fn iam_endpoint(region: &str) -> Result<(crate::Endpoint, String), String> {
    let endpoint = match config::get("IAM_ENDPOINT")
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
    {
        Some(host) => crate::Endpoint {
            base_url: format!("https://{host}"),
            host,
            overridden: true,
        },
        None => crate::service_endpoint(if region.starts_with("us-gov-") {
            "iam.us-gov.amazonaws.com"
        } else {
            "iam.amazonaws.com"
        })?,
    };

    let signing_region = config::get("IAM_SIGNING_REGION")
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if region.starts_with("us-gov-") {
                "us-gov-west-1".to_string()
            } else {
                "us-east-1".to_string()
            }
        });

    Ok((endpoint, signing_region))
}

// ── Trust policy builder ──────────────────────────────────────────────────────

fn trust_policy_document(namespace: &str, sa_name: &str) -> String {
    let oidc_arn = config::get("OIDC_PROVIDER_ARN")
        .ok()
        .flatten()
        .filter(|s| !s.is_empty());

    match oidc_arn {
        Some(arn) => {
            // ARN format: arn:aws[-partition]:iam::<account>:oidc-provider/<url>
            let oidc_url = arn
                .split(':')
                .next_back()
                .unwrap_or("")
                .trim_start_matches("oidc-provider/");
            format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":{{"Federated":"{arn}"}},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{{"StringEquals":{{"{oidc_url}:sub":"system:serviceaccount:{namespace}:{sa_name}","{oidc_url}:aud":"sts.amazonaws.com"}}}}}}]}}"#
            )
        }
        None => {
            log!(
                LogLevel::Warn,
                "deckwatch-plugin-aws: OIDC_PROVIDER_ARN not configured — \
                 workload IAM role will have no trust principals and IRSA will not work."
            );
            r#"{"Version":"2012-10-17","Statement":[]}"#.to_string()
        }
    }
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Ensure a role with the given name exists and has the correct trust policy.
///
/// Creates the role if it does not exist. On every reconcile, the trust policy
/// and tags from `GetRole` are compared with the desired ones, and
/// `UpdateAssumeRolePolicy` / `TagRole` are called only when they differ. A
/// later `OIDC_PROVIDER_ARN` change still takes effect automatically.
///
/// Returns the role ARN on success.
pub fn ensure_role(
    role_name: &str,
    namespace: &str,
    sa_name: &str,
    tags: &[(String, String)],
    creds: &AwsCredentials,
) -> Result<String, String> {
    let trust = trust_policy_document(namespace, sa_name);

    if let Some(role) = get_role(role_name, creds)? {
        if !crate::iam_policy_matches(&role.trust_policy, &trust) {
            if let Err(e) = update_assume_role_policy(role_name, &trust, creds) {
                log!(
                    LogLevel::Warn,
                    "deckwatch-plugin-aws: UpdateAssumeRolePolicy for {role_name}: {e}"
                );
            }
        }
        // TagRole adds or updates only these keys; other tags are untouched.
        if !crate::tags_satisfied(&role.tags, tags) {
            let body = format!(
                "Action=TagRole&Version=2010-05-08&RoleName={}{}",
                url_encode(role_name),
                crate::query_tag_params(tags, "Tags.member"),
            );
            if let Err(e) = iam_query(&body, creds) {
                log!(
                    LogLevel::Warn,
                    "deckwatch-plugin-aws: TagRole for {role_name}: {e}"
                );
            }
        }
        return Ok(role.arn);
    }

    let role_path = config::get("ROLE_PATH")
        .ok()
        .flatten()
        .filter(|p| p.starts_with('/') && p.ends_with('/'))
        .unwrap_or_else(|| "/deckwatch-plugin/".to_string());

    let body = format!(
        "Action=CreateRole&Version=2010-05-08&Path={}&RoleName={}&AssumeRolePolicyDocument={}{}",
        url_encode(&role_path),
        url_encode(role_name),
        url_encode(&trust),
        crate::query_tag_params(tags, "Tags.member"),
    );
    let xml = iam_query(&body, creds)?;

    extract_tag(&xml, "Arn")
        .ok_or_else(|| "CreateRole: could not parse ARN from response".to_string())
}

// ── Cleanup (deprovision) ─────────────────────────────────────────────────────

/// Delete one inline policy from a role. Returns `false` if the role or policy
/// doesn't exist, so cleanup is idempotent.
pub fn delete_role_policy(
    role_name: &str,
    policy_name: &str,
    creds: &AwsCredentials,
) -> Result<bool, String> {
    let body = format!(
        "Action=DeleteRolePolicy&Version=2010-05-08&RoleName={}&PolicyName={}",
        url_encode(role_name),
        url_encode(policy_name),
    );
    match iam_query(&body, creds) {
        Ok(_) => Ok(true),
        Err(e) if e.contains("NoSuchEntity") => Ok(false),
        Err(e) => Err(e),
    }
}

/// Names of a role's inline policies, or `None` if the role doesn't exist.
pub fn list_role_policies(
    role_name: &str,
    creds: &AwsCredentials,
) -> Result<Option<Vec<String>>, String> {
    let body = format!(
        "Action=ListRolePolicies&Version=2010-05-08&RoleName={}&MaxItems=1000",
        url_encode(role_name)
    );
    match iam_query(&body, creds) {
        Ok(xml) => Ok(Some(crate::xml_tag_values(&xml, "member"))),
        Err(e) if e.contains("NoSuchEntity") => Ok(None),
        Err(e) => Err(e),
    }
}

/// ARNs of the managed policies attached to a role (empty if the role is gone).
pub fn list_attached_role_policy_arns(
    role_name: &str,
    creds: &AwsCredentials,
) -> Result<Vec<String>, String> {
    let body = format!(
        "Action=ListAttachedRolePolicies&Version=2010-05-08&RoleName={}&MaxItems=1000",
        url_encode(role_name)
    );
    match iam_query(&body, creds) {
        Ok(xml) => Ok(crate::xml_tag_values(&xml, "PolicyArn")),
        Err(e) if e.contains("NoSuchEntity") => Ok(vec![]),
        Err(e) => Err(e),
    }
}

/// Delete a role. It must have no policies left. Returns `false` if it was
/// already gone.
pub fn delete_role(role_name: &str, creds: &AwsCredentials) -> Result<bool, String> {
    let body = format!(
        "Action=DeleteRole&Version=2010-05-08&RoleName={}",
        url_encode(role_name)
    );
    match iam_query(&body, creds) {
        Ok(_) => Ok(true),
        Err(e) if e.contains("NoSuchEntity") => Ok(false),
        Err(e) => Err(e),
    }
}

// ── Private helpers ───────────────────────────────────────────────────────────

fn update_assume_role_policy(
    role_name: &str,
    trust: &str,
    creds: &AwsCredentials,
) -> Result<(), String> {
    let body = format!(
        "Action=UpdateAssumeRolePolicy&Version=2010-05-08&RoleName={}&PolicyDocument={}",
        url_encode(role_name),
        url_encode(trust),
    );
    iam_query(&body, creds)?;
    Ok(())
}

/// What `ensure_role` needs to know about an existing role.
struct RoleInfo {
    arn: String,
    /// The trust policy as `GetRole` returns it (URL-encoded).
    trust_policy: String,
    tags: crate::Tags,
}

fn get_role(role_name: &str, creds: &AwsCredentials) -> Result<Option<RoleInfo>, String> {
    let body = format!(
        "Action=GetRole&Version=2010-05-08&RoleName={}",
        url_encode(role_name)
    );
    // A missing role comes back as HTTP 404 with Code=NoSuchEntity, which
    // iam_query surfaces as Err — map it to Ok(None) so ensure_role creates it.
    match iam_query(&body, creds) {
        Ok(xml) => Ok(extract_tag(&xml, "Arn").map(|arn| RoleInfo {
            arn,
            trust_policy: extract_tag(&xml, "AssumeRolePolicyDocument").unwrap_or_default(),
            tags: crate::iam_role_tags(&xml),
        })),
        Err(e) if e.contains("NoSuchEntity") => Ok(None),
        Err(e) => Err(e),
    }
}

/// Set when `GetRolePolicy` is denied, so the remaining policies in this call
/// skip the read and write directly. deckwatch creates a fresh plugin instance
/// for each call, so this resets every time.
static GET_ROLE_POLICY_DENIED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Write an inline policy unless the role already has an identical one.
///
/// Reading first turns the unchanged-policy case (almost every reconcile) into
/// a `GetRolePolicy` read instead of a `PutRolePolicy` write. If the read
/// fails, including when `iam:GetRolePolicy` isn't granted, the policy is
/// written as before.
pub fn put_role_policy(
    role_name: &str,
    policy_name: &str,
    document: &str,
    creds: &AwsCredentials,
) -> Result<(), String> {
    use core::sync::atomic::Ordering;
    if !GET_ROLE_POLICY_DENIED.load(Ordering::Relaxed) {
        match get_role_policy(role_name, policy_name, creds) {
            Ok(Some(current)) if crate::iam_policy_matches(&current, document) => return Ok(()),
            Err(e) if e.contains("AccessDenied") => {
                GET_ROLE_POLICY_DENIED.store(true, Ordering::Relaxed);
            }
            _ => {}
        }
    }
    let body = format!(
        "Action=PutRolePolicy&Version=2010-05-08&RoleName={}&PolicyName={}&PolicyDocument={}",
        url_encode(role_name),
        url_encode(policy_name),
        url_encode(document),
    );
    iam_query(&body, creds)?;
    Ok(())
}

/// The inline policy document as IAM returns it (URL-encoded), or `None` if
/// the role or policy doesn't exist.
fn get_role_policy(
    role_name: &str,
    policy_name: &str,
    creds: &AwsCredentials,
) -> Result<Option<String>, String> {
    let body = format!(
        "Action=GetRolePolicy&Version=2010-05-08&RoleName={}&PolicyName={}",
        url_encode(role_name),
        url_encode(policy_name),
    );
    match iam_query(&body, creds) {
        Ok(xml) => Ok(extract_tag(&xml, "PolicyDocument")),
        Err(e) if e.contains("NoSuchEntity") => Ok(None),
        Err(e) => Err(e),
    }
}

fn iam_query(body: &str, creds: &AwsCredentials) -> Result<String, String> {
    let (ep, iam_region) = iam_endpoint(&creds.region)?;
    let iam_host = ep.host.clone();
    let datetime = aws_sign::utc_now_iso8601(&creds.region);
    let (auth, payload_hash) = aws_sign::authorization_header(
        "POST",
        &iam_host,
        "/",
        "",
        body,
        &datetime,
        &iam_region,
        "iam",
        &creds.access_key,
        &creds.secret_key,
        creds.session_token.as_deref(),
        Some("application/x-www-form-urlencoded"),
    );

    let url = format!("{}/", ep.base_url);
    let mut req = HttpRequest::new(&url)
        .with_method("POST")
        .with_header("Content-Type", "application/x-www-form-urlencoded")
        .with_header("Host", &iam_host)
        .with_header("X-Amz-Content-Sha256", &payload_hash)
        .with_header("X-Amz-Date", &datetime)
        .with_header("Authorization", &auth);

    if let Some(ref tok) = creds.session_token {
        req = req.with_header("X-Amz-Security-Token", tok);
    }

    let resp = http::request::<String>(&req, Some(body.to_string()))
        .map_err(|e| format!("IAM API HTTP error: {e}"))?;

    let status = resp.status_code();
    let text = String::from_utf8_lossy(&resp.body()).to_string();

    if status >= 400 {
        let code = extract_tag(&text, "Code").unwrap_or_default();
        let msg = extract_tag(&text, "Message")
            .or_else(|| extract_tag(&text, "message"))
            .unwrap_or_else(|| text.clone());
        return Err(format!("IAM API error {status} {code}: {msg}"));
    }

    Ok(text)
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_string())
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
