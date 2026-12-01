//! Workload identity: the IAM provisioner every resource goes through.
//!
//! Each application gets **one IAM role and one IRSA ServiceAccount**. This
//! module owns that identity and all of its IAM state:
//!
//! - the role and ServiceAccount names ([`role_name`], [`service_account_name`]);
//! - creating the role and keeping its trust policy and tags current ([`ensure`]);
//! - the one inline policy each resource type adds (`POLICY_*`), its document
//!   (`*_policy`), and writing it ([`grant`]);
//! - the ServiceAccount request `provision()` returns ([`service_account_request`]);
//! - removing a resource's policy, deleting the role once nothing is left on
//!   it, and then asking deckwatch to delete its ServiceAccount ([`revoke`]).
//!
//! ServiceAccounts are managed by deckwatch, not by the plugin: the plugin only
//! asks for them (`wants_service_accounts` from `provision()`,
//! `wants_service_account` from `apply()`) and for their deletion
//! (`delete_kubernetes_resources`). It never emits a ServiceAccount manifest.
//!
//! Resource code (RDS, S3, SQS, Secrets Manager, ECR) builds its policy document
//! here and hands it to [`grant`] or [`bind`]; it doesn't call the IAM API. The
//! `iam` resource provisions the identity on its own, with no policy, for
//! operators who attach their own (`manual-<purpose>`).
//!
//! Pure helpers compile for host tests. Everything that calls AWS is
//! `wasm32`-only.

use deckwatch_plugin_sdk::WantsServiceAccount;
use serde_json::{json, Value};

#[cfg(target_arch = "wasm32")]
use deckwatch_plugin_sdk::{
    KubernetesObjectRef, ResourceDeprovisionRequest, ResourceDeprovisionResult,
    ResourceProvisionRequest, ResourceProvisionResult,
};
#[cfg(target_arch = "wasm32")]
use extism_pdk::*;

#[cfg(target_arch = "wasm32")]
use crate::{iam, AwsCredentials};

// ── Names ─────────────────────────────────────────────────────────────────────

/// IAM role name `provision()` creates for an application's IRSA binding.
/// Stamped as `aws.deckwatch.io/role-name` so `apply()` reuses the same role.
///
/// The `-rds` suffix is historical: RDS was the first resource to create the
/// role, and every other resource now attaches its policy to the same role so
/// an application has a single workload identity. Renaming it would orphan
/// existing roles.
pub(crate) fn role_name(namespace: &str, app: &str) -> String {
    format!("{namespace}-{app}-rds")
}

/// The application's IRSA ServiceAccount, shared by all of its deployments.
pub(crate) fn service_account_name(app: &str) -> String {
    format!("{app}-aws-sa")
}

// ── Inline policies ───────────────────────────────────────────────────────────
//
// One inline policy per resource type on the application's workload role.
// deckwatch allows at most one resource of each type per application (unique
// on application, plugin, resource_id), so a fixed name per type can't collide.

pub(crate) const POLICY_RDS: &str = "deckwatch-rds-connect";
pub(crate) const POLICY_S3: &str = "deckwatch-s3-access";
pub(crate) const POLICY_SQS: &str = "deckwatch-sqs-access";
pub(crate) const POLICY_SECRETS: &str = "deckwatch-secretsmanager-access";
pub(crate) const POLICY_ECR: &str = "deckwatch-ecr-pull";

/// Inline policy a provisioned resource adds to the workload role, which
/// deprovisioning removes. The `iam` resource adds none: it provisions only
/// the role and ServiceAccount.
pub(crate) fn resource_policy_name(resource_id: &str) -> Option<&'static str> {
    match resource_id {
        "rds" => Some(POLICY_RDS),
        "s3" => Some(POLICY_S3),
        "sqs" => Some(POLICY_SQS),
        "secretsmanager" => Some(POLICY_SECRETS),
        _ => None,
    }
}

/// A workload role can be deleted only when nothing is left on it: no inline
/// policies (from other resources, annotations, or an operator) and no attached
/// managed policies. Anything else means the role is still in use.
pub(crate) fn role_is_disposable(
    inline_policies: &[String],
    attached_policy_arns: &[String],
) -> bool {
    inline_policies.is_empty() && attached_policy_arns.is_empty()
}

// ── Policy documents ──────────────────────────────────────────────────────────
//
// Each document must stay semantically identical across releases (same
// statements, actions and order): reconciles compare it with the role's
// current policy and rewrite it when it differs.

fn policy_document(statements: Vec<Value>) -> String {
    json!({ "Version": "2012-10-17", "Statement": statements }).to_string()
}

/// `rds-db:connect` for one database user on one instance.
///
/// `dbi_resource_id` is the instance's `DbiResourceId` (e.g.
/// `db-CO2YWIF6C7KV5K3DJQ4IEBP7II`), not its identifier. `region` selects the
/// partition.
pub(crate) fn rds_connect_policy(
    region: &str,
    account: &str,
    dbi_resource_id: &str,
    db_user: &str,
) -> String {
    let partition = crate::aws_partition(region);
    policy_document(vec![json!({
        "Effect": "Allow",
        "Action": "rds-db:connect",
        "Resource": format!("arn:{partition}:rds-db:{region}:{account}:dbuser:{dbi_resource_id}/{db_user}"),
    })])
}

/// The account for `rds-db:connect` ARNs: the plugin's own, taken from its
/// role ARN (`AWS_ROLE_ARN`), or `*` when that isn't known.
pub(crate) fn account_from_role_arn(role_arn: Option<&str>) -> String {
    role_arn
        .and_then(|arn| arn.split(':').nth(4).map(str::to_string))
        .unwrap_or_else(|| "*".to_string())
}

/// Object read/write/delete and listing on one bucket.
///
/// `region` is the bucket's region and only selects the ARN partition: S3
/// bucket ARNs carry no region or account.
pub(crate) fn s3_access_policy(bucket: &str, region: &str) -> String {
    let partition = crate::aws_partition(region);
    policy_document(vec![
        json!({
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
            "Resource": format!("arn:{partition}:s3:::{bucket}/*"),
        }),
        json!({
            "Effect": "Allow",
            "Action": "s3:ListBucket",
            "Resource": format!("arn:{partition}:s3:::{bucket}"),
        }),
    ])
}

/// Standard producer/consumer operations on one queue.
pub(crate) fn sqs_access_policy(queue_arn: &str) -> String {
    policy_document(vec![json!({
        "Effect": "Allow",
        "Action": [
            "sqs:SendMessage",
            "sqs:ReceiveMessage",
            "sqs:DeleteMessage",
            "sqs:GetQueueUrl",
            "sqs:GetQueueAttributes",
            "sqs:ChangeMessageVisibility",
        ],
        "Resource": queue_arn,
    })])
}

/// Read (`GetSecretValue`, `DescribeSecret`) on every secret in `read_arns` or
/// `write_arns`, and `PutSecretValue` on `write_arns` only, so the app can set
/// the values of secrets the plugin created for it. `None` when there's
/// nothing to grant.
pub(crate) fn secrets_access_policy(read_arns: &[String], write_arns: &[String]) -> Option<String> {
    let mut readable: Vec<&String> = Vec::new();
    for arn in read_arns.iter().chain(write_arns) {
        if !readable.contains(&arn) {
            readable.push(arn);
        }
    }
    if readable.is_empty() {
        return None;
    }
    let mut statements = vec![json!({
        "Effect": "Allow",
        "Action": ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"],
        "Resource": readable,
    })];
    if !write_arns.is_empty() {
        statements.push(json!({
            "Effect": "Allow",
            "Action": ["secretsmanager:PutSecretValue"],
            "Resource": write_arns,
        }));
    }
    Some(policy_document(statements))
}

/// ECR image pull. `GetAuthorizationToken` has no resource-level permissions,
/// and the registries an image comes from aren't known, so both are `*`.
pub(crate) fn ecr_pull_policy() -> String {
    policy_document(vec![
        json!({
            "Effect": "Allow",
            "Action": ["ecr:GetAuthorizationToken"],
            "Resource": "*",
        }),
        json!({
            "Effect": "Allow",
            "Action": [
                "ecr:BatchCheckLayerAvailability",
                "ecr:GetDownloadUrlForLayer",
                "ecr:BatchGetImage",
            ],
            "Resource": "*",
        }),
    ])
}

/// The ServiceAccount `name`, bound to `role_arn` through IRSA, for deckwatch
/// to create (or annotate, if it exists). Only requested once the role is
/// confirmed to exist.
pub(crate) fn service_account_request(name: &str, role_arn: &str) -> WantsServiceAccount {
    WantsServiceAccount {
        name: name.to_string(),
        irsa_role_arn: role_arn.to_string(),
    }
}

// ── AWS: ensure, grant, bind ──────────────────────────────────────────────────

/// A role that exists and trusts its ServiceAccount.
#[cfg(target_arch = "wasm32")]
pub(crate) struct Identity {
    pub role_arn: String,
    pub service_account: String,
}

/// Ensure `role_name` exists under `ROLE_PATH`, trusts only
/// `system:serviceaccount:<namespace>:<service_account>`, and carries `tags`.
/// Reads first, and writes only what differs.
#[cfg(target_arch = "wasm32")]
pub(crate) fn ensure(
    role_name: &str,
    namespace: &str,
    service_account: &str,
    tags: &[(String, String)],
    creds: &AwsCredentials,
) -> Result<Identity, String> {
    let role_arn = iam::ensure_role(role_name, namespace, service_account, tags, creds)?;
    Ok(Identity {
        role_arn,
        service_account: service_account.to_string(),
    })
}

/// Put inline policy `policy_name` on `role_name`, unless it's already
/// identical. `PutRolePolicy` replaces a policy of the same name, so this is
/// safe to repeat.
#[cfg(target_arch = "wasm32")]
pub(crate) fn grant(
    role_name: &str,
    policy_name: &str,
    document: &str,
    creds: &AwsCredentials,
) -> Result<(), String> {
    iam::put_role_policy(role_name, policy_name, document, creds)
}

/// The plugin's own account, for ARNs that need one (`rds-db:connect`).
#[cfg(target_arch = "wasm32")]
pub(crate) fn plugin_account() -> String {
    account_from_role_arn(config::get("AWS_ROLE_ARN").ok().flatten().as_deref())
}

/// Record the identity in provisioning state (`<state_prefix>_ROLE_ARN`,
/// `<state_prefix>_SA_NAME`) and ask deckwatch for its ServiceAccount.
#[cfg(target_arch = "wasm32")]
pub(crate) fn record(
    identity: &Identity,
    state_prefix: &str,
    result: &mut ResourceProvisionResult,
) {
    result.state.insert(
        format!("{state_prefix}_ROLE_ARN"),
        identity.role_arn.clone(),
    );
    result.state.insert(
        format!("{state_prefix}_SA_NAME"),
        identity.service_account.clone(),
    );
    result.wants_service_accounts.push(service_account_request(
        &identity.service_account,
        &identity.role_arn,
    ));
}

/// Bind a provisioned resource to the application's workload identity.
///
/// Ensures the app role [`role_name`] exists and trusts
/// [`service_account_name`], puts `policy` (name, document) on it, and records
/// the identity (see [`record`]). Failures become warnings: the resource itself
/// exists, and the next reconcile (via the stamped annotations) retries.
///
/// Returns the identity if the role exists.
#[cfg(target_arch = "wasm32")]
pub(crate) fn bind(
    req: &ResourceProvisionRequest,
    creds: &AwsCredentials,
    result: &mut ResourceProvisionResult,
    state_prefix: &str,
    what: &str,
    tags: &[(String, String)],
    policy: Option<(&str, &str)>,
) -> Option<Identity> {
    let role = role_name(&req.namespace, &req.application_name);
    let sa = service_account_name(&req.application_name);
    let identity = match ensure(&role, &req.namespace, &sa, tags, creds) {
        Ok(identity) => identity,
        Err(e) => {
            log!(
                LogLevel::Warn,
                "deckwatch-plugin-aws: ensure_role for {what}: {e}"
            );
            result.warnings.push(format!(
                "IAM role {role} not created; pods cannot access {what} until it exists: {e}"
            ));
            return None;
        }
    };
    if let Some((policy_name, document)) = policy {
        if let Err(e) = grant(&role, policy_name, document, creds) {
            log!(
                LogLevel::Warn,
                "deckwatch-plugin-aws: attach access policy for {what}: {e}"
            );
            result
                .warnings
                .push(format!("attach access policy for {what} to {role}: {e}"));
        }
    }
    record(&identity, state_prefix, result);
    Some(identity)
}

// ── AWS: revoke ───────────────────────────────────────────────────────────────

/// Remove the resource's inline policy from the app's workload role, then
/// delete the role if nothing is left on it. For RDS, also remove the DB
/// bootstrap Job's role, which exists only to read that instance's secret.
#[cfg(target_arch = "wasm32")]
pub(crate) fn revoke(
    req: &ResourceDeprovisionRequest,
    creds: &AwsCredentials,
    result: &mut ResourceDeprovisionResult,
    notes: &mut Vec<String>,
) {
    let role = role_name(&req.namespace, &req.application_name);
    if let Some(policy) = resource_policy_name(&req.resource_id) {
        remove_policies(&role, &[policy], creds, result, notes);
    }
    if delete_if_unused(&role, creds, result, notes) {
        delete_service_account(&service_account_name(&req.application_name), result, notes);
    }

    if req.resource_id == "rds" {
        // The bootstrap role carries only its own policy; remove all of it.
        let bootstrap = crate::bootstrap_role_name(&req.namespace, &req.application_name);
        remove_policies(&bootstrap, &[], creds, result, notes);
        if delete_if_unused(&bootstrap, creds, result, notes) {
            delete_service_account(&crate::bootstrap_name(&req.application_name), result, notes);
        }
    }
}

/// Ask deckwatch to delete the ServiceAccount of a role that was just
/// deleted. deckwatch keeps it while a Deployment, CronJob or Job in the
/// namespace still uses it.
#[cfg(target_arch = "wasm32")]
fn delete_service_account(
    name: &str,
    result: &mut ResourceDeprovisionResult,
    notes: &mut Vec<String>,
) {
    result
        .delete_kubernetes_resources
        .push(KubernetesObjectRef::service_account(name));
    notes.push(format!(
        "Asked deckwatch to delete ServiceAccount {name}; deckwatch keeps it if a Deployment, CronJob or Job still uses it."
    ));
}

/// Delete inline policies from `role`: the named ones, or all of them when
/// `only` is empty. Returns quietly if the role doesn't exist.
///
/// Lists before deleting: path-scoped IAM grants (e.g. `role/deckwatch-plugin/*`)
/// authorize calls on a missing role against `role/<name>`, so
/// `DeleteRolePolicy` on a missing role returns AccessDenied rather than
/// NoSuchEntity. `ListRolePolicies` is read-only and can be granted on `role/*`.
#[cfg(target_arch = "wasm32")]
fn remove_policies(
    role: &str,
    only: &[&str],
    creds: &AwsCredentials,
    result: &mut ResourceDeprovisionResult,
    notes: &mut Vec<String>,
) {
    let existing = match iam::list_role_policies(role, creds) {
        Ok(Some(policies)) => policies,
        Ok(None) => return,
        Err(e) => {
            result.errors.push(format!("list policies on {role}: {e}"));
            return;
        }
    };
    for policy in existing
        .iter()
        .filter(|p| only.is_empty() || only.contains(&p.as_str()))
    {
        match iam::delete_role_policy(role, policy, creds) {
            Ok(true) => notes.push(format!("Removed policy {policy} from IAM role {role}.")),
            Ok(false) => {}
            Err(e) => result
                .errors
                .push(format!("remove policy {policy} from {role}: {e}")),
        }
    }
}

/// Delete `role` if it has no inline or attached policies left. Returns true
/// if it was deleted.
#[cfg(target_arch = "wasm32")]
fn delete_if_unused(
    role: &str,
    creds: &AwsCredentials,
    result: &mut ResourceDeprovisionResult,
    notes: &mut Vec<String>,
) -> bool {
    let inline = match iam::list_role_policies(role, creds) {
        Ok(Some(policies)) => policies,
        Ok(None) => return false,
        Err(e) => {
            result.errors.push(format!("list policies on {role}: {e}"));
            return false;
        }
    };
    let attached = match iam::list_attached_role_policy_arns(role, creds) {
        Ok(arns) => arns,
        Err(e) => {
            result
                .errors
                .push(format!("list attached policies on {role}: {e}"));
            return false;
        }
    };
    if !role_is_disposable(&inline, &attached) {
        notes.push(format!(
            "Kept IAM role {role}: {} other policy(ies) still attached.",
            inline.len() + attached.len()
        ));
        return false;
    }
    match iam::delete_role(role, creds) {
        Ok(true) => {
            notes.push(format!("Deleted IAM role {role} (no policies left)."));
            true
        }
        Ok(false) => false,
        Err(e) => {
            result.errors.push(format!("delete IAM role {role}: {e}"));
            false
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn same_json(a: &str, b: &str) -> bool {
        serde_json::from_str::<Value>(a).unwrap() == serde_json::from_str::<Value>(b).unwrap()
    }

    #[test]
    fn names_are_stable() {
        // Renaming either orphans every existing role or ServiceAccount.
        assert_eq!(role_name("media", "gallery"), "media-gallery-rds");
        assert_eq!(service_account_name("gallery"), "gallery-aws-sa");
    }

    #[test]
    fn iam_resource_adds_no_policy() {
        assert_eq!(resource_policy_name("iam"), None);
    }

    // The documents below are the ones 0.8.0 wrote with format!(). Reconciles
    // rewrite any policy that differs, so a change here rewrites every live
    // role's policy on upgrade.

    #[test]
    fn rds_connect_policy_is_unchanged() {
        assert!(same_json(
            &rds_connect_policy("us-gov-west-1", "123456789012", "db-ABC", "orders"),
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"rds-db:connect","Resource":"arn:aws-us-gov:rds-db:us-gov-west-1:123456789012:dbuser:db-ABC/orders"}]}"#,
        ));
    }

    #[test]
    fn s3_access_policy_is_unchanged() {
        assert!(same_json(
            &s3_access_policy("assets", "us-east-1"),
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject"],"Resource":"arn:aws:s3:::assets/*"},{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::assets"}]}"#,
        ));
    }

    #[test]
    fn sqs_access_policy_is_unchanged() {
        let arn = "arn:aws-us-gov:sqs:us-gov-west-1:123456789012:jobs";
        assert!(same_json(
            &sqs_access_policy(arn),
            &format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["sqs:SendMessage","sqs:ReceiveMessage","sqs:DeleteMessage","sqs:GetQueueUrl","sqs:GetQueueAttributes","sqs:ChangeMessageVisibility"],"Resource":"{arn}"}}]}}"#
            ),
        ));
    }

    #[test]
    fn ecr_pull_policy_is_unchanged() {
        assert!(same_json(
            &ecr_pull_policy(),
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["ecr:GetAuthorizationToken"],"Resource":"*"},{"Effect":"Allow","Action":["ecr:BatchCheckLayerAvailability","ecr:GetDownloadUrlForLayer","ecr:BatchGetImage"],"Resource":"*"}]}"#,
        ));
        assert_eq!(POLICY_ECR, "deckwatch-ecr-pull");
    }

    #[test]
    fn plugin_account_comes_from_its_role_arn() {
        assert_eq!(
            account_from_role_arn(Some("arn:aws-us-gov:iam::123456789012:role/deckwatch")),
            "123456789012"
        );
        assert_eq!(account_from_role_arn(None), "*");
    }

    #[test]
    fn service_account_request_binds_the_role() {
        let sa = service_account_request("gallery-aws-sa", "arn:aws:iam::1:role/r");
        assert_eq!(sa.name, "gallery-aws-sa");
        assert_eq!(sa.irsa_role_arn, "arn:aws:iam::1:role/r");
    }
}
