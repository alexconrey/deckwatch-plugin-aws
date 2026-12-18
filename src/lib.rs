//! Deckwatch plugin — provisions AWS resources (IAM, RDS, S3) with a unified
//! per-workload IAM role.
//!
//! ## WASM entry points
//!
//! - [`metadata`] — returns static plugin metadata; called once at load time.
//! - [`apply`] — provisions resources via the AWS API; called per deployment event.
//!
//! ## Host-side testing
//!
//! [`apply_inner`] is a pure function (no AWS calls) used by unit tests. It
//! exercises annotation parsing, env-var injection, and ServiceAccount YAML
//! generation without any extism linkage.

mod aws_sign;
#[cfg(target_arch = "wasm32")]
mod backup;
#[cfg(target_arch = "wasm32")]
mod iam;
#[cfg(target_arch = "wasm32")]
mod rds;
#[cfg(target_arch = "wasm32")]
mod s3;
#[cfg(target_arch = "wasm32")]
mod secretsmanager;
#[cfg(target_arch = "wasm32")]
mod sqs;
#[cfg(target_arch = "wasm32")]
mod sts;

// ConfigField, ConfigFieldType, and PluginResource are pure types — no WASM host
// functions needed. Import unconditionally so resource helpers can be unit-tested
// on the host target too.
use deckwatch_plugin_sdk::{
    ConfigField, ConfigFieldType, EnvVarSpec, PluginContext, PluginResource, PluginResult,
};
#[cfg(target_arch = "wasm32")]
use deckwatch_plugin_sdk::{
    McpTuningField, PluginMetadata, ResourceDeprovisionRequest, ResourceDeprovisionResult,
    ResourceProvisionRequest, ResourceProvisionResult, WantsServiceAccount,
};
#[cfg(target_arch = "wasm32")]
use extism_pdk::*;

#[cfg(any(target_arch = "wasm32", test))]
use serde_json::json;

// ── Annotation helpers ────────────────────────────────────────────────────────

fn ann<'a>(ctx: &'a PluginContext, key: &str) -> Option<&'a str> {
    ctx.annotations.get(key).map(|s| s.as_str())
}

fn ann_str(ctx: &PluginContext, key: &str) -> String {
    ann(ctx, key).unwrap_or("").to_string()
}

fn ann_bool(ctx: &PluginContext, key: &str, default: bool) -> bool {
    match ann(ctx, key) {
        Some("true") | Some("yes") | Some("1") => true,
        Some("false") | Some("no") | Some("0") => false,
        _ => default,
    }
}

// ── AWS Credentials ───────────────────────────────────────────────────────────

/// AWS credentials injected by deckwatch from `PluginConfig.config`.
pub struct AwsCredentials {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
    pub region: String,
}

#[cfg(target_arch = "wasm32")]
impl AwsCredentials {
    /// Resolve credentials from the extism config namespace.
    ///
    /// Resolution order:
    /// 1. If `AWS_IDENTITY_TOKEN` + `AWS_ROLE_ARN` are present, call STS
    ///    `AssumeRoleWithWebIdentity` (unsigned) to obtain temporary credentials.
    ///    Deckwatch injects `AWS_IDENTITY_TOKEN` by reading the file at
    ///    `$AWS_WEB_IDENTITY_TOKEN_FILE` — the plugin never touches the filesystem.
    /// 2. Fall back to static `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`.
    pub fn from_config() -> Result<Self, String> {
        // Determine region first — needed for the STS regional endpoint.
        let region = config::get("AWS_REGION")
            .ok()
            .flatten()
            .or_else(|| config::get("AWS_DEFAULT_REGION").ok().flatten())
            .unwrap_or_else(|| "us-east-1".to_string());

        // Try workload identity exchange first (IRSA / OIDC federation).
        if let Some(creds) = sts::try_assume_role_with_web_identity(&region)? {
            log!(
                LogLevel::Info,
                "deckwatch-plugin-aws: resolved credentials via AssumeRoleWithWebIdentity"
            );
            return Ok(creds);
        }

        // Fall back to static credentials.
        let access_key = config::get("AWS_ACCESS_KEY_ID")
            .map_err(|e| format!("AWS_ACCESS_KEY_ID not in plugin config: {e}"))?
            .ok_or("AWS_ACCESS_KEY_ID not set — provide static credentials or configure inherit_env_file_keys for workload identity")?;
        let secret_key = config::get("AWS_SECRET_ACCESS_KEY")
            .map_err(|e| format!("AWS_SECRET_ACCESS_KEY not in plugin config: {e}"))?
            .ok_or("AWS_SECRET_ACCESS_KEY not set in plugin config")?;
        let session_token = config::get("AWS_SESSION_TOKEN")
            .ok()
            .flatten()
            .filter(|s| !s.is_empty());
        Ok(Self {
            access_key,
            secret_key,
            session_token,
            region,
        })
    }
}

// ── Config structs ────────────────────────────────────────────────────────────

pub struct AwsConfig {
    pub enabled: bool,
    /// Logical application name used to key the shared IAM role and ServiceAccount.
    ///
    /// Derived from (in priority order):
    /// 1. `aws.deckwatch.io/app-name` annotation — explicit override.
    /// 2. `app.kubernetes.io/name` pod template label — standard k8s label.
    /// 3. `app` pod template label — common Helm/ArgoCD convention.
    /// 4. `deployment_name` — one per-deployment role/SA as the fallback.
    pub app_name: String,
    pub role_name: String,
    pub rds: Option<RdsConfig>,
    pub s3: Option<S3Config>,
    pub sqs: Option<SqsConfig>,
    pub ecr_enabled: bool,
    pub secretsmanager: Option<SecretsMgrConfig>,
}

/// Parsed RDS configuration from `rds.deckwatch.io/*` annotations.
pub struct RdsConfig {
    /// RDS DB instance identifier. Defaults to `<namespace>-<deployment>-db` (max 63 chars).
    pub identifier: String,
    /// Database engine: `"postgres"` (default) or `"mysql"`.
    pub engine: String,
    pub instance_class: String,
    /// Allocated storage in GiB.
    pub allocated_storage: String,
    /// Initial database name. Defaults to `"app"`.
    pub db_name: String,
    pub multi_az: bool,
    pub subnet_group: Option<String>,
    pub security_groups: Vec<String>,
    /// Use IAM database authentication instead of password auth.
    pub iam_auth: bool,
    /// AWS EventBridge cron expression for AWS Backup. `None` if not set.
    pub snapshot_schedule: Option<String>,
    /// AWS Backup retention days. Defaults to 7.
    pub snapshot_retention: i64,
    /// IAM role ARN granted to the AWS Backup service (`backup.amazonaws.com`).
    pub backup_role_arn: String,
}

pub struct S3Config {
    pub bucket_name: String,
    pub region: String,
    pub versioning: bool,
    pub public_access_block: bool,
    pub lifecycle_days: Option<u32>,
}

pub struct SqsConfig {
    pub queue_name: String,
    pub fifo: bool,
    pub visibility_timeout: u32,
    pub retention_days: u32,
}

pub struct SecretsMgrConfig {
    /// ARNs of pre-existing secrets to grant read access to
    /// (`secretsmanager.deckwatch.io/secret-arns`).
    pub secret_arns: Vec<String>,
    /// ARNs of secrets the plugin created for this application
    /// (`secretsmanager.deckwatch.io/owned-secret-arns`, stamped by provision()).
    /// The workload can read them and write new values (`PutSecretValue`).
    pub owned_arns: Vec<String>,
    /// When true, create a managed (empty) secret for this workload.
    pub create_secret: bool,
    pub secret_name: String,
}

// ── Name-generation helpers ───────────────────────────────────────────────────

fn default_role_name(namespace: &str, deployment: &str) -> String {
    format!("{namespace}-{deployment}-role")
}

/// Generate an RDS-safe identifier (≤ 63 ASCII chars, alphanumeric + hyphens).
fn default_rds_identifier(namespace: &str, deployment: &str) -> String {
    let raw = format!("{namespace}-{deployment}-db");
    let sanitised: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    if sanitised.len() > 63 {
        sanitised[..63].to_string()
    } else {
        sanitised
    }
}

fn default_sqs_queue_name(namespace: &str, deployment: &str) -> String {
    format!("{namespace}-{deployment}-queue")
}

/// `name` with `prefix` in front, unless it already starts with it.
///
/// Applied to every SQS queue and Secrets Manager secret name (defaults and
/// user-chosen names alike) from `RESOURCE_NAME_PREFIX`, so the plugin's IAM
/// policy can be scoped to `…:<prefix>*` instead of every queue or secret in
/// the account. Idempotent, so names stamped in annotations aren't prefixed
/// twice on reconcile.
fn prefixed_name(prefix: &str, name: &str) -> String {
    if prefix.is_empty() || name.starts_with(prefix) {
        name.to_string()
    } else {
        format!("{prefix}{name}")
    }
}

/// Whether `prefix` can start an S3 bucket name: lowercase letters, digits,
/// hyphens and dots, beginning with a letter or digit. An empty prefix isn't
/// applied.
fn s3_prefix_is_valid(prefix: &str) -> bool {
    let mut chars = prefix.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.')
}

/// The name for an S3 bucket called `base`, and the name the bucket has if it
/// was created before `RESOURCE_NAME_PREFIX` was set: `(candidate, legacy)`.
///
/// `BUCKET_PREFIX` is deprecated but still wins while it's set: both names are
/// `BUCKET_PREFIX` + `base`, exactly as before 0.8.1. Otherwise new buckets
/// get `RESOURCE_NAME_PREFIX` when it's a valid bucket-name prefix, and an
/// existing bucket keeps its unprefixed name (see [`resolve_resource_name`]).
fn s3_bucket_names(base: &str, bucket_prefix: &str, resource_prefix: &str) -> (String, String) {
    if !bucket_prefix.is_empty() {
        let name = format!("{bucket_prefix}{base}");
        return (name.clone(), name);
    }
    let candidate = if s3_prefix_is_valid(resource_prefix) {
        prefixed_name(resource_prefix, base)
    } else {
        base.to_string()
    };
    (candidate, base.to_string())
}

/// A name chosen by [`resolve_resource_name`].
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, PartialEq, Eq)]
struct ResolvedName {
    name: String,
    /// An existing, unprefixed resource was kept instead of creating a
    /// prefixed one.
    kept_existing: bool,
    /// Set when a probe couldn't answer, so the name was chosen on incomplete
    /// information. Every caller surfaces it: provisioning as a warning,
    /// `apply()` as a log line.
    warning: Option<String>,
}

/// What one existence probe established about a name.
///
/// The three `*_exists` clients (`s3::bucket_exists`, `sqs::queue_exists`,
/// `secretsmanager::secret_exists`) already carry this distinction in their
/// `Result<bool, String>`: each maps *only* its service's definitive
/// not-found answer — `NoSuchBucket`, `NonExistentQueue`/`QueueDoesNotExist`,
/// `ResourceNotFoundException` — to `Ok(false)`, and leaves everything else
/// (`AccessDenied`, a redirect, a transport or signing failure) as `Err`.
/// Flattening that with `unwrap_or(false)` is what made a broken probe
/// indistinguishable from an empty account in #62, so keep the two apart.
#[cfg(any(target_arch = "wasm32", test))]
enum Existence {
    /// The resource is there.
    Present,
    /// The service answered, definitively, that nothing has this name.
    Absent,
    /// Nothing was established; the string is the failure.
    Indeterminate(String),
}

#[cfg(any(target_arch = "wasm32", test))]
fn probe_existence(exists: &mut impl FnMut(&str) -> Result<bool, String>, name: &str) -> Existence {
    match exists(name) {
        Ok(true) => Existence::Present,
        Ok(false) => Existence::Absent,
        Err(e) => Existence::Indeterminate(e),
    }
}

/// Which name a queue, secret or bucket uses when `RESOURCE_NAME_PREFIX`
/// would rename it. Existing resources keep their names:
/// - the prefixed `candidate`, if it already exists;
/// - otherwise the unprefixed `legacy` name, if that exists (created before
///   the prefix was set);
/// - otherwise the `candidate`, which the caller then creates.
///
/// `exists` is only called when the names differ, candidate first, and the
/// legacy name only when the candidate isn't already there: at most two
/// probes, never more.
///
/// # When a probe can't answer
///
/// The two probes have very different consequences, so they're handled
/// differently (#62: both came back `403 SignatureDoesNotMatch`, both were
/// read as "doesn't exist", and the caller created `<prefix><live name>`
/// beside four buckets in use):
///
/// - A wrong answer on the **candidate** is cheap. The caller's create is
///   idempotent for resources we own (`CreateBucket` →
///   `BucketAlreadyOwnedByYou`, `CreateSecret` → `ResourceExists`,
///   `CreateQueue` → the same queue), so an indeterminate candidate just
///   means "not confirmed", exactly as before.
/// - A wrong answer on the **legacy** name creates a *differently named*
///   duplicate next to a resource that may be live, which nothing undoes.
///   So the legacy name is only ruled out when the service says so.
///
/// That leaves the candidate probe as the discriminator, which is what keeps
/// a prefix-scoped plugin role working:
///
/// | candidate | legacy | name | why |
/// |---|---|---|---|
/// | present | *(not probed)* | candidate | unchanged |
/// | absent | present | legacy | unchanged — the 0.8.1 guarantee |
/// | absent | absent | candidate | unchanged — a brand-new resource gets the prefix |
/// | absent | indeterminate | candidate, with a warning | the probe answered for `<prefix>…` and not for the bare name, which is what a role scoped to `<prefix>*` looks like; adopt the prefix, but say so |
/// | indeterminate | present | legacy | a resource we can see beats one we can't |
/// | indeterminate | absent | candidate | nothing can be duplicated: the legacy name is free |
/// | indeterminate | indeterminate | legacy, with a warning | #62. Nothing was established, so don't act on it |
///
/// The last row keeps the name the resource already had rather than failing
/// the reconcile: `apply()` runs on every deployment update, so erroring out
/// would block rollouts on a transient S3 failure, and every write that
/// follows is idempotent and reports its own errors. What it must not do is
/// quietly create a second resource under a new name. `kept_existing` stays
/// `false` there — we don't know that anything was kept.
#[cfg(any(target_arch = "wasm32", test))]
fn resolve_resource_name(
    candidate: &str,
    legacy: &str,
    mut exists: impl FnMut(&str) -> Result<bool, String>,
) -> ResolvedName {
    let chose = |name: &str, kept_existing, warning| ResolvedName {
        name: name.to_string(),
        kept_existing,
        warning,
    };
    // Nothing to resolve: one name, or no legacy name to resolve against. An
    // empty `legacy` can't name a resource, and must never be chosen as one.
    if candidate == legacy || legacy.is_empty() {
        return chose(candidate, false, None);
    }
    let candidate_state = probe_existence(&mut exists, candidate);
    if matches!(candidate_state, Existence::Present) {
        return chose(candidate, false, None);
    }
    match (candidate_state, probe_existence(&mut exists, legacy)) {
        (_, Existence::Present) => chose(legacy, true, None),
        (_, Existence::Absent) => chose(candidate, false, None),
        (Existence::Absent, Existence::Indeterminate(why)) => chose(
            candidate,
            false,
            Some(format!(
                "Could not check whether '{legacy}' exists ({why}), but '{candidate}' \
                 definitively does not, so RESOURCE_NAME_PREFIX was applied and '{candidate}' \
                 is used. This is expected when the plugin's role is scoped to the prefix. \
                 If '{legacy}' does exist, grant the plugin read access to it and reconcile \
                 again before the two diverge."
            )),
        ),
        // Both probes failed, so nothing is known about either name: #62.
        (_, Existence::Indeterminate(why)) => chose(
            legacy,
            false,
            Some(format!(
                "Could not check whether '{candidate}' or '{legacy}' exists ({why}), so \
                 '{legacy}' is used — the name in use before RESOURCE_NAME_PREFIX — rather \
                 than create a second resource beside one that may be live. \
                 RESOURCE_NAME_PREFIX is not applied until the check succeeds."
            )),
        ),
    }
}

/// Surface a [`ResolvedName::warning`] on the reconcile path, which has no
/// provisioning result to collect warnings in.
#[cfg(target_arch = "wasm32")]
fn log_name_warning(resolved: &ResolvedName) {
    if let Some(ref warning) = resolved.warning {
        log!(LogLevel::Warn, "deckwatch-plugin-aws: {warning}");
    }
}

/// Provisioning message for a resource kept under its existing, unprefixed name.
#[cfg(any(target_arch = "wasm32", test))]
fn kept_existing_note(kind: &str, name: &str) -> String {
    format!(
        "Kept the existing {kind} '{name}' under its current name. \
         RESOURCE_NAME_PREFIX applies only to new resources."
    )
}

/// Provisioning warning while the deprecated `BUCKET_PREFIX` is set.
#[cfg(any(target_arch = "wasm32", test))]
const BUCKET_PREFIX_DEPRECATED: &str = "BUCKET_PREFIX is deprecated and will be removed \
     in a later release. Set RESOURCE_NAME_PREFIX to the same value, then clear \
     BUCKET_PREFIX: new buckets get the prefix and existing buckets keep their names.";

/// The secret a deprovision removes: the recorded ARN, else the recorded name
/// exactly as provisioning stored it, else the name provisioning would derive
/// now. Re-prefixing a recorded name would target the wrong secret when the
/// prefix was set after the secret was created.
#[cfg(any(target_arch = "wasm32", test))]
fn deprovision_secret_id(
    state_arn: Option<&str>,
    state_name: Option<&str>,
    field_name: Option<&str>,
    default_name: &str,
    resource_prefix: &str,
) -> String {
    fn non_empty(s: Option<&str>) -> Option<&str> {
        s.filter(|s| !s.is_empty())
    }
    match (non_empty(state_arn), non_empty(state_name)) {
        (Some(arn), _) => arn.to_string(),
        (None, Some(name)) => name.to_string(),
        (None, None) => prefixed_name(
            resource_prefix,
            non_empty(field_name).unwrap_or(default_name),
        ),
    }
}

// ── Resource tags ─────────────────────────────────────────────────────────────
//
// Every AWS resource the plugin manages gets the operator's RESOURCE_TAGS plus
// three managed tags identifying the plugin, application and namespace. The
// managed keys are reserved so a configured tag can't spoof ownership.

/// Key/value tag pairs, in application order.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) type Tags = Vec<(String, String)>;

#[cfg(any(target_arch = "wasm32", test))]
const TAG_MANAGED_BY: &str = "deckwatch.io/managed-by";
#[cfg(any(target_arch = "wasm32", test))]
const TAG_APPLICATION: &str = "deckwatch.io/application";
#[cfg(any(target_arch = "wasm32", test))]
const TAG_NAMESPACE: &str = "deckwatch.io/namespace";
#[cfg(any(target_arch = "wasm32", test))]
const MANAGED_BY_VALUE: &str = "deckwatch-plugin-aws";
/// AWS allows 50 tags per resource; three are reserved for the managed tags.
#[cfg(any(target_arch = "wasm32", test))]
const MAX_OPERATOR_TAGS: usize = 47;

/// Parse `RESOURCE_TAGS`. Two forms are accepted:
/// - `Key=Value` pairs separated by commas or newlines, e.g.
///   `Team=platform,CostCenter=1234` (what the text field takes today);
/// - a JSON object of string values, e.g. `{"Team":"platform"}`, which is how
///   deckwatch stores a `key_value` config field. Accepting it now means the
///   field can switch to the row-per-pair editor later without migrating
///   saved values.
///
/// A later duplicate key wins. Rejects anything AWS would refuse, rather than
/// failing every API call later: empty or over-long keys (128) and values
/// (256), characters outside AWS's tag character set, the reserved `aws:`
/// prefix, keys under the plugin's own `deckwatch.io/` namespace, and more
/// than 47 tags.
#[cfg(any(target_arch = "wasm32", test))]
fn parse_resource_tags(raw: &str) -> Result<Tags, String> {
    let pairs: Vec<(String, String)> = if raw.trim_start().starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| format!("RESOURCE_TAGS is not a valid JSON object: {e}"))?;
        let object = value
            .as_object()
            .ok_or("RESOURCE_TAGS JSON must be an object of string values")?;
        object
            .iter()
            .map(|(k, v)| match v {
                serde_json::Value::String(s) => Ok((k.trim().to_string(), s.trim().to_string())),
                other => Err(format!(
                    "RESOURCE_TAGS value for {k:?} must be a string, got {other}"
                )),
            })
            .collect::<Result<_, _>>()?
    } else {
        raw.split([',', '\n'])
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(|entry| {
                entry
                    .split_once('=')
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                    .ok_or_else(|| format!("RESOURCE_TAGS entry {entry:?} is not Key=Value"))
            })
            .collect::<Result<_, _>>()?
    };

    let mut tags: Tags = Vec::new();
    for (key, value) in pairs {
        validate_tag(&key, &value)?;
        tags.retain(|(k, _)| *k != key);
        tags.push((key, value));
    }
    if tags.len() > MAX_OPERATOR_TAGS {
        return Err(format!(
            "RESOURCE_TAGS has {} tags; at most {MAX_OPERATOR_TAGS} are allowed",
            tags.len()
        ));
    }
    Ok(tags)
}

/// One configured tag against AWS's tag rules and the plugin's reserved keys.
#[cfg(any(target_arch = "wasm32", test))]
fn validate_tag(key: &str, value: &str) -> Result<(), String> {
    fn valid_chars(s: &str) -> bool {
        s.chars()
            .all(|c| c.is_alphanumeric() || " _.:/=+-@".contains(c))
    }
    if key.is_empty() || key.chars().count() > 128 {
        return Err(format!(
            "RESOURCE_TAGS key {key:?} must be 1-128 characters"
        ));
    }
    if value.chars().count() > 256 {
        return Err(format!(
            "RESOURCE_TAGS value for {key:?} is over 256 characters"
        ));
    }
    if !valid_chars(key) || !valid_chars(value) {
        return Err(format!(
            "RESOURCE_TAGS tag {key:?}={value:?} uses characters AWS doesn't allow in tags"
        ));
    }
    if key.to_ascii_lowercase().starts_with("aws:") {
        return Err(format!(
            "RESOURCE_TAGS key {key:?} uses the reserved aws: prefix"
        ));
    }
    if key.starts_with("deckwatch.io/") {
        return Err(format!(
            "RESOURCE_TAGS key {key:?} is reserved for the plugin's own tags"
        ));
    }
    Ok(())
}

/// Tags for one application's resources: the operator's tags plus the managed
/// ownership tags.
#[cfg(any(target_arch = "wasm32", test))]
fn resource_tags(operator_tags: &[(String, String)], app: &str, namespace: &str) -> Tags {
    let mut tags: Tags = operator_tags.to_vec();
    tags.push((TAG_MANAGED_BY.into(), MANAGED_BY_VALUE.into()));
    tags.push((TAG_APPLICATION.into(), app.into()));
    tags.push((TAG_NAMESPACE.into(), namespace.into()));
    tags
}

/// Form-encode a query parameter value (RFC 3986 unreserved characters kept).
#[cfg(any(target_arch = "wasm32", test))]
fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Query API tag parameters, e.g. `member_prefix = "Tags.member"` produces
/// `&Tags.member.1.Key=…&Tags.member.1.Value=…` (IAM). RDS uses `Tags.Tag`
/// and SQS uses `Tag`.
#[cfg(any(target_arch = "wasm32", test))]
fn query_tag_params(tags: &[(String, String)], member_prefix: &str) -> String {
    tags.iter()
        .enumerate()
        .map(|(i, (k, v))| {
            let n = i + 1;
            format!(
                "&{member_prefix}.{n}.Key={}&{member_prefix}.{n}.Value={}",
                form_encode(k),
                form_encode(v)
            )
        })
        .collect()
}

/// Secrets Manager `Tags` array: `[{"Key":…,"Value":…}]`.
#[cfg(any(target_arch = "wasm32", test))]
fn json_tag_list(tags: &[(String, String)]) -> serde_json::Value {
    tags.iter()
        .map(|(k, v)| json!({ "Key": k, "Value": v }))
        .collect()
}

/// `existing` tags with `ours` applied on top: same keys take our value, other
/// keys are kept. S3's PutBucketTagging replaces the whole tag set, so this
/// prevents the plugin from wiping tags set by anyone else.
#[cfg(any(target_arch = "wasm32", test))]
fn merge_tags(existing: &[(String, String)], ours: &[(String, String)]) -> Tags {
    let mut merged: Tags = existing
        .iter()
        .filter(|(k, _)| !ours.iter().any(|(ok, _)| ok == k))
        .cloned()
        .collect();
    merged.extend(ours.iter().cloned());
    merged
}

#[cfg(any(target_arch = "wasm32", test))]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(any(target_arch = "wasm32", test))]
fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// S3 `Tagging` request body for PutBucketTagging.
#[cfg(any(target_arch = "wasm32", test))]
fn s3_tagging_xml(tags: &[(String, String)]) -> String {
    let set: String = tags
        .iter()
        .map(|(k, v)| {
            format!(
                "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                xml_escape(k),
                xml_escape(v)
            )
        })
        .collect();
    format!(
        r#"<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet>{set}</TagSet></Tagging>"#
    )
}

/// Tag set from an S3 GetBucketTagging response.
#[cfg(any(target_arch = "wasm32", test))]
fn parse_s3_tag_set(xml: &str) -> Tags {
    xml_tag_pairs(xml, "Tag")
}

/// Key/value pairs from every `<item>` element that holds a `<Key>` and a
/// `<Value>`: S3, SQS and RDS use `<Tag>`, and IAM uses `<member>`.
#[cfg(any(target_arch = "wasm32", test))]
fn xml_tag_pairs(xml: &str, item: &str) -> Tags {
    xml_tag_values(xml, item)
        .iter()
        .filter_map(|tag| {
            let key = xml_tag_values(tag, "Key").into_iter().next()?;
            let value = xml_tag_values(tag, "Value")
                .into_iter()
                .next()
                .unwrap_or_default();
            Some((xml_unescape(&key), xml_unescape(&value)))
        })
        .collect()
}

/// Tags from an IAM `GetRole` response. Only the role's `<Tags>` list is read,
/// so `member` elements elsewhere in the response can't be mistaken for tags.
#[cfg(any(target_arch = "wasm32", test))]
fn iam_role_tags(get_role_xml: &str) -> Tags {
    xml_tag_values(get_role_xml, "Tags")
        .first()
        .map(|tags| xml_tag_pairs(tags, "member"))
        .unwrap_or_default()
}

/// Tags from an RDS `DescribeDBInstances` response (`<TagList>`).
#[cfg(any(target_arch = "wasm32", test))]
fn rds_instance_tags(describe_xml: &str) -> Tags {
    xml_tag_values(describe_xml, "TagList")
        .first()
        .map(|tags| xml_tag_pairs(tags, "Tag"))
        .unwrap_or_default()
}

/// Tags from a Secrets Manager `DescribeSecret` response (`"Tags": [{"Key",
/// "Value"}]`). Empty if there are none or the JSON can't be parsed.
#[cfg(any(target_arch = "wasm32", test))]
fn secret_tags(describe_json: &str) -> Tags {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(describe_json) else {
        return vec![];
    };
    v.get("Tags")
        .and_then(|t| t.as_array())
        .map(|tags| {
            tags.iter()
                .filter_map(|t| {
                    let key = t.get("Key")?.as_str()?;
                    let value = t.get("Value").and_then(|v| v.as_str()).unwrap_or("");
                    Some((key.to_string(), value.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Whether every tag the plugin wants is already present with the same value.
/// Extra tags on the resource don't matter: the plugin never removes tags.
#[cfg(any(target_arch = "wasm32", test))]
fn tags_satisfied(existing: &[(String, String)], desired: &[(String, String)]) -> bool {
    desired
        .iter()
        .all(|(k, v)| existing.iter().any(|(ek, ev)| ek == k && ev == v))
}

/// Decode `%XX` escapes (RFC 3986), as IAM uses for policy documents. Invalid
/// escapes are kept as they are, and `+` stays `+`.
#[cfg(any(target_arch = "wasm32", test))]
fn percent_decode(s: &str) -> String {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(high << 4 | low);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether a policy document returned by IAM matches the one the plugin would
/// write. IAM returns documents URL-encoded (moto too, sometimes XML-escaped),
/// and the comparison is on parsed JSON, so whitespace and key order don't
/// matter. Anything unparseable counts as different, so the caller writes.
#[cfg(any(target_arch = "wasm32", test))]
fn iam_policy_matches(returned: &str, desired: &str) -> bool {
    let unescaped = xml_unescape(returned.trim());
    let document = if unescaped.starts_with('{') {
        unescaped
    } else {
        percent_decode(&unescaped)
    };
    match (
        serde_json::from_str::<serde_json::Value>(&document),
        serde_json::from_str::<serde_json::Value>(desired),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Whether an S3 `GetBucketVersioning` response shows versioning enabled.
#[cfg(any(target_arch = "wasm32", test))]
fn s3_versioning_enabled(xml: &str) -> bool {
    xml_tag_values(xml, "Status").first().map(String::as_str) == Some("Enabled")
}

/// Whether an S3 `GetPublicAccessBlock` response blocks all public access,
/// which is what the plugin writes.
#[cfg(any(target_arch = "wasm32", test))]
fn s3_public_access_fully_blocked(xml: &str) -> bool {
    [
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    ]
    .iter()
    .all(|flag| xml_tag_values(xml, flag).first().map(String::as_str) == Some("true"))
}

/// Lifecycle rule ID the plugin writes for `s3.deckwatch.io/lifecycle-days`.
#[cfg(any(target_arch = "wasm32", test))]
const S3_LIFECYCLE_RULE_ID: &str = "deckwatch-expire";

/// Whether an S3 `GetBucketLifecycleConfiguration` response already has the
/// plugin's enabled expiry rule with this many days.
#[cfg(any(target_arch = "wasm32", test))]
fn s3_lifecycle_has_expiry_rule(xml: &str, days: u32) -> bool {
    xml_tag_values(xml, "Rule").iter().any(|rule| {
        let field = |name: &str| xml_tag_values(rule, name).into_iter().next();
        let expiration_days = field("Expiration")
            .and_then(|e| xml_tag_values(&e, "Days").into_iter().next())
            .and_then(|d| d.parse::<u32>().ok());
        field("ID").as_deref() == Some(S3_LIFECYCLE_RULE_ID)
            && field("Status").as_deref() == Some("Enabled")
            && expiration_days == Some(days)
    })
}

/// Standard base64 with padding.
#[cfg(any(target_arch = "wasm32", test))]
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `Content-MD5` header value: base64 of the body's MD5 digest. S3 requires a
/// message integrity header on bucket-configuration PUTs such as tagging and
/// lifecycle; Content-MD5 isn't an x-amz-* header, so it needn't be signed.
#[cfg(any(target_arch = "wasm32", test))]
fn content_md5(body: &str) -> String {
    use md5::{Digest, Md5};
    base64_encode(&Md5::digest(body.as_bytes()))
}

/// `RESOURCE_TAGS` from plugin config, with the managed tags added. On a
/// parse error, only the managed tags are used and the error is returned for
/// the caller to surface.
#[cfg(target_arch = "wasm32")]
fn configured_resource_tags(app: &str, namespace: &str) -> (Tags, Option<String>) {
    let raw = config::get("RESOURCE_TAGS")
        .ok()
        .flatten()
        .unwrap_or_default();
    match parse_resource_tags(&raw) {
        Ok(operator) => (resource_tags(&operator, app, namespace), None),
        Err(e) => (resource_tags(&[], app, namespace), Some(e)),
    }
}

/// `RESOURCE_NAME_PREFIX` from plugin config (empty when unset).
#[cfg(target_arch = "wasm32")]
fn configured_resource_name_prefix() -> String {
    config::get("RESOURCE_NAME_PREFIX")
        .ok()
        .flatten()
        .map(|p| p.trim().to_string())
        .unwrap_or_default()
}

fn default_secret_name(namespace: &str, deployment: &str) -> String {
    format!("{namespace}/{deployment}")
}

#[cfg(any(target_arch = "wasm32", test))]
fn workload_sa_name(deployment: &str) -> String {
    format!("{deployment}-aws-sa")
}

/// IAM role name `provision()` creates for an application's IRSA binding.
/// Stamped as `aws.deckwatch.io/role-name` so `apply()` reuses the same role.
///
/// The `-rds` suffix is historical: RDS was the first resource to create the
/// role, and S3 now attaches its policy to the same role so an application has
/// a single workload identity. Renaming it would orphan existing roles.
#[cfg(any(target_arch = "wasm32", test))]
fn rds_role_name(namespace: &str, app: &str) -> String {
    format!("{namespace}-{app}-rds")
}

/// AWS partition for a region, used to build ARNs.
///
/// GovCloud and China resources live in separate partitions; an ARN with the
/// wrong partition never matches, so a policy using it grants nothing.
#[cfg(any(target_arch = "wasm32", test))]
fn aws_partition(region: &str) -> &'static str {
    if region.starts_with("us-gov-") {
        "aws-us-gov"
    } else if region.starts_with("cn-") {
        "aws-cn"
    } else {
        "aws"
    }
}

/// Where requests for one AWS service are sent.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, PartialEq)]
pub(crate) struct Endpoint {
    /// Scheme and authority with no trailing slash,
    /// e.g. `https://rds.us-east-1.amazonaws.com` or `http://localhost:5000`.
    pub base_url: String,
    /// Authority sent as the `Host` header and covered by the SigV4 signature.
    pub host: String,
    /// True when `AWS_ENDPOINT_URL` redirected the request. S3 then switches
    /// to path-style addressing, since an emulator can't serve
    /// `<bucket>.<host>` virtual hosts.
    pub overridden: bool,
}

/// Resolve the endpoint for a service whose real hostname is `default_host`.
///
/// `override_url` is the `AWS_ENDPOINT_URL` plugin config value — the same
/// name the AWS SDKs use — and sends every service to one URL (e.g. moto or
/// LocalStack). A malformed override is an error rather than a silent
/// fallback, so a misconfigured test can never reach real AWS.
#[cfg(any(target_arch = "wasm32", test))]
fn resolve_endpoint(override_url: Option<&str>, default_host: &str) -> Result<Endpoint, String> {
    let Some(raw) = override_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Endpoint {
            base_url: format!("https://{default_host}"),
            host: default_host.to_string(),
            overridden: false,
        });
    };
    let invalid = || format!("AWS_ENDPOINT_URL {raw:?} must be http(s)://host[:port] with no path");
    let (scheme, authority) = raw
        .trim_end_matches('/')
        .split_once("://")
        .ok_or_else(invalid)?;
    if !matches!(scheme, "http" | "https") || authority.is_empty() || authority.contains('/') {
        return Err(invalid());
    }
    Ok(Endpoint {
        base_url: format!("{scheme}://{authority}"),
        host: authority.to_string(),
        overridden: true,
    })
}

/// [`resolve_endpoint`] using the `AWS_ENDPOINT_URL` plugin config value.
#[cfg(target_arch = "wasm32")]
pub(crate) fn service_endpoint(default_host: &str) -> Result<Endpoint, String> {
    let raw = config::get("AWS_ENDPOINT_URL").ok().flatten();
    resolve_endpoint(raw.as_deref(), default_host)
}

/// Inline policy granting object read/write/delete and listing on one bucket.
///
/// `region` is the bucket's region and only selects the ARN partition — S3
/// bucket ARNs carry no region or account.
#[cfg(any(target_arch = "wasm32", test))]
fn s3_access_policy_document(bucket: &str, region: &str) -> String {
    let partition = aws_partition(region);
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject"],"Resource":"arn:{partition}:s3:::{bucket}/*"}},{{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:{partition}:s3:::{bucket}"}}]}}"#
    )
}

/// SQS queue name with the `.fifo` suffix FIFO queues require.
#[cfg(any(target_arch = "wasm32", test))]
fn canonical_queue_name(name: &str, fifo: bool) -> String {
    if fifo && !name.ends_with(".fifo") {
        format!("{name}.fifo")
    } else {
        name.to_string()
    }
}

/// SQS queue ARN derived from a queue URL, without an extra API call.
///
/// Accepts any `<scheme>://<host>/<account-id>/<queue-name>` URL — the
/// regional `sqs.<region>.amazonaws.com` form, the legacy
/// `<region>.queue.amazonaws.com` form, and emulator URLs under
/// `AWS_ENDPOINT_URL`. The partition comes from `region`, so GovCloud queues
/// get `arn:aws-us-gov:sqs:…`.
#[cfg(any(target_arch = "wasm32", test))]
fn sqs_queue_arn(queue_url: &str, region: &str) -> Option<String> {
    let after_scheme = queue_url
        .split_once("://")
        .map_or(queue_url, |(_, rest)| rest);
    let (_host, path) = after_scheme.split_once('/')?;
    let (account_id, queue_name) = path.trim_end_matches('/').split_once('/')?;
    if account_id.is_empty() || queue_name.is_empty() || queue_name.contains('/') {
        return None;
    }
    let partition = aws_partition(region);
    Some(format!(
        "arn:{partition}:sqs:{region}:{account_id}:{queue_name}"
    ))
}

/// Account-wildcard SQS ARN used when the queue URL can't be parsed.
#[cfg(any(target_arch = "wasm32", test))]
fn sqs_fallback_arn(region: &str, queue_name: &str) -> String {
    let partition = aws_partition(region);
    format!("arn:{partition}:sqs:{region}:*:{queue_name}")
}

/// True when an SQS API error means the queue doesn't exist.
///
/// `GetQueueUrl` for a missing queue returns HTTP 400 with code
/// `AWS.SimpleQueueService.NonExistentQueue` (older docs: `QueueDoesNotExist`),
/// which the SQS client surfaces as an error string including the code.
#[cfg(any(target_arch = "wasm32", test))]
fn is_missing_queue_error(err: &str) -> bool {
    err.contains("NonExistentQueue") || err.contains("QueueDoesNotExist")
}

/// RDS DB instance ARN, as used in AWS Backup selections.
#[cfg(any(target_arch = "wasm32", test))]
fn rds_instance_arn(region: &str, account_id: &str, identifier: &str) -> String {
    let partition = aws_partition(region);
    format!("arn:{partition}:rds:{region}:{account_id}:db:{identifier}")
}

// ── Workload inline policies ──────────────────────────────────────────────────
//
// One inline policy per resource type on the application's workload role.
// deckwatch allows at most one resource of each type per application (unique
// on application, plugin, resource_id), so a fixed name per type can't collide.

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const POLICY_RDS: &str = "deckwatch-rds-connect";
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const POLICY_S3: &str = "deckwatch-s3-access";
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const POLICY_SQS: &str = "deckwatch-sqs-access";
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) const POLICY_SECRETS: &str = "deckwatch-secretsmanager-access";
#[cfg(target_arch = "wasm32")]
pub(crate) const POLICY_ECR: &str = "deckwatch-ecr-pull";

/// Inline policy a provisioned resource adds to the workload role, which
/// deprovisioning removes.
#[cfg(any(target_arch = "wasm32", test))]
fn resource_policy_name(resource_id: &str) -> Option<&'static str> {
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
#[cfg(any(target_arch = "wasm32", test))]
fn role_is_disposable(inline_policies: &[String], attached_policy_arns: &[String]) -> bool {
    inline_policies.is_empty() && attached_policy_arns.is_empty()
}

// ── RDS automated backups ─────────────────────────────────────────────────────

/// Automated-backup retention for RDS instances when `RDS_BACKUP_RETENTION_DAYS`
/// is unset. Without an explicit value, RDS defaults to 1 day, which allows only
/// a 24-hour point-in-time recovery window.
#[cfg(any(target_arch = "wasm32", test))]
const DEFAULT_RDS_BACKUP_RETENTION_DAYS: u32 = 14;

/// The longest automated-backup retention RDS allows.
#[cfg(any(target_arch = "wasm32", test))]
const MAX_RDS_BACKUP_RETENTION_DAYS: u32 = 35;

/// Parse `RDS_BACKUP_RETENTION_DAYS` into 1–35 days.
///
/// Empty, invalid or `0` values fall back to the default: the plugin never
/// disables automated backups. Values above the RDS maximum are capped.
#[cfg(any(target_arch = "wasm32", test))]
fn parse_backup_retention_days(raw: Option<&str>) -> u32 {
    match raw.map(str::trim).and_then(|v| v.parse::<u32>().ok()) {
        Some(0) | None => DEFAULT_RDS_BACKUP_RETENTION_DAYS,
        Some(days) => days.min(MAX_RDS_BACKUP_RETENTION_DAYS),
    }
}

/// What to do about an existing instance's automated-backup retention.
#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, PartialEq)]
enum RetentionAction {
    /// Already at or above the configured retention. Never lowered.
    Keep,
    /// Raise to the configured retention. Changing between non-zero values
    /// takes effect without an outage.
    Raise(u32),
    /// Automated backups are disabled (`0`). Re-enabling them can cause a brief
    /// outage, so warn instead of changing it during a reconcile.
    WarnDisabled,
}

#[cfg(any(target_arch = "wasm32", test))]
fn retention_action(current_days: u32, configured_days: u32) -> RetentionAction {
    if current_days == 0 {
        RetentionAction::WarnDisabled
    } else if current_days < configured_days {
        RetentionAction::Raise(configured_days)
    } else {
        RetentionAction::Keep
    }
}

/// `RDS_BACKUP_RETENTION_DAYS` from plugin config (see [`parse_backup_retention_days`]).
#[cfg(target_arch = "wasm32")]
pub(crate) fn configured_backup_retention_days() -> u32 {
    parse_backup_retention_days(
        config::get("RDS_BACKUP_RETENTION_DAYS")
            .ok()
            .flatten()
            .as_deref(),
    )
}

/// `RDS_BACKUP_WINDOW` from plugin config: `hh24:mi-hh24:mi` in UTC, or `None`
/// to let RDS choose a window.
#[cfg(target_arch = "wasm32")]
pub(crate) fn configured_backup_window() -> Option<String> {
    config::get("RDS_BACKUP_WINDOW")
        .ok()
        .flatten()
        .map(|w| w.trim().to_string())
        .filter(|w| !w.is_empty())
}

/// Final snapshot name for a deleted RDS instance: `<identifier>-final-YYYYMMDD-HHMMSS`.
///
/// The timestamp keeps the name unique, so deleting an instance that was
/// re-created under the same identifier can't fail on an existing snapshot.
/// `datetime` is the SigV4 `YYYYMMDDTHHMMSSZ` form from `CURRENT_TIMESTAMP`.
#[cfg(any(target_arch = "wasm32", test))]
fn final_snapshot_identifier(identifier: &str, datetime: &str) -> String {
    let digits: String = datetime.chars().filter(char::is_ascii_digit).collect();
    let stamp = match (digits.get(..8), digits.get(8..14)) {
        (Some(date), Some(time)) => format!("{date}-{time}"),
        _ => digits,
    };
    let mut id = format!("{}-final-{stamp}", identifier.trim_end_matches('-'));
    id.truncate(255);
    id.trim_end_matches('-').to_string()
}

/// Text content of every `<tag>…</tag>` element in an XML document, in order.
#[cfg(any(target_arch = "wasm32", test))]
fn xml_tag_values(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    let mut values = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(end) = after.find(&close) else { break };
        values.push(after[..end].trim().to_string());
        rest = &after[end + close.len()..];
    }
    values
}

/// Total messages in an SQS queue from a `GetQueueAttributes` response that
/// requested the visible, in-flight and delayed counts. `None` if the
/// response has no parseable counts, which callers treat as "not empty".
#[cfg(any(target_arch = "wasm32", test))]
fn queue_message_count(get_queue_attributes_xml: &str) -> Option<u64> {
    let counts: Vec<u64> = xml_tag_values(get_queue_attributes_xml, "Value")
        .iter()
        .filter_map(|v| v.parse().ok())
        .collect();
    (!counts.is_empty()).then(|| counts.iter().sum())
}

/// Top-level string or number field of a JSON object, as a string.
///
/// AWS JSON APIs aren't guaranteed to be compact, and some fields are numbers
/// (e.g. Secrets Manager `DeletionDate`), so parse properly rather than
/// substring-matching `"key":"`.
#[cfg(any(target_arch = "wasm32", test))]
fn json_str_field(json: &str, key: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    match value.get(key)? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// `BackupPlanId` of the plan named `plan_name` in a `ListBackupPlans` response.
#[cfg(any(target_arch = "wasm32", test))]
fn backup_plan_id(list_backup_plans_json: &str, plan_name: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(list_backup_plans_json).ok()?;
    value
        .get("BackupPlansList")?
        .as_array()?
        .iter()
        .find(|plan| plan.get("BackupPlanName").and_then(|n| n.as_str()) == Some(plan_name))?
        .get("BackupPlanId")?
        .as_str()
        .map(str::to_string)
}

// ── AWS request bodies ────────────────────────────────────────────────────────

/// A deterministic idempotency token for a create call, in UUID form.
///
/// The AWS SDKs generate these tokens themselves (`ClientRequestToken`,
/// `CreatorRequestId`), so code that builds the HTTP request by hand has to
/// supply its own. Secrets Manager rejects a raw `CreateSecret` without one:
/// *"You must provide a ClientRequestToken value. We recommend a UUID-type
/// value."*
///
/// The token is derived from the operation and the resource name rather than
/// generated randomly: wasm32 has no `getrandom` and the plugin has no clock
/// of its own, and a stable token is what makes a retry idempotent — a
/// create that AWS carried out but whose response was lost is recognised on
/// the next attempt instead of creating a duplicate. Every create that sends
/// a token is already guarded by an existence check (`DescribeSecret`,
/// `ListBackupPlans`), so the token never has to tell two deliberate creates
/// of the same name apart.
///
/// 36 characters, which fits Secrets Manager's 32–64 and AWS Backup's 1–50,
/// and uses only Backup's alphanumeric-plus-`-_.` character set.
#[cfg(any(target_arch = "wasm32", test))]
fn idempotency_token(operation: &str, resource: &str) -> String {
    use md5::{Digest, Md5};
    let digest = Md5::digest(format!("deckwatch-plugin-aws:{operation}:{resource}").as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32],
    )
}

/// Body of the Secrets Manager `CreateSecret` call.
///
/// Built with serde so names and descriptions are JSON-escaped. `Tags` is
/// left out when there are none. The secret is created empty — no
/// `SecretString` — so the application or an operator sets the first value.
#[cfg(any(target_arch = "wasm32", test))]
fn create_secret_body(secret_name: &str, description: &str, tags: &[(String, String)]) -> String {
    let mut request = json!({
        "Name": secret_name,
        "Description": description,
        "ClientRequestToken": idempotency_token("CreateSecret", secret_name),
    });
    if !tags.is_empty() {
        request["Tags"] = json_tag_list(tags);
    }
    request.to_string()
}

/// Body of the AWS Backup `CreateBackupPlan` call (`PUT /backup/plans/`).
///
/// `CreatorRequestId` is optional for Backup, but `CreateBackupPlan` returns
/// a new plan ID on every call, so a create that AWS completed and that the
/// plugin retried would leave a second plan behind. With a token, AWS returns
/// the existing plan instead.
#[cfg(any(target_arch = "wasm32", test))]
fn create_backup_plan_body(
    plan_name: &str,
    schedule: &str,
    retention_days: i64,
    tags: &[(String, String)],
) -> String {
    let plan_tags: serde_json::Map<String, serde_json::Value> = tags
        .iter()
        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
        .collect();
    json!({
        "BackupPlan": {
            "BackupPlanName": plan_name,
            "Rules": [{
                "RuleName": "scheduled-snapshot",
                "TargetBackupVaultName": "Default",
                "ScheduleExpression": schedule,
                "Lifecycle": { "DeleteAfterDays": retention_days },
            }],
        },
        "BackupPlanTags": plan_tags,
        "CreatorRequestId": idempotency_token("CreateBackupPlan", plan_name),
    })
    .to_string()
}

/// Body of the AWS Backup `CreateBackupSelection` call
/// (`PUT /backup/plans/<plan-id>/selections/`).
///
/// Built with serde so the selection name and ARNs are JSON-escaped.
#[cfg(any(target_arch = "wasm32", test))]
fn create_backup_selection_body(
    selection_name: &str,
    backup_role_arn: &str,
    resource_arn: &str,
) -> String {
    json!({
        "BackupSelection": {
            "SelectionName": selection_name,
            "IamRoleArn": backup_role_arn,
            "Resources": [resource_arn],
        },
        "CreatorRequestId": idempotency_token("CreateBackupSelection", selection_name),
    })
    .to_string()
}

/// Deployment annotations `provision()` stamps for an SQS queue so `apply()`
/// keeps the queue and its `deckwatch-sqs-access` policy reconciled.
///
/// `queue_name` is the name as provisioned, before the `.fifo` suffix;
/// `apply()` adds the suffix from the `fifo` flag.
#[cfg(any(target_arch = "wasm32", test))]
fn sqs_apply_annotations(
    app: &str,
    queue_name: &str,
    fifo: bool,
    visibility_timeout: u32,
    retention_days: u32,
    role_name: &str,
) -> std::collections::HashMap<String, String> {
    [
        ("sqs.deckwatch.io/enabled", "true".to_string()),
        ("sqs.deckwatch.io/queue-name", queue_name.to_string()),
        ("sqs.deckwatch.io/fifo", fifo.to_string()),
        (
            "sqs.deckwatch.io/visibility-timeout",
            visibility_timeout.to_string(),
        ),
        (
            "sqs.deckwatch.io/retention-days",
            retention_days.to_string(),
        ),
        ("aws.deckwatch.io/app-name", app.to_string()),
        ("aws.deckwatch.io/role-name", role_name.to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// Inline policy for the workload's secrets: read (`GetSecretValue`,
/// `DescribeSecret`) on every secret in `read_arns` or `write_arns`, and
/// `PutSecretValue` on `write_arns` only, so the app can set the values of
/// secrets the plugin created for it. `None` when there's nothing to grant.
#[cfg(any(target_arch = "wasm32", test))]
fn secrets_policy_document(read_arns: &[String], write_arns: &[String]) -> Option<String> {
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
    Some(json!({ "Version": "2012-10-17", "Statement": statements }).to_string())
}

/// The owned secret ARNs the workload may write to.
///
/// With `RESOURCE_NAME_PREFIX` set, only secrets named under the prefix (the
/// plugin's own namespace) qualify. That way a hand-added
/// `owned-secret-arns` annotation can't give an app write access to some
/// other secret in the account. With no prefix configured there's nothing to
/// check against, so all owned ARNs qualify.
#[cfg(any(target_arch = "wasm32", test))]
fn writable_secret_arns(owned_arns: &[String], resource_prefix: &str) -> Vec<String> {
    owned_arns
        .iter()
        .filter(|arn| {
            resource_prefix.is_empty()
                || arn
                    .split_once(":secret:")
                    .is_some_and(|(_, name)| name.starts_with(resource_prefix))
        })
        .cloned()
        .collect()
}

/// Deployment annotations `provision()` stamps for a Secrets Manager secret.
///
/// Grants access by ARN (`owned-secret-arns`) rather than `enabled`, so `apply()`
/// re-asserts `deckwatch-secretsmanager-access`, including write access, without
/// ever creating a secret.
#[cfg(any(target_arch = "wasm32", test))]
fn secretsmanager_apply_annotations(
    app: &str,
    secret_arn: &str,
    role_name: &str,
) -> std::collections::HashMap<String, String> {
    [
        ("secretsmanager.deckwatch.io/owned-secret-arns", secret_arn),
        ("aws.deckwatch.io/app-name", app),
        ("aws.deckwatch.io/role-name", role_name),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// Deployment annotations `provision()` stamps for an S3 resource so `apply()`
/// treats S3 as enabled on reconcile and re-attaches the bucket policy to the
/// same role the application's ServiceAccount is bound to.
///
/// `bucket_name` is the name *without* `BUCKET_PREFIX`: `apply()` prepends the
/// prefix itself, so stamping the full name would double it.
#[cfg(any(target_arch = "wasm32", test))]
fn s3_apply_annotations(
    app: &str,
    bucket_name: &str,
    region: &str,
    role_name: &str,
) -> std::collections::HashMap<String, String> {
    [
        ("s3.deckwatch.io/enabled", "true"),
        ("s3.deckwatch.io/bucket-name", bucket_name),
        ("s3.deckwatch.io/region", region),
        ("aws.deckwatch.io/app-name", app),
        ("aws.deckwatch.io/role-name", role_name),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// Database user the workload connects as. With IAM auth this is the app name
/// (the user granted `rds_iam`); otherwise the RDS master user.
fn rds_db_user(iam_auth: bool, app: &str) -> String {
    if iam_auth {
        app.to_string()
    } else {
        "dbadmin".to_string()
    }
}

/// Deployment annotations `provision()` stamps so `apply()` activates on
/// reconcile and resolves the *same* instance, IAM role, and ServiceAccount.
///
/// Without the identifier, `apply()` would fall back to
/// `<namespace>-<deployment>-db` and create a second instance; without the
/// role and app names it would create a second role and repoint the SA.
#[cfg(any(target_arch = "wasm32", test))]
fn rds_apply_annotations(
    app: &str,
    identifier: &str,
    engine: &str,
    instance_class: &str,
    db_name: &str,
    iam_auth: bool,
    role_name: &str,
) -> std::collections::HashMap<String, String> {
    [
        ("rds.deckwatch.io/enabled", "true"),
        ("rds.deckwatch.io/identifier", identifier),
        ("rds.deckwatch.io/engine", engine),
        ("rds.deckwatch.io/instance-class", instance_class),
        ("rds.deckwatch.io/db-name", db_name),
        (
            "rds.deckwatch.io/iam-auth",
            if iam_auth { "true" } else { "false" },
        ),
        ("aws.deckwatch.io/app-name", app),
        ("aws.deckwatch.io/role-name", role_name),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

// ── IAM database user bootstrap ───────────────────────────────────────────────
//
// With IAM auth the workload connects as a Postgres user that must exist and be
// granted `rds_iam`. RDS only creates the master user, and a WASM plugin cannot
// open a Postgres connection, so provision() emits a one-shot Job that does it.
//
// The Job runs under its own ServiceAccount whose IRSA role can read only this
// instance's master secret. An init container fetches the secret into a
// memory-backed emptyDir; the psql container reads it, runs idempotent SQL, and
// deletes it. The password never enters plugin state, a Kubernetes Secret, or
// the workload's role.

#[cfg(target_arch = "wasm32")]
const DEFAULT_BOOTSTRAP_AWSCLI_IMAGE: &str = "amazon/aws-cli:2.42.2";
#[cfg(target_arch = "wasm32")]
const DEFAULT_BOOTSTRAP_PSQL_IMAGE: &str = "postgres:19-alpine";

#[cfg(any(target_arch = "wasm32", test))]
fn bootstrap_name(app: &str) -> String {
    format!("{app}-db-bootstrap")
}

#[cfg(target_arch = "wasm32")]
fn bootstrap_role_name(namespace: &str, app: &str) -> String {
    format!("{namespace}-{app}-rds-bootstrap")
}

/// Idempotent SQL creating `db_user` for IAM auth with full use of `db_name`.
///
/// Both names are interpolated as quoted identifiers, so they are validated
/// against the character sets Kubernetes app names and RDS DB names allow.
#[cfg(any(target_arch = "wasm32", test))]
fn bootstrap_sql(db_user: &str, db_name: &str) -> Result<String, String> {
    let user_ok = !db_user.is_empty()
        && db_user.len() <= 63
        && db_user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !user_ok {
        return Err(format!("unsupported database user name {db_user:?}"));
    }
    let name_ok = db_name.len() <= 63
        && db_name.starts_with(|c: char| c.is_ascii_alphabetic())
        && db_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !name_ok {
        return Err(format!("unsupported database name {db_name:?}"));
    }
    Ok(format!(
        r#"DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{db_user}') THEN
    CREATE ROLE "{db_user}" WITH LOGIN;
  END IF;
END
$$;
GRANT rds_iam TO "{db_user}";
GRANT CONNECT, CREATE, TEMPORARY ON DATABASE "{db_name}" TO "{db_user}";
GRANT USAGE, CREATE ON SCHEMA public TO "{db_user}";
"#
    ))
}

/// Inputs for [`db_bootstrap_manifests`].
#[cfg(any(target_arch = "wasm32", test))]
struct BootstrapSpec<'a> {
    namespace: &'a str,
    app: &'a str,
    role_arn: &'a str,
    master_secret_arn: &'a str,
    region: &'a str,
    host: &'a str,
    port: &'a str,
    db_name: &'a str,
    sql: &'a str,
    awscli_image: &'a str,
    psql_image: &'a str,
}

/// Escape a string for a container `command`/`args`/`env` value. Kubernetes
/// expands `$(VAR)` there and turns `$$` into `$`, which would otherwise mangle
/// shell variables and Postgres `$$` dollar quotes.
#[cfg(any(target_arch = "wasm32", test))]
fn k8s_literal(s: &str) -> String {
    s.replace('$', "$$")
}

/// FNV-1a over `s`, as 8 hex chars. Used to give each distinct Job spec its
/// own name; pod templates are immutable, so a changed spec cannot be applied
/// over an existing Job of the same name.
#[cfg(any(target_arch = "wasm32", test))]
fn short_hash(s: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:08x}", h as u32)
}

/// Job name: `<app>-db-bootstrap-<hash>`, kept within the 63-char limit.
#[cfg(any(target_arch = "wasm32", test))]
fn bootstrap_job_name(app: &str, template: &serde_json::Value) -> String {
    let mut prefix = bootstrap_name(app);
    prefix.truncate(54);
    let prefix = prefix.trim_end_matches('-');
    format!("{prefix}-{}", short_hash(&template.to_string()))
}

/// ServiceAccount + Job that create the IAM-auth database user.
///
/// The Job name carries a hash of its pod template, so re-applying an
/// unchanged spec on every provision/refresh is a no-op while it exists, and a
/// changed spec (e.g. new image) creates a new Job instead of failing on the
/// immutable template. Once the TTL removes a Job, the next refresh re-runs
/// the (idempotent) SQL.
#[cfg(any(target_arch = "wasm32", test))]
fn db_bootstrap_manifests(spec: &BootstrapSpec) -> Vec<serde_json::Value> {
    let name = bootstrap_name(spec.app);
    let labels = json!({
        "app.kubernetes.io/managed-by": "deckwatch",
        "app.kubernetes.io/component": "db-bootstrap",
        "app.kubernetes.io/part-of": spec.app,
        "plugin": "deckwatch-plugin-aws",
    });
    let no_escalation = json!({ "allowPrivilegeEscalation": false });

    // Extract username/password from the secret JSON with busybox sed (no jq in
    // the image), then undo JSON backslash escapes in the password.
    let psql_script = r#"set -eu
PGUSER=$(sed -nE 's/.*"username" *: *"([^"]*)".*/\1/p' /work/master.json)
PGPASSWORD=$(sed -nE 's/.*"password" *: *"(([^"\\]|\\.)*)".*/\1/p' /work/master.json | sed -E 's/\\(.)/\1/g')
rm -f /work/master.json
export PGUSER PGPASSWORD
printf '%s\n' "$BOOTSTRAP_SQL" | psql -v ON_ERROR_STOP=1 -f -
echo "database user bootstrap complete""#;

    let sa = json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": name,
            "namespace": spec.namespace,
            "annotations": { "eks.amazonaws.com/role-arn": spec.role_arn },
            "labels": labels,
        },
    });

    let template = json!({
                "metadata": { "labels": labels },
                "spec": {
                    "serviceAccountName": name,
                    "restartPolicy": "Never",
                    "volumes": [{
                        "name": "work",
                        "emptyDir": { "medium": "Memory", "sizeLimit": "1Mi" },
                    }],
                    "initContainers": [{
                        "name": "fetch-master-secret",
                        "image": spec.awscli_image,
                        "command": [
                            "/bin/sh", "-c",
                            k8s_literal("aws secretsmanager get-secret-value --secret-id \"$MASTER_SECRET_ARN\" --query SecretString --output text > /work/master.json"),
                        ],
                        "env": [
                            { "name": "MASTER_SECRET_ARN", "value": k8s_literal(spec.master_secret_arn) },
                            { "name": "AWS_REGION", "value": k8s_literal(spec.region) },
                        ],
                        "volumeMounts": [{ "name": "work", "mountPath": "/work" }],
                        "securityContext": no_escalation,
                    }],
                    "containers": [{
                        "name": "create-db-user",
                        "image": spec.psql_image,
                        "command": ["/bin/sh", "-c", k8s_literal(psql_script)],
                        "env": [
                            { "name": "PGHOST", "value": k8s_literal(spec.host) },
                            { "name": "PGPORT", "value": k8s_literal(spec.port) },
                            { "name": "PGDATABASE", "value": k8s_literal(spec.db_name) },
                            { "name": "PGSSLMODE", "value": "require" },
                            { "name": "BOOTSTRAP_SQL", "value": k8s_literal(spec.sql) },
                        ],
                        "volumeMounts": [{ "name": "work", "mountPath": "/work" }],
                        "securityContext": no_escalation,
                    }],
                },
    });

    let job = json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": bootstrap_job_name(spec.app, &template),
            "namespace": spec.namespace,
            "labels": labels,
        },
        "spec": {
            "backoffLimit": 6,
            "activeDeadlineSeconds": 900,
            "ttlSecondsAfterFinished": 86400,
            "template": template,
        },
    });

    vec![sa, job]
}

/// Create the bootstrap IAM role (read-only access to this instance's master
/// secret) and return the ServiceAccount + Job manifests.
#[cfg(target_arch = "wasm32")]
#[allow(clippy::too_many_arguments)]
fn db_user_bootstrap(
    namespace: &str,
    app: &str,
    engine: &str,
    instance: &rds::RdsInstance,
    port: &str,
    db_name: &str,
    db_user: &str,
    creds: &AwsCredentials,
) -> Result<Vec<serde_json::Value>, String> {
    if engine != "postgres" {
        return Err(format!(
            "automatic user creation supports postgres only, not {engine}"
        ));
    }
    if instance.master_secret_arn.is_empty() {
        return Err("instance has no RDS-managed master secret".into());
    }
    let sql = bootstrap_sql(db_user, db_name)?;

    let role_name = bootstrap_role_name(namespace, app);
    let (tags, _) = configured_resource_tags(app, namespace);
    let role_arn = iam::ensure_role(&role_name, namespace, &bootstrap_name(app), &tags, creds)
        .map_err(|e| format!("bootstrap IAM role {role_name}: {e}"))?;
    iam::attach_secretsmanager_policy(
        &role_name,
        std::slice::from_ref(&instance.master_secret_arn),
        &[],
        creds,
    )
    .map_err(|e| format!("grant {role_name} read on master secret: {e}"))?;

    let cfg_or = |key: &str, default: &str| {
        config::get(key)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default.to_string())
    };
    let awscli_image = cfg_or("DB_BOOTSTRAP_AWSCLI_IMAGE", DEFAULT_BOOTSTRAP_AWSCLI_IMAGE);
    let psql_image = cfg_or("DB_BOOTSTRAP_PSQL_IMAGE", DEFAULT_BOOTSTRAP_PSQL_IMAGE);

    Ok(db_bootstrap_manifests(&BootstrapSpec {
        namespace,
        app,
        role_arn: &role_arn,
        master_secret_arn: &instance.master_secret_arn,
        region: &creds.region,
        host: &instance.endpoint,
        port,
        db_name,
        sql: &sql,
        awscli_image: &awscli_image,
        psql_image: &psql_image,
    }))
}

fn engine_port(engine: &str) -> u16 {
    match engine {
        "mysql" | "mariadb" | "aurora-mysql" => 3306,
        _ => 5432,
    }
}

// ── Config parsing ────────────────────────────────────────────────────────────

/// Derive the logical application name shared across all deployments of an app.
///
/// Resolution order:
/// 1. `aws.deckwatch.io/app-name` annotation — operator-supplied explicit override.
/// 2. `app.kubernetes.io/name` pod template label — standard Kubernetes label.
/// 3. `app` pod template label — common Helm/ArgoCD shorthand.
/// 4. `deployment_name` — fallback gives one IAM role per deployment.
///
/// Using a consistent app-name across multiple deployments lets them share a
/// single IAM role and ServiceAccount rather than provisioning one each.
fn derive_app_name(ctx: &PluginContext) -> &str {
    if let Some(v) = ctx
        .annotations
        .get("aws.deckwatch.io/app-name")
        .map(String::as_str)
    {
        if !v.is_empty() {
            return v;
        }
    }
    if let Some(v) = ctx.labels.get("app.kubernetes.io/name").map(String::as_str) {
        if !v.is_empty() {
            return v;
        }
    }
    if let Some(v) = ctx.labels.get("app").map(String::as_str) {
        if !v.is_empty() {
            return v;
        }
    }
    ctx.deployment_name.as_str()
}

impl AwsConfig {
    /// [`from_context`](Self::from_context) with `RESOURCE_NAME_PREFIX` applied
    /// to SQS queue and Secrets Manager secret names.
    pub fn from_context_with_prefix(ctx: &PluginContext, resource_prefix: &str) -> Self {
        let mut cfg = Self::from_context(ctx);
        if let Some(ref mut sqs) = cfg.sqs {
            sqs.queue_name = prefixed_name(resource_prefix, &sqs.queue_name);
        }
        if let Some(ref mut sm) = cfg.secretsmanager {
            sm.secret_name = prefixed_name(resource_prefix, &sm.secret_name);
        }
        cfg
    }

    pub fn from_context(ctx: &PluginContext) -> Self {
        let rds_enabled = ann_bool(ctx, "rds.deckwatch.io/enabled", false);
        let s3_enabled = ann_bool(ctx, "s3.deckwatch.io/enabled", false);
        let sqs_enabled = ann_bool(ctx, "sqs.deckwatch.io/enabled", false);
        let ecr_enabled = ann_bool(ctx, "ecr.deckwatch.io/enabled", false);
        let sm_arns_raw = ann_str(ctx, "secretsmanager.deckwatch.io/secret-arns");
        let sm_owned_raw = ann_str(ctx, "secretsmanager.deckwatch.io/owned-secret-arns");
        let sm_create = ann_bool(ctx, "secretsmanager.deckwatch.io/enabled", false);
        let sm_enabled = sm_create || !sm_arns_raw.is_empty() || !sm_owned_raw.is_empty();
        let split_arns = |raw: &str| -> Vec<String> {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };

        let aws_enabled = ann_bool(ctx, "aws.deckwatch.io/enabled", false)
            || rds_enabled
            || s3_enabled
            || sqs_enabled
            || ecr_enabled
            || sm_enabled;

        // Logical application name — shared across all deployments of the same app
        // so they all receive the same IAM role and ServiceAccount.
        let app_name = derive_app_name(ctx).to_string();

        let role_name = {
            let raw = ann_str(ctx, "aws.deckwatch.io/role-name");
            if raw.is_empty() {
                default_role_name(&ctx.namespace, &app_name)
            } else {
                raw
            }
        };

        let rds = if rds_enabled {
            Some(RdsConfig {
                identifier: {
                    let raw = ann_str(ctx, "rds.deckwatch.io/identifier");
                    if raw.is_empty() {
                        default_rds_identifier(&ctx.namespace, &ctx.deployment_name)
                    } else {
                        raw
                    }
                },
                engine: {
                    let raw = ann_str(ctx, "rds.deckwatch.io/engine");
                    if raw.is_empty() {
                        "postgres".to_string()
                    } else {
                        raw
                    }
                },
                instance_class: {
                    let raw = ann_str(ctx, "rds.deckwatch.io/instance-class");
                    if raw.is_empty() {
                        "db.t3.micro".to_string()
                    } else {
                        raw
                    }
                },
                allocated_storage: {
                    let raw = ann_str(ctx, "rds.deckwatch.io/allocated-storage");
                    if raw.is_empty() {
                        "20".to_string()
                    } else {
                        raw
                    }
                },
                db_name: {
                    let raw = ann_str(ctx, "rds.deckwatch.io/db-name");
                    if raw.is_empty() {
                        "app".to_string()
                    } else {
                        raw
                    }
                },
                multi_az: ann_bool(ctx, "rds.deckwatch.io/multi-az", false),
                subnet_group: {
                    let ann_val = ann_str(ctx, "rds.deckwatch.io/subnet-group");
                    if !ann_val.is_empty() {
                        Some(ann_val)
                    } else {
                        #[cfg(target_arch = "wasm32")]
                        {
                            config::get("RDS_DEFAULT_SUBNET_GROUP")
                                .ok()
                                .flatten()
                                .filter(|s| !s.is_empty())
                        }
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            None
                        }
                    }
                },
                security_groups: {
                    let ann_val = ann_str(ctx, "rds.deckwatch.io/security-groups");
                    let raw = if !ann_val.is_empty() {
                        ann_val
                    } else {
                        #[cfg(target_arch = "wasm32")]
                        {
                            config::get("RDS_DEFAULT_SECURITY_GROUPS")
                                .ok()
                                .flatten()
                                .unwrap_or_default()
                        }
                        #[cfg(not(target_arch = "wasm32"))]
                        {
                            String::new()
                        }
                    };
                    if raw.is_empty() {
                        vec![]
                    } else {
                        raw.split(',').map(|s| s.trim().to_string()).collect()
                    }
                },
                iam_auth: {
                    let ann_val = ann(ctx, "rds.deckwatch.io/iam-auth");
                    match ann_val {
                        Some("true") | Some("yes") | Some("1") => true,
                        Some("false") | Some("no") | Some("0") => false,
                        _ => {
                            #[cfg(target_arch = "wasm32")]
                            {
                                config::get("RDS_DEFAULT_IAM_AUTH")
                                    .ok()
                                    .flatten()
                                    .map(|v| {
                                        matches!(v.to_lowercase().as_str(), "true" | "yes" | "1")
                                    })
                                    .unwrap_or(true)
                            }
                            #[cfg(not(target_arch = "wasm32"))]
                            {
                                false
                            }
                        }
                    }
                },
                snapshot_schedule: {
                    let raw = ann_str(ctx, "rds.deckwatch.io/snapshot-schedule");
                    if raw.is_empty() {
                        None
                    } else {
                        Some(raw)
                    }
                },
                snapshot_retention: ann_str(ctx, "rds.deckwatch.io/snapshot-retention")
                    .parse::<i64>()
                    .unwrap_or(7),
                backup_role_arn: ann_str(ctx, "rds.deckwatch.io/backup-role-arn"),
            })
        } else {
            None
        };

        let s3 = if s3_enabled {
            Some(S3Config {
                bucket_name: ann_str(ctx, "s3.deckwatch.io/bucket-name"),
                region: {
                    let raw = ann_str(ctx, "s3.deckwatch.io/region");
                    if raw.is_empty() {
                        "us-east-1".to_string()
                    } else {
                        raw
                    }
                },
                versioning: ann_bool(ctx, "s3.deckwatch.io/versioning", false),
                public_access_block: ann_bool(ctx, "s3.deckwatch.io/public-access-block", true),
                lifecycle_days: ann_str(ctx, "s3.deckwatch.io/lifecycle-days")
                    .parse::<u32>()
                    .ok()
                    .filter(|&d| d > 0),
            })
        } else {
            None
        };

        let sqs = if sqs_enabled {
            Some(SqsConfig {
                queue_name: {
                    let raw = ann_str(ctx, "sqs.deckwatch.io/queue-name");
                    if raw.is_empty() {
                        default_sqs_queue_name(&ctx.namespace, &ctx.deployment_name)
                    } else {
                        raw
                    }
                },
                fifo: ann_bool(ctx, "sqs.deckwatch.io/fifo", false),
                visibility_timeout: ann_str(ctx, "sqs.deckwatch.io/visibility-timeout")
                    .parse::<u32>()
                    .unwrap_or(30),
                retention_days: ann_str(ctx, "sqs.deckwatch.io/retention-days")
                    .parse::<u32>()
                    .unwrap_or(4),
            })
        } else {
            None
        };

        let secretsmanager = if sm_enabled {
            Some(SecretsMgrConfig {
                secret_arns: split_arns(&sm_arns_raw),
                owned_arns: split_arns(&sm_owned_raw),
                create_secret: sm_create,
                secret_name: {
                    let raw = ann_str(ctx, "secretsmanager.deckwatch.io/secret-name");
                    if raw.is_empty() {
                        default_secret_name(&ctx.namespace, &ctx.deployment_name)
                    } else {
                        raw
                    }
                },
            })
        } else {
            None
        };

        AwsConfig {
            enabled: aws_enabled,
            app_name,
            role_name,
            rds,
            s3,
            sqs,
            ecr_enabled,
            secretsmanager,
        }
    }
}

// ── ServiceAccount YAML ───────────────────────────────────────────────────────

/// Build a Kubernetes `ServiceAccount` manifest with an IRSA role annotation.
///
/// Used by `provision()`, which has no structured `WantsServiceAccount` path.
/// Only emitted once the IAM role is confirmed to exist.
#[cfg(target_arch = "wasm32")]
fn service_account_yaml(sa_name: &str, role_arn: &str, namespace: &str) -> serde_json::Value {
    json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": sa_name,
            "namespace": namespace,
            "annotations": {
                "eks.amazonaws.com/role-arn": role_arn,
            },
            "labels": {
                "managed-by": "deckwatch",
                "plugin": "deckwatch-plugin-aws",
            },
        },
    })
}

// ── apply_inner (pure — no AWS API calls) ─────────────────────────────────────

/// Build a [`PluginResult`] purely from context annotations, without making any
/// AWS API calls.
///
/// This is the testable core of the plugin. The WASM [`apply`] entry point calls
/// this for the static portions, then augments the result with live data from
/// the AWS API.
///
/// `bucket_prefix` mirrors the `BUCKET_PREFIX` extism config key. Pass `""` in
/// tests that do not exercise prefix behaviour.
pub fn apply_inner(ctx: &PluginContext, bucket_prefix: &str) -> PluginResult {
    apply_inner_with_prefixes(ctx, bucket_prefix, "")
}

/// [`apply_inner`] with `RESOURCE_NAME_PREFIX` applied to queue and secret names.
pub fn apply_inner_with_prefixes(
    ctx: &PluginContext,
    bucket_prefix: &str,
    resource_prefix: &str,
) -> PluginResult {
    let cfg = AwsConfig::from_context_with_prefix(ctx, resource_prefix);
    if !cfg.enabled {
        return PluginResult::default();
    }

    let mut result = PluginResult::default();

    // NOTE: wants_service_account is intentionally NOT set here. apply_inner is
    // the fallback used when ensure_role() fails. Requesting the SA in the
    // fallback binds the pod to an SA with no IRSA role, so every AWS call from
    // the workload fails. apply_with_aws requests the SA only after the IAM
    // role is confirmed to exist.

    // ── RDS env vars ──────────────────────────────────────────────────────────
    if let Some(ref rds) = cfg.rds {
        let port = engine_port(&rds.engine);
        result
            .env_vars
            .push(EnvVarSpec::value("DB_ENGINE", &rds.engine));
        result
            .env_vars
            .push(EnvVarSpec::value("DB_PORT", port.to_string()));
        result
            .env_vars
            .push(EnvVarSpec::value("POSTGRES_PORT", port.to_string()));
        result
            .env_vars
            .push(EnvVarSpec::value("DB_NAME", &rds.db_name));
        result
            .env_vars
            .push(EnvVarSpec::value("POSTGRES_DB", &rds.db_name));
        result.env_vars.push(EnvVarSpec::value(
            "POSTGRES_USER",
            rds_db_user(rds.iam_auth, &cfg.app_name),
        ));
        if rds.iam_auth {
            result
                .env_vars
                .push(EnvVarSpec::value("DB_IAM_AUTH", "true"));
        }
    }

    // ── S3 env vars ───────────────────────────────────────────────────────────
    // Without AWS calls there's no existence check, so RESOURCE_NAME_PREFIX is
    // deliberately not applied here: provision() stamps the bucket it resolved
    // to in `s3.deckwatch.io/bucket-name`, and prefixing that again would point
    // the workload at a bucket the plugin decided not to use — the empty,
    // double-prefixed bucket of #62. BUCKET_PREFIX still applies, because
    // provision() stamps the bare name while it's set. apply_with_aws replaces
    // this with the name it resolved against AWS.
    if let Some(ref s3) = cfg.s3 {
        let (full_bucket, _) = s3_bucket_names(&s3.bucket_name, bucket_prefix, "");
        result
            .env_vars
            .push(EnvVarSpec::value("S3_BUCKET", &full_bucket));
        result
            .env_vars
            .push(EnvVarSpec::value("S3_REGION", &s3.region));
        result
            .env_vars
            .push(EnvVarSpec::value("AWS_REGION", &s3.region));
    }

    // ── SQS (queue name known statically) ─────────────────────────────────────
    if let Some(ref sqs) = cfg.sqs {
        let name = if sqs.fifo && !sqs.queue_name.ends_with(".fifo") {
            format!("{}.fifo", sqs.queue_name)
        } else {
            sqs.queue_name.clone()
        };
        result.env_vars.push(EnvVarSpec::value("QUEUE_NAME", &name));
    }

    // ── Secrets Manager (secret name known statically when creating) ───────────
    if let Some(ref sm) = cfg.secretsmanager {
        if sm.create_secret {
            result
                .env_vars
                .push(EnvVarSpec::value("SM_SECRET_NAME", &sm.secret_name));
        }
    }

    // ── Plugin outputs ────────────────────────────────────────────────────────
    // role_arn and service_account_name are set by apply_with_aws after the
    // IAM role is confirmed to exist. Placeholder empty values here allow
    // downstream plugins to detect that this plugin ran.
    result.outputs.insert("role_arn".into(), String::new());
    result
        .outputs
        .insert("service_account_name".into(), String::new());

    result
}

// ── WASM-only: apply_with_aws ─────────────────────────────────────────────────

/// Full apply: create/verify IAM role, provision RDS/S3, configure AWS Backup,
/// then return the augmented result.
#[cfg(target_arch = "wasm32")]
fn apply_with_aws(
    ctx: &PluginContext,
    creds: &AwsCredentials,
    bucket_prefix: &str,
    resource_prefix: &str,
) -> PluginResult {
    let cfg = AwsConfig::from_context_with_prefix(ctx, resource_prefix);
    if !cfg.enabled {
        return PluginResult::default();
    }
    // The names as written in the annotations, before RESOURCE_NAME_PREFIX: an
    // existing queue or secret with one of these names keeps it.
    let unprefixed = AwsConfig::from_context(ctx);

    let (tags, tag_error) = configured_resource_tags(&cfg.app_name, &ctx.namespace);
    if let Some(e) = tag_error {
        log!(
            LogLevel::Warn,
            "deckwatch-plugin-aws: {e}; applying only the managed tags"
        );
    }

    let sa = workload_sa_name(&cfg.app_name);

    // ── 1. Ensure IAM role (OIDC-scoped trust policy) ─────────────────────────
    let role_arn = match iam::ensure_role(&cfg.role_name, &ctx.namespace, &sa, &tags, creds) {
        Ok(arn) => arn,
        Err(e) => {
            log!(
                LogLevel::Error,
                "deckwatch-plugin-aws: ensure_role failed: {e}"
            );
            // Fall back to static result so the deployment isn't blocked.
            return apply_inner_with_prefixes(ctx, bucket_prefix, resource_prefix);
        }
    };

    // ── 2. RDS ────────────────────────────────────────────────────────────────
    let rds_endpoint = if let Some(ref rds_cfg) = cfg.rds {
        match rds::ensure_instance(rds_cfg, &tags, creds) {
            Ok(instance) => {
                for warning in &instance.warnings {
                    log!(LogLevel::Warn, "deckwatch-plugin-aws: {warning}");
                }
                // rds-db:connect is scoped to the DbiResourceId, which is only
                // known once the instance exists; the next reconcile attaches it.
                if rds_cfg.iam_auth && !instance.resource_id.is_empty() {
                    let db_user = rds_db_user(true, &cfg.app_name);
                    if let Err(e) = iam::attach_rds_policy(
                        &cfg.role_name,
                        &instance.resource_id,
                        &db_user,
                        &creds.region,
                        creds,
                    ) {
                        log!(
                            LogLevel::Warn,
                            "deckwatch-plugin-aws: attach_rds_policy: {e}"
                        );
                    }
                }
                if let Some(ref schedule) = rds_cfg.snapshot_schedule {
                    if let Err(e) = backup::configure_backup(
                        &rds_cfg.identifier,
                        &creds.region,
                        schedule,
                        rds_cfg.snapshot_retention,
                        &rds_cfg.backup_role_arn,
                        &tags,
                        creds,
                    ) {
                        log!(
                            LogLevel::Warn,
                            "deckwatch-plugin-aws: configure_backup: {e}"
                        );
                    }
                }
                instance.endpoint
            }
            Err(e) => {
                log!(
                    LogLevel::Error,
                    "deckwatch-plugin-aws: ensure_instance: {e}"
                );
                String::new()
            }
        }
    } else {
        String::new()
    };

    // ── 3. S3 ─────────────────────────────────────────────────────────────────
    let s3_bucket = if let Some(ref s3_cfg) = cfg.s3 {
        let (candidate, legacy) =
            s3_bucket_names(&s3_cfg.bucket_name, bucket_prefix, resource_prefix);
        let resolved_bucket = resolve_resource_name(&candidate, &legacy, |b| {
            s3::bucket_exists(b, &s3_cfg.region, creds)
        });
        log_name_warning(&resolved_bucket);
        let full_bucket = resolved_bucket.name;
        match s3::ensure_bucket(s3_cfg, &full_bucket, &tags, creds) {
            Ok(()) => {
                if let Err(e) =
                    iam::attach_s3_policy(&cfg.role_name, &full_bucket, &s3_cfg.region, creds)
                {
                    log!(
                        LogLevel::Warn,
                        "deckwatch-plugin-aws: attach_s3_policy: {e}"
                    );
                }
            }
            Err(e) => {
                log!(LogLevel::Error, "deckwatch-plugin-aws: ensure_bucket: {e}");
            }
        }
        full_bucket
    } else {
        String::new()
    };

    // ── 4. SQS ────────────────────────────────────────────────────────────────
    let mut queue_name = String::new();
    let queue_url = if let Some(ref sqs_cfg) = cfg.sqs {
        let legacy = unprefixed
            .sqs
            .as_ref()
            .map(|s| s.queue_name.clone())
            .unwrap_or_default();
        let resolved = resolve_resource_name(&sqs_cfg.queue_name, &legacy, |q| {
            sqs::queue_exists(q, sqs_cfg.fifo, creds)
        });
        log_name_warning(&resolved);
        let resolved_cfg = SqsConfig {
            queue_name: resolved.name,
            fifo: sqs_cfg.fifo,
            visibility_timeout: sqs_cfg.visibility_timeout,
            retention_days: sqs_cfg.retention_days,
        };
        queue_name = canonical_queue_name(&resolved_cfg.queue_name, resolved_cfg.fifo);
        match sqs::ensure_queue(&resolved_cfg, &tags, creds) {
            Ok(info) => {
                if let Err(e) = iam::attach_sqs_policy(&cfg.role_name, &info.queue_arn, creds) {
                    log!(
                        LogLevel::Warn,
                        "deckwatch-plugin-aws: attach_sqs_policy: {e}"
                    );
                }
                info.queue_url
            }
            Err(e) => {
                log!(LogLevel::Error, "deckwatch-plugin-aws: ensure_queue: {e}");
                String::new()
            }
        }
    } else {
        String::new()
    };

    // ── 5. ECR ────────────────────────────────────────────────────────────────
    if cfg.ecr_enabled {
        if let Err(e) = iam::attach_ecr_policy(&cfg.role_name, creds) {
            log!(
                LogLevel::Warn,
                "deckwatch-plugin-aws: attach_ecr_policy: {e}"
            );
        }
    }

    // ── 6. Secrets Manager ────────────────────────────────────────────────────
    let mut secret_name = String::new();
    let sm_secret_arn = if let Some(ref sm_cfg) = cfg.secretsmanager {
        // Read: referenced, owned and created secrets. Write: only secrets the
        // plugin created for this app, and only under RESOURCE_NAME_PREFIX.
        let mut all_arns = sm_cfg.secret_arns.clone();
        all_arns.extend(sm_cfg.owned_arns.iter().cloned());
        let mut owned = sm_cfg.owned_arns.clone();

        let created_arn = if sm_cfg.create_secret {
            let desc = format!(
                "Managed by deckwatch for {}/{}",
                ctx.namespace, ctx.deployment_name
            );
            let legacy = unprefixed
                .secretsmanager
                .as_ref()
                .map(|s| s.secret_name.clone())
                .unwrap_or_default();
            let resolved_secret = resolve_resource_name(&sm_cfg.secret_name, &legacy, |s| {
                secretsmanager::secret_exists(s, creds)
            });
            log_name_warning(&resolved_secret);
            secret_name = resolved_secret.name;
            match secretsmanager::ensure_secret(&secret_name, &desc, &tags, creds) {
                Ok(arn) => {
                    all_arns.push(arn.clone());
                    owned.push(arn.clone());
                    arn
                }
                Err(e) => {
                    log!(LogLevel::Error, "deckwatch-plugin-aws: ensure_secret: {e}");
                    String::new()
                }
            }
        } else {
            String::new()
        };

        if !all_arns.is_empty() {
            let writable = writable_secret_arns(&owned, resource_prefix);
            if let Err(e) =
                iam::attach_secretsmanager_policy(&cfg.role_name, &all_arns, &writable, creds)
            {
                log!(
                    LogLevel::Warn,
                    "deckwatch-plugin-aws: attach_secretsmanager_policy: {e}"
                );
            }
        }

        created_arn
    } else {
        String::new()
    };

    // ── 7. Build result ───────────────────────────────────────────────────────
    let mut result = apply_inner_with_prefixes(ctx, bucket_prefix, resource_prefix);
    // apply_inner derives names without AWS calls; use the resolved ones, so an
    // existing bucket, queue or secret kept under its old name is what the
    // workload sees. Replaced in place to keep the env var order stable.
    if !s3_bucket.is_empty() {
        set_env(&mut result, "S3_BUCKET", &s3_bucket);
    }
    if !queue_name.is_empty() {
        set_env(&mut result, "QUEUE_NAME", &queue_name);
    }
    if !secret_name.is_empty() {
        set_env(&mut result, "SM_SECRET_NAME", &secret_name);
    }

    // The IAM role is confirmed to exist, so request the SA with its ARN.
    // Deckwatch will create-or-patch the SA with the IRSA annotation.
    result.wants_service_account = Some(WantsServiceAccount {
        name: sa.clone(),
        irsa_role_arn: role_arn.clone(),
    });

    result.outputs.insert("role_arn".into(), role_arn);
    result.outputs.insert("service_account_name".into(), sa);

    // RDS: emit DB_HOST when available; DB_STATUS signals provisioning state.
    if cfg.rds.is_some() {
        if rds_endpoint.is_empty() {
            result
                .env_vars
                .push(EnvVarSpec::value("DB_STATUS", "provisioning"));
            result
                .outputs
                .insert("db_status".into(), "provisioning".into());
        } else {
            result
                .env_vars
                .push(EnvVarSpec::value("DB_HOST", &rds_endpoint));
            result
                .env_vars
                .push(EnvVarSpec::value("POSTGRES_HOST", &rds_endpoint));
            result
                .env_vars
                .push(EnvVarSpec::value("DB_STATUS", "available"));
            result.outputs.insert("rds_endpoint".into(), rds_endpoint);
            result
                .outputs
                .insert("db_status".into(), "available".into());
        }
    }

    if !s3_bucket.is_empty() {
        result.outputs.insert("s3_bucket".into(), s3_bucket);
    }
    if !queue_url.is_empty() {
        result
            .env_vars
            .push(EnvVarSpec::value("QUEUE_URL", &queue_url));
        result.outputs.insert("queue_url".into(), queue_url);
    }
    if !sm_secret_arn.is_empty() {
        result
            .env_vars
            .push(EnvVarSpec::value("SM_SECRET_ARN", &sm_secret_arn));
        result.outputs.insert("sm_secret_arn".into(), sm_secret_arn);
    }

    result
}

/// Set an env var in a result, replacing an existing one in place. Reordering
/// env vars would change the pod template and roll the pods.
#[cfg(any(target_arch = "wasm32", test))]
fn set_env(result: &mut PluginResult, name: &str, value: &str) {
    match result.env_vars.iter_mut().find(|e| e.name == name) {
        Some(existing) => *existing = EnvVarSpec::value(name, value),
        None => result.env_vars.push(EnvVarSpec::value(name, value)),
    }
}

// ── WASM entry points ─────────────────────────────────────────────────────────

/// Return static plugin metadata. Called once by deckwatch at load time to build
/// the plugin dependency graph.
#[cfg(target_arch = "wasm32")]
#[plugin_fn]
pub fn metadata() -> FnResult<Json<PluginMetadata>> {
    Ok(Json(PluginMetadata {
        name: "aws".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        description: "Provisions AWS resources (IAM, RDS, S3, SQS, Secrets Manager) with a unified per-workload IAM role".into(),
        provides: vec![
            "aws:iam-role".into(),
            "aws:service-account".into(),
            "aws:rds-connection".into(),
            "aws:s3-bucket".into(),
            "aws:sqs-queue".into(),
            "aws:secret-access".into(),
            "aws:ecr-pull".into(),
        ],
        depends_on: vec![],
        optional_depends_on: vec![],
        config_schema: vec![
            ConfigField { key: "AWS_REGION".into(), label: "AWS Region".into(), description: "Region for provisioned resources.".into(), field_type: ConfigFieldType::String, default: Some("us-east-1".into()), required: true, options: vec![], env_source: Some("AWS_REGION".into()) },
            ConfigField { key: "OIDC_PROVIDER_ARN".into(), label: "OIDC Provider ARN".into(), description: "ARN of the EKS OIDC provider (arn:aws:iam::<account>:oidc-provider/<url>). Required for IRSA.".into(), field_type: ConfigFieldType::String, default: None, required: false, options: vec![], env_source: None },
            ConfigField { key: "AWS_ENDPOINT_URL".into(), label: "AWS Endpoint URL".into(), description: "Send every AWS API call to this http(s)://host[:port] instead of AWS (e.g. moto or LocalStack for testing). S3 switches to path-style addressing. Leave empty in production.".into(), field_type: ConfigFieldType::String, default: None, required: false, options: vec![], env_source: None },
            ConfigField { key: "IAM_ENDPOINT".into(), label: "IAM Endpoint".into(), description: "Override IAM hostname. Auto-detected (iam.us-gov.amazonaws.com for GovCloud).".into(), field_type: ConfigFieldType::String, default: None, required: false, options: vec![], env_source: None },
            ConfigField { key: "IAM_SIGNING_REGION".into(), label: "IAM Signing Region".into(), description: "Override Sig V4 region for IAM. Auto-detected from region.".into(), field_type: ConfigFieldType::String, default: None, required: false, options: vec![], env_source: None },
            ConfigField { key: "ROLE_PATH".into(), label: "IAM Role Path".into(), description: "Path prefix for created roles. Must start and end with /.".into(), field_type: ConfigFieldType::String, default: Some("/deckwatch-plugin/".into()), required: false, options: vec![], env_source: None },
            ConfigField { key: "BUCKET_PREFIX".into(), label: "S3 Bucket Prefix (deprecated)".into(), description: "Deprecated: use Resource Name Prefix. While set, it is still prepended to S3 bucket names instead of Resource Name Prefix. To migrate, set Resource Name Prefix to the same value, then clear this.".into(), field_type: ConfigFieldType::String, default: Some("".into()), required: false, options: vec![], env_source: None },
            ConfigField { key: "RESOURCE_NAME_PREFIX".into(), label: "Resource Name Prefix".into(), description: "Prepended to the names of new SQS queues, Secrets Manager secrets and S3 buckets (e.g. acme-dw-), so the plugin's IAM policy can be scoped to <prefix>*. Existing resources keep their names.".into(), field_type: ConfigFieldType::String, default: Some("".into()), required: false, options: vec![], env_source: None },
            ConfigField { key: "RESOURCE_TAGS".into(), label: "Resource Tags".into(), description: "Tags applied to every AWS resource the plugin manages (IAM roles, RDS, S3, SQS, secrets, backup plans): Key=Value pairs separated by commas, e.g. Team=platform,CostCenter=1234. The plugin also adds deckwatch.io/managed-by, deckwatch.io/application and deckwatch.io/namespace.".into(), field_type: ConfigFieldType::String, default: Some("".into()), required: false, options: vec![], env_source: None },
            ConfigField { key: "AWS_ACCESS_KEY_ID".into(), label: "Access Key ID".into(), description: "Static AWS access key. Leave blank when using IRSA.".into(), field_type: ConfigFieldType::Secret, default: None, required: false, options: vec![], env_source: Some("AWS_ACCESS_KEY_ID".into()) },
            ConfigField { key: "AWS_SECRET_ACCESS_KEY".into(), label: "Secret Access Key".into(), description: "Static AWS secret key. Leave blank when using IRSA.".into(), field_type: ConfigFieldType::Secret, default: None, required: false, options: vec![], env_source: Some("AWS_SECRET_ACCESS_KEY".into()) },
            ConfigField { key: "AWS_SESSION_TOKEN".into(), label: "Session Token".into(), description: "Temporary session token for assumed-role or SSO credentials. Leave blank when using IRSA.".into(), field_type: ConfigFieldType::Secret, default: None, required: false, options: vec![], env_source: Some("AWS_SESSION_TOKEN".into()) },
            ConfigField { key: "RDS_DEFAULT_SUBNET_GROUP".into(), label: "RDS Default Subnet Group".into(), description: "DB subnet group name for all provisioned RDS instances. Required to place instances in the correct VPC.".into(), field_type: ConfigFieldType::String, default: None, required: false, options: vec![], env_source: None },
            ConfigField { key: "RDS_DEFAULT_SECURITY_GROUPS".into(), label: "RDS Default Security Groups".into(), description: "Comma-separated VPC security group IDs applied to all provisioned RDS instances.".into(), field_type: ConfigFieldType::String, default: None, required: false, options: vec![], env_source: None },
            ConfigField { key: "RDS_DEFAULT_IAM_AUTH".into(), label: "RDS IAM Auth by Default".into(), description: "Enable IAM database authentication on all provisioned RDS instances. Default: true.".into(), field_type: ConfigFieldType::Bool, default: Some("true".into()), required: false, options: vec![], env_source: None },
            ConfigField { key: "RDS_BACKUP_RETENTION_DAYS".into(), label: "RDS Backup Retention (days)".into(), description: "Days of automated backups (point-in-time recovery) to keep for RDS instances, 1-35. Existing instances below this are raised on reconcile; never lowered. Default: 14.".into(), field_type: ConfigFieldType::String, default: Some("14".into()), required: false, options: vec![], env_source: None },
            ConfigField { key: "RDS_BACKUP_WINDOW".into(), label: "RDS Backup Window".into(), description: "Daily automated-backup window for new RDS instances, hh24:mi-hh24:mi in UTC (at least 30 minutes). Empty lets RDS choose.".into(), field_type: ConfigFieldType::String, default: None, required: false, options: vec![], env_source: None },
            ConfigField { key: "DB_BOOTSTRAP_AWSCLI_IMAGE".into(), label: "DB Bootstrap AWS CLI Image".into(), description: "Image for the init container that reads the RDS master secret when creating the IAM database user.".into(), field_type: ConfigFieldType::String, default: Some(DEFAULT_BOOTSTRAP_AWSCLI_IMAGE.into()), required: false, options: vec![], env_source: None },
            ConfigField { key: "DB_BOOTSTRAP_PSQL_IMAGE".into(), label: "DB Bootstrap psql Image".into(), description: "Image with psql used to create the IAM database user. Match or exceed the RDS engine major version.".into(), field_type: ConfigFieldType::String, default: Some(DEFAULT_BOOTSTRAP_PSQL_IMAGE.into()), required: false, options: vec![], env_source: None },
        ],
        resources: vec![rds_resource(), s3_resource(), sqs_resource(), secretsmanager_resource()],
        mcp_tuning_fields: vec![
            McpTuningField {
                key: "rds_naming_convention".into(),
                label: "RDS Instance Naming Convention".into(),
                description: "Convention for naming RDS instances created by this plugin. \
                              Used by the AI agent when suggesting identifiers.".into(),
                placeholder: "acme-{namespace}-{app}".into(),
                default: None,
            },
            McpTuningField {
                key: "s3_bucket_prefix_convention".into(),
                label: "S3 Bucket Naming Convention".into(),
                description: "Convention for naming S3 buckets created by this plugin. \
                              Prepended or combined with the application name.".into(),
                placeholder: "acme-{namespace}-{app}-".into(),
                default: None,
            },
            McpTuningField {
                key: "iam_role_path".into(),
                label: "IAM Role Path".into(),
                description: "Path prefix for IAM roles created by this plugin. \
                              Must start and end with /. Mirrors the ROLE_PATH config key.".into(),
                placeholder: "/deckwatch-plugin/".into(),
                default: Some("/deckwatch-plugin/".into()),
            },
            McpTuningField {
                key: "preferred_rds_instance_class".into(),
                label: "Preferred RDS Instance Class".into(),
                description: "Default RDS instance class to suggest when the operator does not \
                              specify one. e.g. db.t3.micro for dev, db.r6g.large for prod.".into(),
                placeholder: "db.t3.micro".into(),
                default: None,
            },
        ],
        // Everything else keeps the SDK default. That leaves
        // min_deckwatch_version unset (no constraint, and the field is
        // omitted from the JSON), so deckwatch sees the same metadata as before.
        ..Default::default()
    }))
}

// ── Resource declarations ─────────────────────────────────────────────────────
// No #[cfg(target_arch = "wasm32")] — these are pure struct constructors that
// must be testable on the host target to catch metadata() regressions.
// `pub` so the host compiler doesn't flag them as dead code (they're used by
// `metadata()` which is wasm32-only, and by host-side unit tests).

pub fn rds_resource() -> PluginResource {
    PluginResource {
        id: "rds".into(),
        label: "RDS Database".into(),
        icon: "mdi-database".into(),
        description: "Provision an Amazon RDS instance for this application.".into(),
        singleton: true,
        fields: vec![
            ConfigField {
                key: "identifier".into(),
                label: "DB Identifier".into(),
                description: "RDS instance identifier (default: {namespace}-{app_name}-db)".into(),
                field_type: ConfigFieldType::String,
                default: None,
                required: false,
                options: vec![],
                env_source: None,
            },
            ConfigField {
                key: "engine".into(),
                label: "Engine".into(),
                description: "Database engine: postgres or mysql".into(),
                field_type: ConfigFieldType::Select,
                default: Some("postgres".into()),
                required: false,
                options: vec!["postgres".into(), "mysql".into()],
                env_source: None,
            },
            ConfigField {
                key: "instance_class".into(),
                label: "Instance Class".into(),
                description: "RDS instance class".into(),
                field_type: ConfigFieldType::String,
                default: Some("db.t3.micro".into()),
                required: false,
                options: vec![],
                env_source: None,
            },
            ConfigField {
                key: "db_name".into(),
                label: "Database Name".into(),
                description: "Name for the initial database".into(),
                field_type: ConfigFieldType::String,
                default: Some("app".into()),
                required: false,
                options: vec![],
                env_source: None,
            },
            ConfigField {
                key: "iam_auth".into(),
                label: "IAM Authentication".into(),
                description: "Use IAM database authentication instead of a password. Provisions an IRSA role with rds-db:connect for the workload. Defaults to the RDS_DEFAULT_IAM_AUTH plugin setting.".into(),
                field_type: ConfigFieldType::Bool,
                default: None,
                required: false,
                options: vec![],
                env_source: None,
            },
        ],
        output_keys: vec![
            "DB_HOST".into(),
            "DB_PORT".into(),
            "DB_ENGINE".into(),
            "DB_NAME".into(),
            "DB_IAM_AUTH".into(),
            "POSTGRES_HOST".into(),
            "POSTGRES_PORT".into(),
            "POSTGRES_DB".into(),
            "POSTGRES_USER".into(),
        ],
    }
}

pub fn s3_resource() -> PluginResource {
    PluginResource {
        id: "s3".into(),
        label: "S3 Bucket".into(),
        icon: "mdi-bucket".into(),
        description: "Provision an Amazon S3 bucket for this application.".into(),
        singleton: true,
        fields: vec![
            ConfigField {
                key: "bucket_name".into(),
                label: "Bucket Name".into(),
                description: "S3 bucket name (a prefix will be applied automatically)".into(),
                field_type: ConfigFieldType::String,
                default: None,
                required: true,
                options: vec![],
                env_source: None,
            },
            ConfigField {
                key: "region".into(),
                label: "Region".into(),
                description: "AWS region for the bucket (defaults to credentials region)".into(),
                field_type: ConfigFieldType::String,
                default: None,
                required: false,
                options: vec![],
                env_source: None,
            },
        ],
        output_keys: vec!["S3_BUCKET".into(), "S3_REGION".into(), "AWS_REGION".into()],
    }
}

pub fn sqs_resource() -> PluginResource {
    PluginResource {
        id: "sqs".into(),
        label: "SQS Queue".into(),
        icon: "mdi-message-queue".into(),
        description: "Provision an Amazon SQS queue for this application.".into(),
        singleton: true,
        fields: vec![
            ConfigField {
                key: "queue_name".into(),
                label: "Queue Name".into(),
                description: "SQS queue name (default: {namespace}-{app_name}-queue)".into(),
                field_type: ConfigFieldType::String,
                default: None,
                required: false,
                options: vec![],
                env_source: None,
            },
            ConfigField {
                key: "fifo".into(),
                label: "FIFO Queue".into(),
                description: "Enable FIFO ordering and exactly-once processing".into(),
                field_type: ConfigFieldType::Bool,
                default: Some("false".into()),
                required: false,
                options: vec![],
                env_source: None,
            },
            ConfigField {
                key: "visibility_timeout".into(),
                label: "Visibility Timeout (s)".into(),
                description: "Seconds a received message is hidden from other consumers".into(),
                field_type: ConfigFieldType::String,
                default: Some("30".into()),
                required: false,
                options: vec![],
                env_source: None,
            },
            ConfigField {
                key: "retention_days".into(),
                label: "Retention (days)".into(),
                description: "Days to retain undelivered messages (max 14)".into(),
                field_type: ConfigFieldType::String,
                default: Some("4".into()),
                required: false,
                options: vec![],
                env_source: None,
            },
        ],
        output_keys: vec!["QUEUE_URL".into(), "QUEUE_NAME".into()],
    }
}

pub fn secretsmanager_resource() -> PluginResource {
    PluginResource {
        id: "secretsmanager".into(),
        label: "Secrets Manager".into(),
        icon: "mdi-key-variant".into(),
        description: "Create an empty AWS Secrets Manager secret for this application. Populate the value manually or via CI.".into(),
        singleton: true,
        fields: vec![ConfigField {
            key: "secret_name".into(),
            label: "Secret Name".into(),
            description: "Secret name or path (default: {namespace}/{app_name})".into(),
            field_type: ConfigFieldType::String,
            default: None,
            required: false,
            options: vec![],
            env_source: None,
        }],
        output_keys: vec!["SM_SECRET_ARN".into(), "SM_SECRET_NAME".into()],
    }
}

// ── WASM entry point: provision ───────────────────────────────────────────────

/// Bind a provisioned resource to the application's workload identity.
///
/// Ensures the app role `<ns>-<app>-rds` exists and trusts `<app>-aws-sa`,
/// runs `attach` to put the resource's inline policy on it, and emits the
/// ServiceAccount. Records `<state_prefix>_ROLE_ARN` and `<state_prefix>_SA_NAME`.
/// Failures become warnings: the resource itself still exists, and the next
/// reconcile (via the stamped annotations) retries the grant.
///
/// Returns the role name, for the caller's apply() annotations.
#[cfg(target_arch = "wasm32")]
fn bind_workload_identity(
    req: &ResourceProvisionRequest,
    creds: &AwsCredentials,
    result: &mut ResourceProvisionResult,
    state_prefix: &str,
    what: &str,
    tags: &[(String, String)],
    attach: impl FnOnce(&str) -> Result<(), String>,
) -> String {
    let role_name = rds_role_name(&req.namespace, &req.application_name);
    let sa_name = workload_sa_name(&req.application_name);
    match iam::ensure_role(&role_name, &req.namespace, &sa_name, tags, creds) {
        Ok(role_arn) => {
            if let Err(e) = attach(&role_name) {
                log!(
                    LogLevel::Warn,
                    "deckwatch-plugin-aws: attach access policy for {what}: {e}"
                );
                result.warnings.push(format!(
                    "attach access policy for {what} to {role_name}: {e}"
                ));
            }
            result
                .state
                .insert(format!("{state_prefix}_ROLE_ARN"), role_arn.clone());
            result
                .state
                .insert(format!("{state_prefix}_SA_NAME"), sa_name.clone());
            result.kubernetes_resources.push(service_account_yaml(
                &sa_name,
                &role_arn,
                &req.namespace,
            ));
        }
        Err(e) => {
            log!(
                LogLevel::Warn,
                "deckwatch-plugin-aws: ensure_role for {what}: {e}"
            );
            result.warnings.push(format!(
                "IAM role {role_name} not created; pods cannot access {what} until it exists: {e}"
            ));
        }
    }
    role_name
}

/// Provision a single infrastructure resource on behalf of an application.
///
/// Called by deckwatch when an operator submits the provisioning form for a
/// resource declared in [`metadata`]. The result's `state` map is persisted at
/// application level and injected as env vars into all deployments on the next
/// reconcile cycle.
#[cfg(target_arch = "wasm32")]
#[plugin_fn]
pub fn provision(
    Json(req): Json<ResourceProvisionRequest>,
) -> FnResult<Json<ResourceProvisionResult>> {
    let mut result = ResourceProvisionResult::default();

    let creds = match AwsCredentials::from_config() {
        Ok(c) => c,
        Err(e) => {
            result.errors.push(format!("credentials error: {e}"));
            return Ok(Json(result));
        }
    };

    let (tags, tag_error) = configured_resource_tags(&req.application_name, &req.namespace);
    if let Some(e) = tag_error {
        result
            .warnings
            .push(format!("{e}; applying only the managed tags"));
    }

    match req.resource_id.as_str() {
        "rds" => {
            let identifier = req
                .fields
                .get("identifier")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| default_rds_identifier(&req.namespace, &req.application_name));
            let engine = req
                .fields
                .get("engine")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "postgres".to_string());
            let instance_class = req
                .fields
                .get("instance_class")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "db.t3.micro".to_string());
            let db_name = req
                .fields
                .get("db_name")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "app".to_string());
            let subnet_group = config::get("RDS_DEFAULT_SUBNET_GROUP")
                .ok()
                .flatten()
                .filter(|s| !s.is_empty());
            let security_groups: Vec<String> = config::get("RDS_DEFAULT_SECURITY_GROUPS")
                .ok()
                .flatten()
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            // The iam_auth form field wins when set; otherwise fall back to the
            // RDS_DEFAULT_IAM_AUTH plugin setting (default true).
            let iam_auth = req
                .fields
                .get("iam_auth")
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| config::get("RDS_DEFAULT_IAM_AUTH").ok().flatten())
                .map(|v| matches!(v.to_lowercase().as_str(), "true" | "yes" | "1"))
                .unwrap_or(true);

            let cfg = RdsConfig {
                identifier: identifier.clone(),
                engine: engine.clone(),
                instance_class: instance_class.clone(),
                allocated_storage: "20".to_string(),
                db_name: db_name.clone(),
                multi_az: false,
                subnet_group,
                security_groups,
                iam_auth,
                snapshot_schedule: None,
                snapshot_retention: 7,
                backup_role_arn: String::new(),
            };

            let db_user = rds_db_user(iam_auth, &req.application_name);
            let role_name = rds_role_name(&req.namespace, &req.application_name);

            match rds::ensure_instance(&cfg, &tags, &creds) {
                Ok(instance) => {
                    result.warnings.extend(instance.warnings.iter().cloned());
                    let port = engine_port(&engine).to_string();
                    let endpoint = instance.endpoint.clone();
                    let resource_id = instance.resource_id.clone();
                    if endpoint.is_empty() {
                        result
                            .state
                            .insert("DB_STATUS".into(), "provisioning".into());
                    } else {
                        // Create a workload IAM role and ServiceAccount for IRSA so
                        // the application pod can generate RDS IAM auth tokens without
                        // storing any credentials.
                        if iam_auth && !resource_id.is_empty() {
                            let sa_name = workload_sa_name(&req.application_name);
                            match iam::ensure_role(
                                &role_name,
                                &req.namespace,
                                &sa_name,
                                &tags,
                                &creds,
                            ) {
                                Ok(role_arn) => {
                                    if let Err(e) = iam::attach_rds_policy(
                                        &role_name,
                                        &resource_id,
                                        &db_user,
                                        &creds.region,
                                        &creds,
                                    ) {
                                        log!(
                                            LogLevel::Warn,
                                            "deckwatch-plugin-aws: attach_rds_policy: {e}"
                                        );
                                        result.warnings.push(format!(
                                            "attach rds-db:connect policy to {role_name}: {e}"
                                        ));
                                    }
                                    result.state.insert("DB_ROLE_ARN".into(), role_arn.clone());
                                    result.kubernetes_resources.push(service_account_yaml(
                                        &sa_name,
                                        &role_arn,
                                        &req.namespace,
                                    ));
                                    result.state.insert("DB_SA_NAME".into(), sa_name);

                                    // Create the IAM-auth database user. Nothing else
                                    // does, and without it Postgres rejects the token.
                                    match db_user_bootstrap(
                                        &req.namespace,
                                        &req.application_name,
                                        &engine,
                                        &instance,
                                        &port,
                                        &db_name,
                                        &db_user,
                                        &creds,
                                    ) {
                                        Ok(resources) => {
                                            result.kubernetes_resources.extend(resources)
                                        }
                                        Err(e) => {
                                            log!(
                                                LogLevel::Warn,
                                                "deckwatch-plugin-aws: db user bootstrap: {e}"
                                            );
                                            result.warnings.push(format!(
                                                "database user {db_user} not bootstrapped; create it and GRANT rds_iam manually: {e}"
                                            ));
                                        }
                                    }
                                }
                                Err(e) => {
                                    log!(
                                        LogLevel::Warn,
                                        "deckwatch-plugin-aws: ensure_role for RDS: {e}"
                                    );
                                    result.warnings.push(format!(
                                        "IAM role {role_name} not created; pods cannot use RDS IAM auth until it exists: {e}"
                                    ));
                                }
                            }
                        }

                        result.state.insert("DB_HOST".into(), endpoint.clone());
                        result
                            .state
                            .insert("POSTGRES_HOST".into(), endpoint.clone());
                        result.state.insert("DB_STATUS".into(), "available".into());
                        result
                            .deployment_annotations
                            .insert("deckwatch.io/aws-rds-endpoint".into(), endpoint);
                    }
                    result.state.insert("DB_PORT".into(), port.clone());
                    result.state.insert("POSTGRES_PORT".into(), port);
                    result.state.insert("DB_ENGINE".into(), engine.clone());
                    result.state.insert("DB_NAME".into(), db_name.clone());
                    result.state.insert("POSTGRES_DB".into(), db_name.clone());
                    result.state.insert("POSTGRES_USER".into(), db_user);
                    if iam_auth {
                        result.state.insert("DB_IAM_AUTH".into(), "true".into());
                    }
                    result
                        .deployment_annotations
                        .insert("deckwatch.io/aws-rds-engine".into(), engine.clone());
                    result
                        .deployment_annotations
                        .insert("deckwatch.io/aws-rds-db-name".into(), db_name.clone());
                    result.deployment_annotations.extend(rds_apply_annotations(
                        &req.application_name,
                        &identifier,
                        &engine,
                        &instance_class,
                        &db_name,
                        iam_auth,
                        &role_name,
                    ));
                }
                Err(e) => {
                    result.errors.push(format!("RDS provisioning error: {e}"));
                }
            }
        }
        "s3" => {
            let bucket_name = req.fields.get("bucket_name").cloned().unwrap_or_default();
            let region = req
                .fields
                .get("region")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| creds.region.clone());

            let bucket_prefix = config::get("BUCKET_PREFIX")
                .ok()
                .flatten()
                .unwrap_or_default();
            let resource_prefix = configured_resource_name_prefix();
            if !bucket_prefix.is_empty() {
                result.warnings.push(BUCKET_PREFIX_DEPRECATED.into());
            } else if !resource_prefix.is_empty() && !s3_prefix_is_valid(&resource_prefix) {
                result.warnings.push(format!(
                    "RESOURCE_NAME_PREFIX '{resource_prefix}' isn't a valid start of an S3 \
                     bucket name (lowercase letters, digits, hyphens and dots, starting with \
                     a letter or digit), so it isn't applied to bucket names."
                ));
            }
            let (candidate, legacy) =
                s3_bucket_names(&bucket_name, &bucket_prefix, &resource_prefix);
            let resolved = resolve_resource_name(&candidate, &legacy, |b| {
                s3::bucket_exists(b, &region, &creds)
            });
            if let Some(ref warning) = resolved.warning {
                result.warnings.push(warning.clone());
            }
            if resolved.kept_existing {
                result
                    .warnings
                    .push(kept_existing_note("S3 bucket", &resolved.name));
            }
            let full_bucket = resolved.name;
            // apply() adds BUCKET_PREFIX itself while it's set, so stamp the
            // bare name then; otherwise stamp the resolved full name.
            let stamped_bucket = if bucket_prefix.is_empty() {
                full_bucket.clone()
            } else {
                bucket_name.clone()
            };

            let cfg = S3Config {
                bucket_name: bucket_name.clone(),
                region: region.clone(),
                versioning: false,
                public_access_block: true,
                lifecycle_days: None,
            };

            match s3::ensure_bucket(&cfg, &full_bucket, &tags, &creds) {
                Ok(()) => {
                    // Grant the application's workload role access to the bucket.
                    // Same role and ServiceAccount as every other resource of the
                    // app, so an application has one identity.
                    let role_name = bind_workload_identity(
                        &req,
                        &creds,
                        &mut result,
                        "S3",
                        &format!("S3 bucket {full_bucket}"),
                        &tags,
                        |role| iam::attach_s3_policy(role, &full_bucket, &region, &creds),
                    );

                    result.state.insert("S3_BUCKET".into(), full_bucket.clone());
                    result.state.insert("S3_REGION".into(), region.clone());
                    result.state.insert("AWS_REGION".into(), region.clone());
                    // Stamp the bucket name and region as deployment annotations
                    // so they're visible via `kubectl get deployment -o yaml`.
                    result
                        .deployment_annotations
                        .insert("deckwatch.io/aws-s3-bucket".into(), full_bucket);
                    result
                        .deployment_annotations
                        .insert("deckwatch.io/aws-s3-region".into(), region.clone());
                    // Enable S3 for apply() so every reconcile re-asserts the
                    // bucket policy on the same role and binds pods to the SA.
                    result.deployment_annotations.extend(s3_apply_annotations(
                        &req.application_name,
                        &stamped_bucket,
                        &region,
                        &role_name,
                    ));
                }
                Err(e) => {
                    result.errors.push(format!("S3 provisioning error: {e}"));
                }
            }
        }
        "sqs" => {
            let base_name = req
                .fields
                .get("queue_name")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| default_sqs_queue_name(&req.namespace, &req.application_name));
            let fifo = req
                .fields
                .get("fifo")
                .map(|v| matches!(v.as_str(), "true" | "yes" | "1"))
                .unwrap_or(false);
            let candidate = prefixed_name(&configured_resource_name_prefix(), &base_name);
            let resolved = resolve_resource_name(&candidate, &base_name, |q| {
                sqs::queue_exists(q, fifo, &creds)
            });
            if let Some(ref warning) = resolved.warning {
                result.warnings.push(warning.clone());
            }
            if resolved.kept_existing {
                result
                    .warnings
                    .push(kept_existing_note("SQS queue", &resolved.name));
            }
            let queue_name = resolved.name;
            let visibility_timeout = req
                .fields
                .get("visibility_timeout")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(30);
            let retention_days = req
                .fields
                .get("retention_days")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(4);

            let cfg = SqsConfig {
                queue_name: queue_name.clone(),
                fifo,
                visibility_timeout,
                retention_days,
            };

            match sqs::ensure_queue(&cfg, &tags, &creds) {
                Ok(info) => {
                    let name = info
                        .queue_arn
                        .split(':')
                        .next_back()
                        .unwrap_or("")
                        .to_string();
                    let role_name = bind_workload_identity(
                        &req,
                        &creds,
                        &mut result,
                        "SQS",
                        &format!("SQS queue {name}"),
                        &tags,
                        |role| iam::attach_sqs_policy(role, &info.queue_arn, &creds),
                    );
                    result.state.insert("QUEUE_URL".into(), info.queue_url);
                    result.state.insert("QUEUE_NAME".into(), name);
                    // Enable SQS for apply() so every reconcile re-asserts the
                    // queue policy on the same role and binds pods to the SA.
                    result.deployment_annotations.extend(sqs_apply_annotations(
                        &req.application_name,
                        &queue_name,
                        fifo,
                        visibility_timeout,
                        retention_days,
                        &role_name,
                    ));
                }
                Err(e) => {
                    result.errors.push(format!("SQS provisioning error: {e}"));
                }
            }
        }
        "secretsmanager" => {
            let base_name = req
                .fields
                .get("secret_name")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| default_secret_name(&req.namespace, &req.application_name));
            let candidate = prefixed_name(&configured_resource_name_prefix(), &base_name);
            let resolved = resolve_resource_name(&candidate, &base_name, |s| {
                secretsmanager::secret_exists(s, &creds)
            });
            if let Some(ref warning) = resolved.warning {
                result.warnings.push(warning.clone());
            }
            if resolved.kept_existing {
                result
                    .warnings
                    .push(kept_existing_note("secret", &resolved.name));
            }
            let secret_name = resolved.name;
            let desc = format!(
                "Managed by deckwatch for {}/{}",
                req.namespace, req.application_name
            );
            match secretsmanager::ensure_secret(&secret_name, &desc, &tags, &creds) {
                Ok(arn) => {
                    let role_name = bind_workload_identity(
                        &req,
                        &creds,
                        &mut result,
                        "SM",
                        &format!("secret {secret_name}"),
                        &tags,
                        |role| {
                            iam::attach_secretsmanager_policy(
                                role,
                                std::slice::from_ref(&arn),
                                std::slice::from_ref(&arn),
                                &creds,
                            )
                        },
                    );
                    // Grant-only annotation: apply() re-asserts read access to
                    // this ARN and never creates a secret.
                    result
                        .deployment_annotations
                        .extend(secretsmanager_apply_annotations(
                            &req.application_name,
                            &arn,
                            &role_name,
                        ));
                    result.state.insert("SM_SECRET_ARN".into(), arn);
                    result.state.insert("SM_SECRET_NAME".into(), secret_name);
                }
                Err(e) => {
                    result
                        .errors
                        .push(format!("Secrets Manager provisioning error: {e}"));
                }
            }
        }
        other => {
            result.errors.push(format!("unknown resource_id: {other}"));
        }
    }

    Ok(Json(result))
}

/// Clean up a provisioned resource before deckwatch removes its record.
///
/// Data is never destroyed without a recovery path:
/// - **RDS**: always takes a final snapshot (`<identifier>-final-<timestamp>`),
///   then deletes the instance.
/// - **S3**: S3 has no snapshots, so the bucket and its objects are kept.
/// - **SQS**: messages can't be snapshotted, so a queue that still holds
///   messages is kept. Only an empty queue is deleted.
/// - **Secrets Manager**: deletion is scheduled with a 30-day recovery window.
///
/// Afterwards the resource's inline policy is removed from the workload role,
/// and the role is deleted once nothing is left on it. If the resource itself
/// was kept because deletion failed or was refused, the application keeps its
/// access, so it can still reach (for example, drain) the resource.
#[cfg(target_arch = "wasm32")]
#[plugin_fn]
pub fn deprovision(
    Json(req): Json<ResourceDeprovisionRequest>,
) -> FnResult<Json<ResourceDeprovisionResult>> {
    let mut result = ResourceDeprovisionResult::default();

    let creds = match AwsCredentials::from_config() {
        Ok(c) => c,
        Err(e) => {
            result.errors.push(format!("credentials error: {e}"));
            result.message = "Deprovisioning skipped — credentials unavailable.".into();
            return Ok(Json(result));
        }
    };

    let mut notes: Vec<String> = Vec::new();

    // Whether the workload's IAM access to this resource should be revoked.
    let revoke_access = match req.resource_id.as_str() {
        "rds" => {
            // Same identifier logic as provision(): fields, then the default.
            let identifier = req
                .state
                .get("DB_IDENTIFIER")
                .or_else(|| req.fields.get("identifier"))
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| default_rds_identifier(&req.namespace, &req.application_name));
            let snapshot_id =
                final_snapshot_identifier(&identifier, &aws_sign::utc_now_iso8601(&creds.region));
            match rds::delete_instance(&identifier, &snapshot_id, &creds) {
                Ok(true) => {
                    notes.push(format!(
                        "RDS instance '{identifier}' deleted after final snapshot '{snapshot_id}'."
                    ));
                    true
                }
                Ok(false) => {
                    notes.push(format!("RDS instance '{identifier}' was already gone."));
                    true
                }
                Err(e) => {
                    result.errors.push(format!("delete_instance failed: {e}"));
                    notes.push(format!(
                        "RDS instance '{identifier}' was NOT deleted; the application keeps its access."
                    ));
                    false
                }
            }
        }
        "s3" => {
            let bucket = req
                .state
                .get("S3_BUCKET")
                .or_else(|| req.fields.get("bucket_name"))
                .cloned()
                .unwrap_or_default();
            notes.push(format!(
                "S3 bucket '{bucket}' and its objects were kept (S3 has no snapshots). \
                 Delete it manually when it's no longer needed: \
                 `aws s3 rm s3://{bucket} --recursive && aws s3 rb s3://{bucket}`."
            ));
            true
        }
        "sqs" => {
            let queue_url = req.state.get("QUEUE_URL").cloned().unwrap_or_default();
            if queue_url.is_empty() {
                notes.push("SQS queue URL not found in provisioned state; nothing deleted.".into());
                true
            } else {
                match sqs::queue_message_count(&queue_url, &creds) {
                    Ok(0) => match sqs::delete_queue(&queue_url, &creds) {
                        Ok(()) => {
                            notes.push(format!(
                                "Empty SQS queue '{queue_url}' deleted (its name can be reused after 60 seconds)."
                            ));
                            true
                        }
                        Err(e) if is_missing_queue_error(&e) => {
                            notes.push(format!("SQS queue '{queue_url}' was already gone."));
                            true
                        }
                        Err(e) => {
                            result.errors.push(format!("SQS DeleteQueue failed: {e}"));
                            notes.push(format!(
                                "SQS queue '{queue_url}' was NOT deleted; the application keeps its access."
                            ));
                            false
                        }
                    },
                    Ok(n) => {
                        notes.push(format!(
                            "SQS queue '{queue_url}' still holds {n} message(s), so it was kept \
                             along with the application's access. Drain it, then delete it manually."
                        ));
                        false
                    }
                    Err(e) if is_missing_queue_error(&e) => {
                        notes.push(format!("SQS queue '{queue_url}' was already gone."));
                        true
                    }
                    Err(e) => {
                        result
                            .errors
                            .push(format!("could not check SQS queue for messages: {e}"));
                        notes.push(format!(
                            "SQS queue '{queue_url}' was kept because it couldn't be confirmed empty."
                        ));
                        false
                    }
                }
            }
        }
        "secretsmanager" => {
            let secret_name = deprovision_secret_id(
                req.state.get("SM_SECRET_ARN").map(String::as_str),
                req.state.get("SM_SECRET_NAME").map(String::as_str),
                req.fields.get("secret_name").map(String::as_str),
                &default_secret_name(&req.namespace, &req.application_name),
                &configured_resource_name_prefix(),
            );
            match secretsmanager::schedule_delete_secret(&secret_name, 30, &creds) {
                Ok(deletion_date) => {
                    notes.push(format!(
                        "Secret '{secret_name}' scheduled for deletion on {deletion_date}; \
                         restore it within the 30-day recovery window if needed."
                    ));
                    true
                }
                Err(e) => {
                    result
                        .errors
                        .push(format!("Secrets Manager DeleteSecret failed: {e}"));
                    notes.push(format!(
                        "Secret '{secret_name}' was NOT scheduled for deletion; the application keeps its access."
                    ));
                    false
                }
            }
        }
        other => {
            result.errors.push(format!("unknown resource_id: {other}"));
            return Ok(Json(result));
        }
    };

    if revoke_access {
        revoke_workload_access(&req, &creds, &mut result, &mut notes);
    }

    result.message = notes.join(" ");
    Ok(Json(result))
}

/// Remove the resource's inline policy from the app's workload role, then
/// delete the role if nothing is left on it. For RDS, also remove the DB
/// bootstrap Job's role, which exists only to read that instance's secret.
#[cfg(target_arch = "wasm32")]
fn revoke_workload_access(
    req: &ResourceDeprovisionRequest,
    creds: &AwsCredentials,
    result: &mut ResourceDeprovisionResult,
    notes: &mut Vec<String>,
) {
    let role = rds_role_name(&req.namespace, &req.application_name);
    if let Some(policy) = resource_policy_name(&req.resource_id) {
        remove_role_policies(&role, &[policy], creds, result, notes);
    }
    if delete_role_if_unused(&role, creds, result, notes) {
        notes.push(format!(
            "ServiceAccount {}-aws-sa still exists and now refers to a deleted role; \
             delete it with kubectl (deckwatch can't yet remove Kubernetes objects for plugins).",
            req.application_name
        ));
    }

    if req.resource_id == "rds" {
        // The bootstrap role carries only its own policy; remove all of it.
        let bootstrap = bootstrap_role_name(&req.namespace, &req.application_name);
        remove_role_policies(&bootstrap, &[], creds, result, notes);
        delete_role_if_unused(&bootstrap, creds, result, notes);
    }
}

/// Delete inline policies from `role`: the named ones, or all of them when
/// `only` is empty. Returns quietly if the role doesn't exist.
///
/// Lists before deleting: path-scoped IAM grants (e.g. `role/deckwatch-plugin/*`)
/// authorize calls on a missing role against `role/<name>`, so
/// `DeleteRolePolicy` on a missing role returns AccessDenied rather than
/// NoSuchEntity. `ListRolePolicies` is read-only and can be granted on `role/*`.
#[cfg(target_arch = "wasm32")]
fn remove_role_policies(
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
fn delete_role_if_unused(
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

/// Provision AWS resources and return env vars / Kubernetes resources for the
/// target deployment. Called by deckwatch on every create/update event.
#[cfg(target_arch = "wasm32")]
#[plugin_fn]
pub fn apply(Json(ctx): Json<PluginContext>) -> FnResult<Json<PluginResult>> {
    let bucket_prefix = config::get("BUCKET_PREFIX")
        .ok()
        .flatten()
        .unwrap_or_default();
    let resource_prefix = configured_resource_name_prefix();

    let creds = match AwsCredentials::from_config() {
        Ok(c) => c,
        Err(e) => {
            log!(
                LogLevel::Error,
                "deckwatch-plugin-aws: credentials error: {e}"
            );
            return Ok(Json(apply_inner_with_prefixes(
                &ctx,
                &bucket_prefix,
                &resource_prefix,
            )));
        }
    };

    let result = apply_with_aws(&ctx, &creds, &bucket_prefix, &resource_prefix);
    Ok(Json(result))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn ctx(annotations: &[(&str, &str)]) -> PluginContext {
        PluginContext {
            namespace: "production".into(),
            deployment_name: "my-app".into(),
            annotations: annotations
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            labels: HashMap::new(),
            plugin_outputs: HashMap::new(),
            provisioned_resources: HashMap::new(),
            ..Default::default()
        }
    }

    fn ctx_with_labels(annotations: &[(&str, &str)], labels: &[(&str, &str)]) -> PluginContext {
        PluginContext {
            namespace: "production".into(),
            deployment_name: "my-app".into(),
            annotations: annotations
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            plugin_outputs: HashMap::new(),
            provisioned_resources: HashMap::new(),
            ..Default::default()
        }
    }

    fn find_env<'a>(result: &'a PluginResult, name: &str) -> Option<&'a str> {
        result
            .env_vars
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.value.as_str())
    }

    // 1. All annotations absent — plugin must return an empty result.
    #[test]
    fn no_annotations_returns_empty() {
        let result = apply_inner(&ctx(&[]), "");
        assert!(result.env_vars.is_empty());
        assert!(result.kubernetes_resources.is_empty());
        assert!(result.service_account_name.is_none());
        assert!(result.wants_service_account.is_none());
    }

    // 2. Master opt-in with no sub-resources: no DB or S3 env vars and no SA
    //    (the SA is only requested after ensure_role succeeds).
    #[test]
    fn aws_enabled_alone_no_rds_no_s3() {
        let result = apply_inner(&ctx(&[("aws.deckwatch.io/enabled", "true")]), "");
        assert!(
            find_env(&result, "DB_PORT").is_none(),
            "no DB env vars expected"
        );
        assert!(
            find_env(&result, "S3_BUCKET").is_none(),
            "no S3 env vars expected"
        );
        assert!(
            result.wants_service_account.is_none(),
            "SA must NOT be requested in apply_inner — only after successful IAM role creation"
        );
        assert!(
            result.kubernetes_resources.is_empty(),
            "SA must not be in kubernetes_resources"
        );
    }

    // 3. RDS enabled → static DB env vars injected.
    #[test]
    fn rds_enabled_sets_db_env_vars() {
        let result = apply_inner(
            &ctx(&[
                ("rds.deckwatch.io/enabled", "true"),
                ("rds.deckwatch.io/engine", "postgres"),
                ("rds.deckwatch.io/db-name", "mydb"),
            ]),
            "",
        );
        assert_eq!(find_env(&result, "DB_PORT"), Some("5432"));
        assert_eq!(find_env(&result, "DB_NAME"), Some("mydb"));
        assert_eq!(find_env(&result, "DB_ENGINE"), Some("postgres"));
    }

    // 4. S3 enabled → S3_BUCKET (with prefix) and S3_REGION injected.
    #[test]
    fn s3_enabled_sets_s3_env_vars() {
        let result = apply_inner(
            &ctx(&[
                ("s3.deckwatch.io/enabled", "true"),
                ("s3.deckwatch.io/bucket-name", "assets"),
                ("s3.deckwatch.io/region", "us-west-2"),
            ]),
            "myorg-",
        );
        assert_eq!(find_env(&result, "S3_BUCKET"), Some("myorg-assets"));
        assert_eq!(find_env(&result, "S3_REGION"), Some("us-west-2"));
    }

    // 5. Both enabled → all env vars present.
    #[test]
    fn both_enabled_all_env_vars() {
        let result = apply_inner(
            &ctx(&[
                ("rds.deckwatch.io/enabled", "true"),
                ("rds.deckwatch.io/engine", "postgres"),
                ("s3.deckwatch.io/enabled", "true"),
                ("s3.deckwatch.io/bucket-name", "data"),
            ]),
            "",
        );
        assert!(find_env(&result, "DB_PORT").is_some());
        assert!(find_env(&result, "DB_ENGINE").is_some());
        assert!(find_env(&result, "S3_BUCKET").is_some());
        assert!(find_env(&result, "S3_REGION").is_some());
    }

    // 6. IAM auth flag set → DB_IAM_AUTH=true, no DB_PASSWORD.
    #[test]
    fn rds_iam_auth_sets_flag() {
        let result = apply_inner(
            &ctx(&[
                ("rds.deckwatch.io/enabled", "true"),
                ("rds.deckwatch.io/iam-auth", "true"),
            ]),
            "",
        );
        assert_eq!(find_env(&result, "DB_IAM_AUTH"), Some("true"));
        assert!(
            find_env(&result, "DB_PASSWORD").is_none(),
            "DB_PASSWORD must not be injected with IAM auth"
        );
    }

    // 7. BUCKET_PREFIX is applied to the bucket name.
    #[test]
    fn s3_prefix_applied() {
        let result = apply_inner(
            &ctx(&[
                ("s3.deckwatch.io/enabled", "true"),
                ("s3.deckwatch.io/bucket-name", "assets"),
            ]),
            "myorg-",
        );
        assert_eq!(find_env(&result, "S3_BUCKET"), Some("myorg-assets"));
    }

    // 8. role-name defaults to <namespace>-<app_name>-role.
    //    When no app label is set, app_name falls back to deployment_name.
    #[test]
    fn role_name_defaults() {
        let c = ctx(&[("aws.deckwatch.io/enabled", "true")]);
        let cfg = AwsConfig::from_context(&c);
        assert_eq!(cfg.role_name, "production-my-app-role");
        assert_eq!(cfg.app_name, "my-app");
    }

    // 8b. app_name is derived from the app.kubernetes.io/name label when set,
    //     so multiple deployments of the same app share one IAM role and SA.
    #[test]
    fn role_name_uses_app_label_when_set() {
        let c = ctx_with_labels(
            &[("aws.deckwatch.io/enabled", "true")],
            &[("app.kubernetes.io/name", "my-service")],
        );
        let cfg = AwsConfig::from_context(&c);
        assert_eq!(cfg.app_name, "my-service");
        assert_eq!(cfg.role_name, "production-my-service-role");
    }

    // 8c. aws.deckwatch.io/app-name annotation overrides label.
    #[test]
    fn role_name_uses_annotation_override() {
        let c = ctx_with_labels(
            &[
                ("aws.deckwatch.io/enabled", "true"),
                ("aws.deckwatch.io/app-name", "shared-app"),
            ],
            &[("app.kubernetes.io/name", "my-service")],
        );
        let cfg = AwsConfig::from_context(&c);
        assert_eq!(cfg.app_name, "shared-app");
        assert_eq!(cfg.role_name, "production-shared-app-role");
    }

    // 8d. SA name is keyed on app_name, not deployment_name.
    #[test]
    fn sa_name_keyed_on_app_name() {
        let c = ctx_with_labels(
            &[("aws.deckwatch.io/enabled", "true")],
            &[("app", "backend")],
        );
        let cfg = AwsConfig::from_context(&c);
        assert_eq!(workload_sa_name(&cfg.app_name), "backend-aws-sa");
    }

    // 9. RDS identifier defaults to <namespace>-<deployment>-db (≤ 63 chars).
    #[test]
    fn rds_identifier_defaults() {
        let c = ctx(&[("rds.deckwatch.io/enabled", "true")]);
        let cfg = AwsConfig::from_context(&c);
        let rds = cfg.rds.unwrap();
        assert_eq!(rds.identifier, "production-my-app-db");
        assert!(rds.identifier.len() <= 63, "identifier exceeds 63 chars");
    }

    // 10. Snapshot schedule and backup-role-arn annotations are parsed correctly.
    #[test]
    fn snapshot_config_parsed() {
        let c = ctx(&[
            ("rds.deckwatch.io/enabled", "true"),
            ("rds.deckwatch.io/snapshot-schedule", "cron(0 3 * * ? *)"),
            ("rds.deckwatch.io/snapshot-retention", "14"),
            (
                "rds.deckwatch.io/backup-role-arn",
                "arn:aws:iam::123456789012:role/backup-role",
            ),
        ]);
        let cfg = AwsConfig::from_context(&c);
        let rds = cfg.rds.unwrap();
        assert_eq!(rds.snapshot_schedule.as_deref(), Some("cron(0 3 * * ? *)"));
        assert_eq!(rds.snapshot_retention, 14);
        assert_eq!(
            rds.backup_role_arn,
            "arn:aws:iam::123456789012:role/backup-role"
        );
    }

    // 11. apply_inner does NOT request a ServiceAccount — that only happens after
    //     ensure_role() succeeds in apply_with_aws. This prevents a pod from
    //     binding to an SA with no IRSA role when IAM calls fail.
    #[test]
    fn service_account_not_in_apply_inner() {
        let result = apply_inner(&ctx(&[("aws.deckwatch.io/enabled", "true")]), "");
        assert!(
            result.wants_service_account.is_none(),
            "apply_inner must NOT set wants_service_account — only apply_with_aws does after ensure_role succeeds"
        );
        assert!(
            result.service_account_name.is_none(),
            "service_account_name must NOT be set in apply_inner"
        );
        assert!(
            result.kubernetes_resources.is_empty(),
            "apply_inner must NOT emit an SA kubernetes_resource"
        );
    }

    // 11b. The annotations provision() stamps make apply() resolve the same
    //      RDS instance, IAM role, ServiceAccount, and DB user — not the
    //      <namespace>-<deployment> defaults, which would create duplicates.
    #[test]
    fn provision_annotations_round_trip_through_apply() {
        let anns = rds_apply_annotations(
            "radiation-db",
            "rad-radiation-db",
            "postgres",
            "db.t3.micro",
            "radiation",
            true,
            "rad-radiation-db-rds",
        );
        let pairs: Vec<(&str, &str)> = anns.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let c = ctx_with_labels(&pairs, &[("app", "some-other-label")]);
        let cfg = AwsConfig::from_context(&c);

        assert!(cfg.enabled);
        assert_eq!(cfg.app_name, "radiation-db");
        assert_eq!(cfg.role_name, "rad-radiation-db-rds");
        assert_eq!(workload_sa_name(&cfg.app_name), "radiation-db-aws-sa");
        let rds = cfg.rds.expect("rds must be enabled");
        assert_eq!(rds.identifier, "rad-radiation-db");
        assert_eq!(rds.db_name, "radiation");
        assert!(rds.iam_auth);

        let result = apply_inner(&c, "");
        assert_eq!(find_env(&result, "POSTGRES_USER"), Some("radiation-db"));
        assert_eq!(find_env(&result, "DB_NAME"), Some("radiation"));
    }

    // ── AWS_ENDPOINT_URL override ─────────────────────────────────────────────

    #[test]
    fn endpoint_defaults_to_real_aws_over_https() {
        let ep = resolve_endpoint(None, "rds.us-gov-west-1.amazonaws.com").unwrap();
        assert_eq!(ep.base_url, "https://rds.us-gov-west-1.amazonaws.com");
        assert_eq!(ep.host, "rds.us-gov-west-1.amazonaws.com");
        assert!(!ep.overridden);
        // An empty config value is treated as unset.
        assert_eq!(
            resolve_endpoint(Some("  "), "iam.amazonaws.com")
                .unwrap()
                .host,
            "iam.amazonaws.com"
        );
    }

    #[test]
    fn endpoint_override_redirects_every_service() {
        for raw in ["http://localhost:5000", "http://localhost:5000/"] {
            let ep = resolve_endpoint(Some(raw), "s3.us-east-1.amazonaws.com").unwrap();
            assert_eq!(ep.base_url, "http://localhost:5000");
            assert_eq!(ep.host, "localhost:5000");
            assert!(ep.overridden);
        }
    }

    // A bad override must fail loudly, never fall back to real AWS.
    #[test]
    fn endpoint_override_rejects_malformed_urls() {
        for raw in [
            "localhost:5000",
            "ftp://moto",
            "http://",
            "http://moto:5000/prefix",
        ] {
            assert!(
                resolve_endpoint(Some(raw), "iam.amazonaws.com").is_err(),
                "{raw:?} should be rejected"
            );
        }
    }

    // ── SQS / RDS ARNs (partition-aware) ─────────────────────────────────────

    #[test]
    fn sqs_queue_arn_from_regional_urls() {
        assert_eq!(
            sqs_queue_arn(
                "https://sqs.us-east-1.amazonaws.com/123456789012/MyQueue",
                "us-east-1"
            ),
            Some("arn:aws:sqs:us-east-1:123456789012:MyQueue".into())
        );
        assert_eq!(
            sqs_queue_arn(
                "https://sqs.us-east-1.amazonaws.com/123456789012/MyQueue.fifo",
                "us-east-1"
            ),
            Some("arn:aws:sqs:us-east-1:123456789012:MyQueue.fifo".into())
        );
    }

    // Previously hardcoded arn:aws:sqs:, so the workload's SQS policy never
    // matched a GovCloud queue.
    #[test]
    fn sqs_queue_arn_uses_govcloud_partition() {
        assert_eq!(
            sqs_queue_arn(
                "https://sqs.us-gov-west-1.amazonaws.com/123456789012/MyQueue",
                "us-gov-west-1"
            ),
            Some("arn:aws-us-gov:sqs:us-gov-west-1:123456789012:MyQueue".into())
        );
        assert_eq!(
            sqs_fallback_arn("us-gov-west-1", "MyQueue"),
            "arn:aws-us-gov:sqs:us-gov-west-1:*:MyQueue"
        );
    }

    // Legacy and emulator URLs used to fall through to the wildcard ARN.
    #[test]
    fn sqs_queue_arn_accepts_legacy_and_emulator_urls() {
        assert_eq!(
            sqs_queue_arn(
                "https://us-east-1.queue.amazonaws.com/123456789012/q",
                "us-east-1"
            ),
            Some("arn:aws:sqs:us-east-1:123456789012:q".into())
        );
        assert_eq!(
            sqs_queue_arn("http://localhost:5000/123456789012/q", "us-east-1"),
            Some("arn:aws:sqs:us-east-1:123456789012:q".into())
        );
    }

    #[test]
    fn sqs_queue_arn_rejects_malformed_urls() {
        for url in [
            "https://sqs.us-east-1.amazonaws.com/",
            "https://sqs.us-east-1.amazonaws.com/123456789012",
            "https://sqs.us-east-1.amazonaws.com/123456789012/a/b",
            "not a url",
        ] {
            assert_eq!(sqs_queue_arn(url, "us-east-1"), None, "{url:?}");
        }
    }

    // GetQueueUrl on a missing queue is an HTTP 400. It used to propagate as a
    // hard error, so ensure_queue could never create a new queue.
    #[test]
    fn missing_queue_errors_are_recognised() {
        assert!(is_missing_queue_error(
            "SQS API error 400 [AWS.SimpleQueueService.NonExistentQueue]: The specified queue does not exist."
        ));
        assert!(is_missing_queue_error(
            "SQS API error 400 [QueueDoesNotExist]: gone"
        ));
        assert!(!is_missing_queue_error(
            "SQS API error 403 [AccessDenied]: not allowed"
        ));
    }

    #[test]
    fn canonical_queue_name_adds_fifo_suffix_once() {
        assert_eq!(canonical_queue_name("my-queue", true), "my-queue.fifo");
        assert_eq!(canonical_queue_name("my-queue.fifo", true), "my-queue.fifo");
        assert_eq!(canonical_queue_name("my-queue", false), "my-queue");
    }

    // Previously hardcoded arn:aws:rds:, so GovCloud backup selections
    // targeted a resource that doesn't exist.
    #[test]
    fn rds_instance_arn_is_partition_aware() {
        assert_eq!(
            rds_instance_arn("us-gov-west-1", "123456789012", "atlas-db"),
            "arn:aws-us-gov:rds:us-gov-west-1:123456789012:db:atlas-db"
        );
        assert_eq!(
            rds_instance_arn("us-east-1", "123456789012", "app-db"),
            "arn:aws:rds:us-east-1:123456789012:db:app-db"
        );
    }

    // ── JSON response parsing (Secrets Manager, AWS Backup) ────────────────────

    // Previously a `"key":"` substring match, which failed on valid JSON with
    // whitespace (moto's responses) and on numeric fields like DeletionDate.
    #[test]
    fn json_str_field_tolerates_whitespace_and_numbers() {
        let compact = r#"{"ARN":"arn:aws:secretsmanager:us-east-1:123456789012:secret:myapp-AbCdEf","Name":"myapp"}"#;
        let spaced = r#"{"ARN": "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:x-Ab", "Name": "x"}"#;
        assert_eq!(
            json_str_field(compact, "ARN").as_deref(),
            Some("arn:aws:secretsmanager:us-east-1:123456789012:secret:myapp-AbCdEf")
        );
        assert_eq!(
            json_str_field(spaced, "ARN").as_deref(),
            Some("arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:x-Ab")
        );
        assert_eq!(
            json_str_field(r#"{"DeletionDate": 1767225600.0}"#, "DeletionDate").as_deref(),
            Some("1767225600.0")
        );
        assert_eq!(json_str_field(r#"{"Name":"myapp"}"#, "ARN"), None);
        assert_eq!(json_str_field("not json", "ARN"), None);
    }

    #[test]
    fn backup_plan_id_finds_the_named_plan() {
        let json = r#"{"BackupPlansList": [
            {"BackupPlanId": "aaa", "BackupPlanName": "other-backup", "AdvancedBackupSettings": [{"x": {}}]},
            {"BackupPlanId": "bbb111", "BackupPlanName": "mydb-backup", "VersionId": "v1"}
        ]}"#;
        assert_eq!(
            backup_plan_id(json, "mydb-backup").as_deref(),
            Some("bbb111")
        );
        assert_eq!(backup_plan_id(json, "missing-backup"), None);
        assert_eq!(
            backup_plan_id(r#"{"BackupPlansList":[]}"#, "mydb-backup"),
            None
        );
    }

    // ── AWS request bodies ────────────────────────────────────────────────────
    //
    // moto accepts a request the real service rejects, so these assert on the
    // bytes the plugin sends rather than on the resulting resource. That's the
    // only coverage for a required member nobody misses until GovCloud answers
    // 400 — the API modules are wasm32-only, so no test inside them ever runs.

    // GovCloud answered CreateSecret with "You must provide a
    // ClientRequestToken value", so the body must carry one. 32–64 characters,
    // UUID-type by recommendation.
    #[test]
    fn create_secret_body_carries_a_client_request_token() {
        let body = create_secret_body(
            "production/my-app",
            "deckwatch-managed secret",
            &[("deckwatch.io/application".to_string(), "my-app".to_string())],
        );
        assert_eq!(
            body,
            r#"{"ClientRequestToken":"2c44f16d-27c5-029e-b769-e08a9162c67d","Description":"deckwatch-managed secret","Name":"production/my-app","Tags":[{"Key":"deckwatch.io/application","Value":"my-app"}]}"#
        );

        // Without tags the Tags member is left out, and the token is the same.
        assert_eq!(
            create_secret_body("production/my-app", "deckwatch-managed secret", &[]),
            r#"{"ClientRequestToken":"2c44f16d-27c5-029e-b769-e08a9162c67d","Description":"deckwatch-managed secret","Name":"production/my-app"}"#
        );
    }

    // The token is derived, not random, so a retried create is idempotent.
    // Distinct secrets and distinct operations still get distinct tokens.
    #[test]
    fn idempotency_token_is_stable_and_unique_per_resource() {
        let token = idempotency_token("CreateSecret", "production/my-app");
        assert_eq!(token, "2c44f16d-27c5-029e-b769-e08a9162c67d");
        assert_eq!(
            token,
            idempotency_token("CreateSecret", "production/my-app")
        );
        assert_eq!(
            idempotency_token("CreateSecret", "acme-dw-production/my-app"),
            "bbecce03-c107-bac8-7edc-e0348e2ad9f3"
        );
        assert_ne!(
            token,
            idempotency_token("CreateBackupPlan", "production/my-app")
        );

        // Secrets Manager: 32–64 characters. AWS Backup: 1–50, alphanumeric
        // or '-_.'.
        assert_eq!(token.len(), 36);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
        // UUID form, 8-4-4-4-12.
        let groups: Vec<usize> = token.split('-').map(str::len).collect();
        assert_eq!(groups, vec![8, 4, 4, 4, 12]);
    }

    // CreateBackupPlan hands back a new plan ID on every call, so the create
    // carries a CreatorRequestId as the AWS SDKs' would.
    #[test]
    fn create_backup_plan_body_matches_the_rest_json_shape() {
        let body = create_backup_plan_body(
            "my-app-db-backup",
            "cron(0 3 * * ? *)",
            14,
            &[(
                "deckwatch.io/namespace".to_string(),
                "production".to_string(),
            )],
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            json!({
                "BackupPlan": {
                    "BackupPlanName": "my-app-db-backup",
                    "Rules": [{
                        "RuleName": "scheduled-snapshot",
                        "TargetBackupVaultName": "Default",
                        "ScheduleExpression": "cron(0 3 * * ? *)",
                        "Lifecycle": { "DeleteAfterDays": 14 },
                    }],
                },
                "BackupPlanTags": { "deckwatch.io/namespace": "production" },
                "CreatorRequestId": "7ff6bcdf-cb59-296d-4bea-90043ef9911c",
            })
        );
    }

    // The selection body used to be built with format!, which a quote in a
    // name or ARN would have turned into malformed JSON.
    #[test]
    fn create_backup_selection_body_is_escaped_and_carries_a_token() {
        let body = create_backup_selection_body(
            "my-app-db-selection",
            "arn:aws-us-gov:iam::123456789012:role/backup",
            "arn:aws-us-gov:rds:us-gov-west-1:123456789012:db:my-app-db",
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            json!({
                "BackupSelection": {
                    "SelectionName": "my-app-db-selection",
                    "IamRoleArn": "arn:aws-us-gov:iam::123456789012:role/backup",
                    "Resources": ["arn:aws-us-gov:rds:us-gov-west-1:123456789012:db:my-app-db"],
                },
                "CreatorRequestId": "9c505dde-7def-70d1-8d43-61bbdd218feb",
            })
        );
        let quoted =
            create_backup_selection_body("a\"b", "arn:aws:iam::1:role/r", "arn:aws:rds:::db");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&quoted).unwrap()["BackupSelection"]
                ["SelectionName"],
            json!("a\"b")
        );
    }

    // ── RESOURCE_TAGS ─────────────────────────────────────────────────────────

    #[test]
    fn parse_resource_tags_accepts_key_value_lists() {
        assert_eq!(
            parse_resource_tags("").unwrap(),
            Vec::<(String, String)>::new()
        );
        assert_eq!(
            parse_resource_tags("Team=platform, CostCenter=1234\nEnv=prod").unwrap(),
            vec![
                ("Team".to_string(), "platform".to_string()),
                ("CostCenter".to_string(), "1234".to_string()),
                ("Env".to_string(), "prod".to_string()),
            ]
        );
        // '=' is allowed in values; empty values are allowed; last duplicate wins.
        assert_eq!(
            parse_resource_tags("Expr=a=b,Empty=,Team=x,Team=y").unwrap(),
            vec![
                ("Expr".to_string(), "a=b".to_string()),
                ("Empty".to_string(), String::new()),
                ("Team".to_string(), "y".to_string()),
            ]
        );
    }

    // deckwatch stores a key_value config field as a JSON object; accepting it
    // now lets RESOURCE_TAGS switch to the row editor without a migration.
    #[test]
    fn parse_resource_tags_accepts_the_key_value_json_form() {
        let tags = parse_resource_tags(r#"{"Team":"platform","CostCenter":"1234"}"#).unwrap();
        let map: std::collections::HashMap<_, _> = tags.into_iter().collect();
        assert_eq!(map.get("Team").map(String::as_str), Some("platform"));
        assert_eq!(map.get("CostCenter").map(String::as_str), Some("1234"));
        assert!(parse_resource_tags("{}").unwrap().is_empty());
        // The same AWS rules apply to the JSON form.
        for bad in [
            r#"{"aws:x":"y"}"#,
            r#"{"deckwatch.io/application":"spoof"}"#,
            r#"{"Count":3}"#,
            r#"["Team"]"#,
            "{broken",
        ] {
            assert!(
                parse_resource_tags(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    // Fail at parse time, not on every AWS call later.
    #[test]
    fn parse_resource_tags_rejects_what_aws_would() {
        for bad in [
            "NoEquals",
            "=value",
            "aws:createdBy=me",
            "AWS:x=y",
            "deckwatch.io/application=spoofed",
            "Bad#Key=v",
            "K=bad;value",
        ] {
            assert!(
                parse_resource_tags(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(parse_resource_tags(&format!("{}=v", "k".repeat(129))).is_err());
        assert!(parse_resource_tags(&format!("k={}", "v".repeat(257))).is_err());
        let too_many: Vec<String> = (0..48).map(|i| format!("k{i}=v")).collect();
        assert!(parse_resource_tags(&too_many.join(",")).is_err());
    }

    #[test]
    fn resource_tags_add_managed_ownership_tags() {
        let tags = resource_tags(&[("Team".into(), "platform".into())], "atlas", "atlas-ns");
        assert_eq!(
            tags,
            vec![
                ("Team".to_string(), "platform".to_string()),
                (
                    "deckwatch.io/managed-by".to_string(),
                    "deckwatch-plugin-aws".to_string()
                ),
                ("deckwatch.io/application".to_string(), "atlas".to_string()),
                ("deckwatch.io/namespace".to_string(), "atlas-ns".to_string()),
            ]
        );
    }

    #[test]
    fn content_md5_matches_known_vectors() {
        // RFC 1321 vectors, base64-encoded as S3 expects.
        assert_eq!(content_md5(""), "1B2M2Y8AsgTpgAmY7PhCfg==");
        assert_eq!(content_md5("abc"), "kAFQmDzST7DWlj99KOF/cg==");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
    }

    #[test]
    fn tag_encodings_match_each_aws_api() {
        let tags = vec![("Team".to_string(), "plat form".to_string())];
        assert_eq!(
            query_tag_params(&tags, "Tags.member"),
            "&Tags.member.1.Key=Team&Tags.member.1.Value=plat%20form"
        );
        assert_eq!(
            query_tag_params(&tags, "Tag"),
            "&Tag.1.Key=Team&Tag.1.Value=plat%20form"
        );
        assert_eq!(
            json_tag_list(&tags),
            json!([{ "Key": "Team", "Value": "plat form" }])
        );
        assert_eq!(
            s3_tagging_xml(&[("a&b".into(), "<v>".into())]),
            r#"<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet><Tag><Key>a&amp;b</Key><Value>&lt;v&gt;</Value></Tag></TagSet></Tagging>"#
        );
    }

    // S3 replaces the whole tag set, so existing tags must survive a merge.
    #[test]
    fn s3_tag_merge_keeps_foreign_tags() {
        let xml = "<Tagging><TagSet><Tag><Key>Owner</Key><Value>finance</Value></Tag>\
                   <Tag><Key>Team</Key><Value>old</Value></Tag></TagSet></Tagging>";
        let existing = parse_s3_tag_set(xml);
        assert_eq!(
            existing,
            vec![
                ("Owner".to_string(), "finance".to_string()),
                ("Team".to_string(), "old".to_string()),
            ]
        );
        let merged = merge_tags(&existing, &[("Team".to_string(), "platform".to_string())]);
        assert_eq!(
            merged,
            vec![
                ("Owner".to_string(), "finance".to_string()),
                ("Team".to_string(), "platform".to_string()),
            ]
        );
    }

    // ── RESOURCE_NAME_PREFIX ──────────────────────────────────────────────────

    #[test]
    fn prefixed_name_is_idempotent() {
        assert_eq!(
            prefixed_name("acme-dw-", "orders-queue"),
            "acme-dw-orders-queue"
        );
        assert_eq!(
            prefixed_name("acme-dw-", "acme-dw-orders-queue"),
            "acme-dw-orders-queue"
        );
        assert_eq!(prefixed_name("", "orders-queue"), "orders-queue");
    }

    // Defaults and user-chosen names both get the prefix, so an IAM policy
    // scoped to <prefix>* covers everything the plugin creates.
    #[test]
    fn resource_prefix_applies_to_queue_and_secret_names() {
        let c = ctx(&[
            ("sqs.deckwatch.io/enabled", "true"),
            ("secretsmanager.deckwatch.io/enabled", "true"),
        ]);
        let cfg = AwsConfig::from_context_with_prefix(&c, "acme-dw-");
        assert_eq!(
            cfg.sqs.unwrap().queue_name,
            "acme-dw-production-my-app-queue"
        );
        assert_eq!(
            cfg.secretsmanager.unwrap().secret_name,
            "acme-dw-production/my-app"
        );

        let named = ctx(&[
            ("sqs.deckwatch.io/enabled", "true"),
            ("sqs.deckwatch.io/queue-name", "orders"),
            ("sqs.deckwatch.io/fifo", "true"),
        ]);
        let result = apply_inner_with_prefixes(&named, "", "acme-dw-");
        assert_eq!(find_env(&result, "QUEUE_NAME"), Some("acme-dw-orders.fifo"));
    }

    // provision() stamps the already-prefixed name; reconciling it must not
    // produce acme-dw-acme-dw-… (which would create a second queue).
    #[test]
    fn stamped_prefixed_queue_name_is_not_prefixed_again() {
        let anns = sqs_apply_annotations("orders", "acme-dw-orders-events", false, 30, 4, "r");
        let pairs: Vec<(&str, &str)> = anns.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let cfg = AwsConfig::from_context_with_prefix(&ctx(&pairs), "acme-dw-");
        assert_eq!(cfg.sqs.unwrap().queue_name, "acme-dw-orders-events");
    }

    // Without a prefix configured, names are unchanged.
    #[test]
    fn apply_inner_without_prefix_is_unchanged() {
        let c = ctx(&[("sqs.deckwatch.io/enabled", "true")]);
        assert_eq!(
            find_env(&apply_inner(&c, ""), "QUEUE_NAME"),
            Some("production-my-app-queue")
        );
    }

    // ── Provisioning grants and safe deprovisioning ─────────────────────────

    // SQS provisioning stamps annotations that apply() parses back into the
    // same queue, so reconciles keep the queue policy on the app role.
    #[test]
    fn sqs_apply_annotations_round_trip_through_apply() {
        let role = rds_role_name("orders", "orders");
        let anns = sqs_apply_annotations("orders", "orders-events", true, 45, 7, &role);
        let pairs: Vec<(&str, &str)> = anns.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let cfg = AwsConfig::from_context(&ctx(&pairs));

        assert!(cfg.enabled);
        assert_eq!(cfg.role_name, "orders-orders-rds");
        assert_eq!(cfg.app_name, "orders");
        let sqs = cfg.sqs.expect("apply() must see SQS as enabled");
        assert_eq!(sqs.queue_name, "orders-events");
        assert!(sqs.fifo);
        assert_eq!(sqs.visibility_timeout, 45);
        assert_eq!(sqs.retention_days, 7);
        // apply() adds the .fifo suffix itself, matching the provisioned queue.
        assert_eq!(
            find_env(&apply_inner(&ctx(&pairs), ""), "QUEUE_NAME"),
            Some("orders-events.fifo")
        );
    }

    // Secrets Manager provisioning grants by ARN and must never make apply()
    // create a secret of its own.
    #[test]
    fn secretsmanager_apply_annotations_grant_without_creating() {
        let arn =
            "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:orders/orders-AbCdEf";
        let anns = secretsmanager_apply_annotations("orders", arn, "orders-orders-rds");
        let pairs: Vec<(&str, &str)> = anns.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let cfg = AwsConfig::from_context(&ctx(&pairs));

        assert_eq!(cfg.role_name, "orders-orders-rds");
        let sm = cfg
            .secretsmanager
            .expect("apply() must see Secrets Manager access");
        // Stamped as owned, so reconciles keep the workload's write access.
        assert_eq!(sm.owned_arns, vec![arn.to_string()]);
        assert!(sm.secret_arns.is_empty());
        assert!(
            !sm.create_secret,
            "grant-only annotations must not create a secret"
        );
    }

    // Provisioned (owned) secrets are readable and writable; referenced
    // secrets are read-only.
    #[test]
    fn secrets_policy_grants_write_only_on_owned_secrets() {
        let owned = "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:acme-dw-shop/shop-AbCdEf".to_string();
        let shared =
            "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:shared/db-ZyXwVu"
                .to_string();
        let doc: serde_json::Value = serde_json::from_str(
            &secrets_policy_document(std::slice::from_ref(&shared), std::slice::from_ref(&owned))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            doc["Statement"][0]["Action"],
            json!([
                "secretsmanager:GetSecretValue",
                "secretsmanager:DescribeSecret"
            ])
        );
        assert_eq!(doc["Statement"][0]["Resource"], json!([shared, owned]));
        assert_eq!(
            doc["Statement"][1]["Action"],
            json!(["secretsmanager:PutSecretValue"])
        );
        assert_eq!(doc["Statement"][1]["Resource"], json!([owned]));

        // Read-only when nothing is owned (e.g. the RDS bootstrap role).
        let ro: serde_json::Value = serde_json::from_str(
            &secrets_policy_document(std::slice::from_ref(&shared), &[]).unwrap(),
        )
        .unwrap();
        assert_eq!(ro["Statement"].as_array().unwrap().len(), 1);
        // An ARN in both lists is listed once for read.
        let both: serde_json::Value = serde_json::from_str(
            &secrets_policy_document(std::slice::from_ref(&owned), std::slice::from_ref(&owned))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(both["Statement"][0]["Resource"], json!([owned]));
        assert_eq!(secrets_policy_document(&[], &[]), None);
    }

    // With a prefix, write access is limited to the plugin's own namespace, so
    // a hand-added owned-secret-arns annotation can't reach other secrets.
    #[test]
    fn writable_secret_arns_respects_resource_prefix() {
        let ours = "arn:aws-us-gov:secretsmanager:us-gov-west-1:1:secret:acme-dw-shop/shop-AbCdEf"
            .to_string();
        let theirs =
            "arn:aws-us-gov:secretsmanager:us-gov-west-1:1:secret:gitlab/runner-AbCdEf".to_string();
        let owned = vec![ours.clone(), theirs.clone()];
        assert_eq!(writable_secret_arns(&owned, "acme-dw-"), vec![ours]);
        assert_eq!(
            writable_secret_arns(&owned, ""),
            owned,
            "no prefix: nothing to check"
        );
        assert!(writable_secret_arns(&["not-an-arn".to_string()], "acme-dw-").is_empty());
    }

    // Referenced and owned annotations can coexist on one deployment.
    #[test]
    fn owned_and_referenced_secret_annotations_parse_separately() {
        let cfg = AwsConfig::from_context(&ctx(&[
            ("secretsmanager.deckwatch.io/secret-arns", "arn:a, arn:b"),
            ("secretsmanager.deckwatch.io/owned-secret-arns", "arn:c"),
        ]));
        let sm = cfg.secretsmanager.expect("enabled by either annotation");
        assert_eq!(sm.secret_arns, vec!["arn:a", "arn:b"]);
        assert_eq!(sm.owned_arns, vec!["arn:c"]);
        assert!(cfg.enabled);
    }

    #[test]
    fn every_provisionable_resource_has_a_policy_to_remove() {
        assert_eq!(resource_policy_name("rds"), Some("deckwatch-rds-connect"));
        assert_eq!(resource_policy_name("s3"), Some("deckwatch-s3-access"));
        assert_eq!(resource_policy_name("sqs"), Some("deckwatch-sqs-access"));
        assert_eq!(
            resource_policy_name("secretsmanager"),
            Some("deckwatch-secretsmanager-access")
        );
        assert_eq!(resource_policy_name("unknown"), None);
    }

    // The role is shared by every resource of the app; it may only go once
    // nothing at all is left on it.
    #[test]
    fn role_is_disposable_only_when_nothing_is_left() {
        let none: Vec<String> = vec![];
        assert!(role_is_disposable(&none, &none));
        assert!(!role_is_disposable(
            &["deckwatch-rds-connect".into()],
            &none
        ));
        assert!(!role_is_disposable(
            &none,
            &["arn:aws:iam::aws:policy/ReadOnlyAccess".into()]
        ));
    }

    // RDS's API default is 1 day of automated backups. The plugin's default
    // is 14 days, and it can never be configured to disable backups.
    #[test]
    fn backup_retention_defaults_to_14_days_and_is_clamped() {
        assert_eq!(parse_backup_retention_days(None), 14);
        assert_eq!(parse_backup_retention_days(Some("")), 14);
        assert_eq!(parse_backup_retention_days(Some("garbage")), 14);
        assert_eq!(
            parse_backup_retention_days(Some("0")),
            14,
            "never disable backups"
        );
        assert_eq!(parse_backup_retention_days(Some(" 7 ")), 7);
        assert_eq!(parse_backup_retention_days(Some("35")), 35);
        assert_eq!(parse_backup_retention_days(Some("90")), 35, "RDS maximum");
    }

    // Existing instances are only ever raised; disabled backups are surfaced
    // rather than re-enabled mid-reconcile (that can cause an outage).
    #[test]
    fn retention_action_only_raises_nonzero_retention() {
        assert_eq!(retention_action(1, 14), RetentionAction::Raise(14));
        assert_eq!(retention_action(13, 14), RetentionAction::Raise(14));
        assert_eq!(retention_action(14, 14), RetentionAction::Keep);
        assert_eq!(
            retention_action(30, 14),
            RetentionAction::Keep,
            "never lowered"
        );
        assert_eq!(retention_action(0, 14), RetentionAction::WarnDisabled);
    }

    #[test]
    fn final_snapshot_identifier_is_timestamped_and_valid() {
        assert_eq!(
            final_snapshot_identifier("atlas-db", "20261124T170503Z"),
            "atlas-db-final-20261124-170503"
        );
        // Unique per deletion, so a re-created instance can be deleted again.
        assert_ne!(
            final_snapshot_identifier("atlas-db", "20261124T170503Z"),
            final_snapshot_identifier("atlas-db", "20261125T090000Z")
        );
        // Never ends with a hyphen and stays within RDS's 255-char limit.
        let long = final_snapshot_identifier(&"a".repeat(300), "20261124T170503Z");
        assert!(long.len() <= 255 && !long.ends_with('-'));
    }

    #[test]
    fn xml_tag_values_returns_every_element_in_order() {
        let xml = "<PolicyNames><member>deckwatch-s3-access</member><member>deckwatch-sqs-access</member></PolicyNames>";
        assert_eq!(
            xml_tag_values(xml, "member"),
            vec!["deckwatch-s3-access", "deckwatch-sqs-access"]
        );
        assert!(xml_tag_values("<PolicyNames/>", "member").is_empty());
    }

    // A queue is only "empty" when every count is zero; an unparseable
    // response must never be mistaken for an empty queue.
    #[test]
    fn queue_message_count_sums_visible_inflight_and_delayed() {
        let xml = |a: u64, b: u64, c: u64| {
            format!(
                "<GetQueueAttributesResult>\
                 <Attribute><Name>ApproximateNumberOfMessages</Name><Value>{a}</Value></Attribute>\
                 <Attribute><Name>ApproximateNumberOfMessagesNotVisible</Name><Value>{b}</Value></Attribute>\
                 <Attribute><Name>ApproximateNumberOfMessagesDelayed</Name><Value>{c}</Value></Attribute>\
                 </GetQueueAttributesResult>"
            )
        };
        assert_eq!(queue_message_count(&xml(0, 0, 0)), Some(0));
        assert_eq!(queue_message_count(&xml(0, 2, 0)), Some(2));
        assert_eq!(queue_message_count(&xml(3, 1, 1)), Some(5));
        assert_eq!(queue_message_count("<Error>throttled</Error>"), None);
    }

    // ── S3 IAM policy wiring ──────────────────────────────────────────────────

    /// Resource ARNs from an IAM policy document, in statement order.
    fn policy_resources(doc: &str) -> Vec<String> {
        let v: serde_json::Value = serde_json::from_str(doc).expect("policy must be valid JSON");
        v["Statement"]
            .as_array()
            .expect("Statement array")
            .iter()
            .map(|s| s["Resource"].as_str().expect("string Resource").to_string())
            .collect()
    }

    #[test]
    fn aws_partition_by_region() {
        assert_eq!(aws_partition("us-gov-west-1"), "aws-us-gov");
        assert_eq!(aws_partition("us-gov-east-1"), "aws-us-gov");
        assert_eq!(aws_partition("cn-north-1"), "aws-cn");
        assert_eq!(aws_partition("us-east-1"), "aws");
        assert_eq!(aws_partition("eu-west-1"), "aws");
    }

    // A GovCloud bucket ARN is arn:aws-us-gov:s3:::<bucket>. The policy used to
    // hardcode arn:aws:s3:::, which never matches a GovCloud bucket.
    #[test]
    fn s3_policy_uses_govcloud_partition() {
        let doc = s3_access_policy_document("acme-atlas-artifacts", "us-gov-west-1");
        assert_eq!(
            policy_resources(&doc),
            vec![
                "arn:aws-us-gov:s3:::acme-atlas-artifacts/*",
                "arn:aws-us-gov:s3:::acme-atlas-artifacts",
            ]
        );
        assert!(!doc.contains("arn:aws:s3:::"));
    }

    #[test]
    fn s3_policy_commercial_partition_unchanged() {
        let doc = s3_access_policy_document("assets", "us-east-1");
        assert_eq!(
            policy_resources(&doc),
            vec!["arn:aws:s3:::assets/*", "arn:aws:s3:::assets"]
        );
        let v: serde_json::Value = serde_json::from_str(&doc).unwrap();
        assert_eq!(
            v["Statement"][0]["Action"],
            json!(["s3:GetObject", "s3:PutObject", "s3:DeleteObject"])
        );
        assert_eq!(v["Statement"][1]["Action"], json!("s3:ListBucket"));
    }

    /// Annotations on an `atlas/backend` deployment after its RDS and S3
    /// resources were provisioned by plugin v0.7.x, modelled on a real one.
    fn gov_atlas_backend_annotations() -> Vec<(&'static str, &'static str)> {
        vec![
            ("aws.deckwatch.io/app-name", "atlas"),
            ("aws.deckwatch.io/role-name", "atlas-atlas-rds"),
            ("deckwatch.io/aws-rds-db-name", "atlas"),
            (
                "deckwatch.io/aws-rds-endpoint",
                "atlas-db.czwkxlpc6i5c.us-gov-west-1.rds.amazonaws.com",
            ),
            ("deckwatch.io/aws-rds-engine", "postgres"),
            ("deckwatch.io/aws-s3-bucket", "acme-atlas-artifacts"),
            ("deckwatch.io/aws-s3-region", "us-gov-west-1"),
            ("rds.deckwatch.io/db-name", "atlas"),
            ("rds.deckwatch.io/enabled", "true"),
            ("rds.deckwatch.io/engine", "postgres"),
            ("rds.deckwatch.io/iam-auth", "true"),
            ("rds.deckwatch.io/identifier", "atlas-db"),
            ("rds.deckwatch.io/instance-class", "db.t3.micro"),
        ]
    }

    fn atlas_ctx(annotations: &[(&str, &str)]) -> PluginContext {
        PluginContext {
            namespace: "atlas".into(),
            deployment_name: "backend".into(),
            annotations: annotations
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            labels: [("app".to_string(), "backend".to_string())].into(),
            plugin_outputs: HashMap::new(),
            provisioned_resources: HashMap::new(),
            ..Default::default()
        }
    }

    // Regression: S3 was provisioned for an app, but its workload role never
    // got an S3 policy.
    //
    // Before: provision("s3") stamped only informational annotations, so apply()
    // saw S3 as disabled and never called attach_s3_policy.
    // After: provision("s3") also stamps s3_apply_annotations, so apply() attaches
    // a GovCloud-correct policy for the bucket to the role the pods' SA uses.
    #[test]
    fn gov_atlas_s3_policy_reaches_workload_role() {
        // Before the fix: the live annotations leave S3 disabled for apply().
        let before = AwsConfig::from_context(&atlas_ctx(&gov_atlas_backend_annotations()));
        assert!(
            before.s3.is_none(),
            "pre-fix annotations must reproduce the bug: apply() sees no S3 config"
        );

        // After the fix: provision("s3") additionally stamps these. The provision
        // request had bucket_name=acme-atlas-artifacts with an empty BUCKET_PREFIX.
        let role = rds_role_name("atlas", "atlas");
        let stamped = s3_apply_annotations("atlas", "acme-atlas-artifacts", "us-gov-west-1", &role);
        let mut anns: HashMap<&str, &str> = gov_atlas_backend_annotations().into_iter().collect();
        anns.extend(stamped.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let pairs: Vec<(&str, &str)> = anns.into_iter().collect();
        let c = atlas_ctx(&pairs);
        let cfg = AwsConfig::from_context(&c);

        // Same role and SA the pods already use — no second identity is created.
        assert_eq!(cfg.role_name, "atlas-atlas-rds");
        assert_eq!(workload_sa_name(&cfg.app_name), "atlas-aws-sa");

        let s3 = cfg.s3.expect("apply() must now see S3 as enabled");
        assert_eq!(s3.region, "us-gov-west-1");

        // apply_with_aws calls attach_s3_policy(role, BUCKET_PREFIX + bucket, s3.region).
        let bucket_prefix = "";
        let full_bucket = format!("{bucket_prefix}{}", s3.bucket_name);
        assert_eq!(full_bucket, "acme-atlas-artifacts");
        assert_eq!(
            policy_resources(&s3_access_policy_document(&full_bucket, &s3.region)),
            vec![
                "arn:aws-us-gov:s3:::acme-atlas-artifacts/*",
                "arn:aws-us-gov:s3:::acme-atlas-artifacts",
            ]
        );

        let result = apply_inner(&c, bucket_prefix);
        assert_eq!(find_env(&result, "S3_BUCKET"), Some("acme-atlas-artifacts"));
        assert_eq!(find_env(&result, "S3_REGION"), Some("us-gov-west-1"));
        // RDS config is unaffected by the merged annotations.
        assert_eq!(find_env(&result, "POSTGRES_USER"), Some("atlas"));
    }

    // provision() stamps the bucket name without BUCKET_PREFIX; apply() adds it.
    #[test]
    fn s3_apply_annotations_do_not_double_bucket_prefix() {
        let anns = s3_apply_annotations("atlas", "atlas-artifacts", "us-gov-west-1", "r");
        let pairs: Vec<(&str, &str)> = anns.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let result = apply_inner(&ctx(&pairs), "acme-");
        assert_eq!(find_env(&result, "S3_BUCKET"), Some("acme-atlas-artifacts"));
    }

    // RDS and S3 provisioning stamp the same app/role annotations, so the merge
    // order deckwatch applies them in cannot point apply() at a different role.
    #[test]
    fn rds_and_s3_annotations_agree_on_role() {
        let role = rds_role_name("atlas", "atlas");
        let rds = rds_apply_annotations(
            "atlas",
            "atlas-db",
            "postgres",
            "db.t3.micro",
            "atlas",
            true,
            &role,
        );
        let s3 = s3_apply_annotations("atlas", "acme-atlas-artifacts", "us-gov-west-1", &role);
        for key in ["aws.deckwatch.io/app-name", "aws.deckwatch.io/role-name"] {
            assert_eq!(rds.get(key), s3.get(key), "{key} must match");
        }
    }

    // 12. MySQL engine → DB_PORT=3306.
    #[test]
    fn mysql_port_3306() {
        let result = apply_inner(
            &ctx(&[
                ("rds.deckwatch.io/enabled", "true"),
                ("rds.deckwatch.io/engine", "mysql"),
            ]),
            "",
        );
        assert_eq!(find_env(&result, "DB_PORT"), Some("3306"));
    }

    // 13. outputs["role_arn"] is always present (empty placeholder on host target).
    #[test]
    fn outputs_contains_role_arn_placeholder() {
        let result = apply_inner(&ctx(&[("aws.deckwatch.io/enabled", "true")]), "");
        assert!(
            result.outputs.contains_key("role_arn"),
            "outputs must always contain 'role_arn'"
        );
    }

    // 14. rds_resource() declares the expected fields — catches metadata() regressions.
    #[test]
    fn rds_resource_has_required_fields() {
        let r = rds_resource();
        assert_eq!(r.id, "rds");
        assert!(r.singleton, "RDS must be singleton");
        assert!(
            !r.fields.is_empty(),
            "RDS resource must declare form fields"
        );
        assert!(
            !r.output_keys.is_empty(),
            "RDS resource must declare output env var keys"
        );
        assert!(
            r.output_keys.iter().any(|k| k == "DB_HOST"),
            "DB_HOST must be in output_keys"
        );
    }

    // 15. s3_resource() declares the expected fields.
    #[test]
    fn s3_resource_has_required_fields() {
        let r = s3_resource();
        assert_eq!(r.id, "s3");
        assert!(r.singleton, "S3 must be singleton");
        assert!(!r.fields.is_empty(), "S3 resource must declare form fields");
        assert!(
            !r.output_keys.is_empty(),
            "S3 resource must declare output env var keys"
        );
        assert!(
            r.output_keys.iter().any(|k| k == "S3_BUCKET"),
            "S3_BUCKET must be in output_keys"
        );
    }

    // ── New: SQS ─────────────────────────────────────────────────────────────

    #[test]
    fn sqs_enabled_sets_queue_name_env_var() {
        let result = apply_inner(
            &ctx(&[
                ("sqs.deckwatch.io/enabled", "true"),
                ("sqs.deckwatch.io/queue-name", "my-jobs"),
            ]),
            "",
        );
        assert_eq!(find_env(&result, "QUEUE_NAME"), Some("my-jobs"));
        assert!(
            result.wants_service_account.is_none(),
            "SA not requested in apply_inner"
        );
    }

    #[test]
    fn sqs_fifo_adds_suffix_to_queue_name() {
        let result = apply_inner(
            &ctx(&[
                ("sqs.deckwatch.io/enabled", "true"),
                ("sqs.deckwatch.io/queue-name", "my-jobs"),
                ("sqs.deckwatch.io/fifo", "true"),
            ]),
            "",
        );
        assert_eq!(find_env(&result, "QUEUE_NAME"), Some("my-jobs.fifo"));
    }

    #[test]
    fn sqs_defaults_queue_name() {
        let c = ctx(&[("sqs.deckwatch.io/enabled", "true")]);
        let cfg = AwsConfig::from_context(&c);
        let sqs = cfg.sqs.unwrap();
        assert_eq!(sqs.queue_name, "production-my-app-queue");
    }

    #[test]
    fn sqs_resource_has_required_fields() {
        let r = sqs_resource();
        assert_eq!(r.id, "sqs");
        assert!(r.singleton);
        assert!(r.output_keys.iter().any(|k| k == "QUEUE_URL"));
        assert!(r.output_keys.iter().any(|k| k == "QUEUE_NAME"));
    }

    // ── New: ECR ─────────────────────────────────────────────────────────────

    #[test]
    fn ecr_annotation_sets_enabled_flag() {
        let c = ctx(&[("ecr.deckwatch.io/enabled", "true")]);
        let cfg = AwsConfig::from_context(&c);
        assert!(cfg.ecr_enabled);
        assert!(cfg.enabled, "aws must be enabled when ecr is enabled");
    }

    // ── New: Secrets Manager ──────────────────────────────────────────────────

    #[test]
    fn secretsmanager_arns_parsed() {
        let c = ctx(&[(
            "secretsmanager.deckwatch.io/secret-arns",
            "arn:aws:secretsmanager:us-east-1:123:secret:a,arn:aws:secretsmanager:us-east-1:123:secret:b",
        )]);
        let cfg = AwsConfig::from_context(&c);
        let sm = cfg.secretsmanager.unwrap();
        assert_eq!(sm.secret_arns.len(), 2);
        assert!(!sm.create_secret);
    }

    #[test]
    fn secretsmanager_create_sets_sm_secret_name_env() {
        let result = apply_inner(
            &ctx(&[
                ("secretsmanager.deckwatch.io/enabled", "true"),
                ("secretsmanager.deckwatch.io/secret-name", "my-secret"),
            ]),
            "",
        );
        assert_eq!(find_env(&result, "SM_SECRET_NAME"), Some("my-secret"));
    }

    #[test]
    fn secretsmanager_resource_has_required_fields() {
        let r = secretsmanager_resource();
        assert_eq!(r.id, "secretsmanager");
        assert!(r.singleton);
        assert!(r.output_keys.iter().any(|k| k == "SM_SECRET_ARN"));
    }

    // ── IAM database user bootstrap ──────────────────────────────────────────

    #[test]
    fn bootstrap_sql_creates_iam_user_idempotently() {
        let sql = bootstrap_sql("radiation-db", "radiation").unwrap();
        assert!(sql.contains("WHERE rolname = 'radiation-db'"));
        assert!(sql.contains(r#"CREATE ROLE "radiation-db" WITH LOGIN;"#));
        assert!(sql.contains(r#"GRANT rds_iam TO "radiation-db";"#));
        assert!(sql.contains(r#"ON DATABASE "radiation" TO "radiation-db";"#));
        assert!(sql.contains(r#"ON SCHEMA public TO "radiation-db";"#));
        assert!(
            !sql.contains("PASSWORD"),
            "IAM users must not get a password"
        );
    }

    #[test]
    fn bootstrap_sql_rejects_unsafe_identifiers() {
        for user in ["", "Robert", "a\"; DROP ROLE x; --", "a'b", &"a".repeat(64)] {
            assert!(
                bootstrap_sql(user, "app").is_err(),
                "user {user:?} must be rejected"
            );
        }
        for db in ["", "1app", "app-db", "app\"x", &"a".repeat(64)] {
            assert!(
                bootstrap_sql("app", db).is_err(),
                "db {db:?} must be rejected"
            );
        }
        assert!(bootstrap_sql("my-app-2", "App_db1").is_ok());
    }

    fn sample_bootstrap() -> Vec<serde_json::Value> {
        let sql = bootstrap_sql("radiation-db", "radiation").unwrap();
        db_bootstrap_manifests(&BootstrapSpec {
            namespace: "rad",
            app: "radiation-db",
            role_arn: "arn:aws-us-gov:iam::123456789012:role/deckwatch-plugin/rad-radiation-db-rds-bootstrap",
            master_secret_arn: "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:rds!db-abc",
            region: "us-gov-west-1",
            host: "rad-radiation-db.example.rds.amazonaws.com",
            port: "5432",
            db_name: "radiation",
            sql: &sql,
            awscli_image: "amazon/aws-cli:test",
            psql_image: "postgres:test",
        })
    }

    #[test]
    fn bootstrap_emits_dedicated_irsa_sa_and_job() {
        let out = sample_bootstrap();
        assert_eq!(out.len(), 2);
        let (sa, job) = (&out[0], &out[1]);

        assert_eq!(sa["kind"], "ServiceAccount");
        assert_eq!(sa["metadata"]["name"], "radiation-db-db-bootstrap");
        assert_eq!(sa["metadata"]["namespace"], "rad");
        assert!(sa["metadata"]["annotations"]["eks.amazonaws.com/role-arn"]
            .as_str()
            .unwrap()
            .ends_with("/rad-radiation-db-rds-bootstrap"));

        assert_eq!(job["apiVersion"], "batch/v1");
        assert_eq!(job["kind"], "Job");
        let job_name = job["metadata"]["name"].as_str().unwrap();
        assert!(
            job_name.starts_with("radiation-db-db-bootstrap-"),
            "{job_name}"
        );
        let pod = &job["spec"]["template"]["spec"];
        // Runs as the bootstrap SA, never the workload SA (which must not be
        // able to read the master secret).
        assert_eq!(pod["serviceAccountName"], "radiation-db-db-bootstrap");
        assert_eq!(pod["restartPolicy"], "Never");
        assert_eq!(pod["volumes"][0]["emptyDir"]["medium"], "Memory");
        assert!(job["spec"]["ttlSecondsAfterFinished"].is_number());
    }

    #[test]
    fn bootstrap_job_wires_secret_and_connection_without_embedding_credentials() {
        let out = sample_bootstrap();
        let pod = &out[1]["spec"]["template"]["spec"];
        let env = |c: &serde_json::Value, k: &str| -> Option<String> {
            c["env"].as_array()?.iter().find(|e| e["name"] == k)?["value"]
                .as_str()
                .map(String::from)
        };

        let init = &pod["initContainers"][0];
        assert_eq!(init["image"], "amazon/aws-cli:test");
        assert_eq!(
            env(init, "MASTER_SECRET_ARN").as_deref(),
            Some("arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:rds!db-abc")
        );

        let main = &pod["containers"][0];
        assert_eq!(main["image"], "postgres:test");
        assert_eq!(
            env(main, "PGHOST").as_deref(),
            Some("rad-radiation-db.example.rds.amazonaws.com")
        );
        assert_eq!(env(main, "PGDATABASE").as_deref(), Some("radiation"));
        assert_eq!(env(main, "PGSSLMODE").as_deref(), Some("require"));
        assert!(env(main, "BOOTSTRAP_SQL")
            .unwrap()
            .contains("GRANT rds_iam"));
        assert!(
            env(main, "PGPASSWORD").is_none(),
            "password is read at runtime, never set in the spec"
        );

        // The secret is only ever referenced by ARN; nothing secret-shaped is
        // serialized into the manifests.
        let all = serde_json::to_string(&out).unwrap();
        assert!(!all.to_lowercase().contains("\"password\":"));
        assert!(!all.contains("\"kind\":\"Secret\""));
    }

    /// What the kubelet does to container command/env values: `$$` becomes
    /// `$`; `$(VAR)` would be substituted, but none of ours resolve.
    fn k8s_expand(s: &str) -> String {
        s.replace("$$", "$")
    }

    #[test]
    fn bootstrap_values_survive_kubernetes_variable_expansion() {
        let sql = bootstrap_sql("radiation-db", "radiation").unwrap();
        assert!(sql.contains("DO $$"));
        let out = sample_bootstrap();
        let pod = &out[1]["spec"]["template"]["spec"];
        let env_sql = pod["containers"][0]["env"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "BOOTSTRAP_SQL")
            .unwrap()["value"]
            .as_str()
            .unwrap()
            .to_string();
        // Unescaped, Postgres received "DO $" and failed with a syntax error.
        assert_eq!(k8s_expand(&env_sql), sql);

        let script = k8s_expand(pod["containers"][0]["command"][2].as_str().unwrap());
        assert!(script.contains(r#""$BOOTSTRAP_SQL""#));
        assert!(script.contains("PGPASSWORD=$(sed"));
        let init = k8s_expand(pod["initContainers"][0]["command"][2].as_str().unwrap());
        assert!(init.contains(r#""$MASTER_SECRET_ARN""#));
    }

    #[test]
    fn bootstrap_job_name_tracks_spec_and_fits_limit() {
        let a = sample_bootstrap();
        let b = sample_bootstrap();
        assert_eq!(
            a[1]["metadata"]["name"], b[1]["metadata"]["name"],
            "stable for identical spec"
        );

        let sql = bootstrap_sql("radiation-db", "radiation").unwrap();
        let changed = db_bootstrap_manifests(&BootstrapSpec {
            namespace: "rad",
            app: "radiation-db",
            role_arn: "arn:aws-us-gov:iam::123456789012:role/deckwatch-plugin/rad-radiation-db-rds-bootstrap",
            master_secret_arn: "arn:aws-us-gov:secretsmanager:us-gov-west-1:123456789012:secret:rds!db-abc",
            region: "us-gov-west-1",
            host: "rad-radiation-db.example.rds.amazonaws.com",
            port: "5432",
            db_name: "radiation",
            sql: &sql,
            awscli_image: "amazon/aws-cli:test",
            psql_image: "postgres:other",
        });
        assert_ne!(
            a[1]["metadata"]["name"], changed[1]["metadata"]["name"],
            "new spec, new Job"
        );
        // The SA name is unaffected by spec changes.
        assert_eq!(a[0]["metadata"]["name"], changed[0]["metadata"]["name"]);

        let long_app = "a".repeat(53);
        let name = bootstrap_job_name(&long_app, &serde_json::json!({}));
        assert!(name.len() <= 63, "{} chars: {name}", name.len());
        assert!(!name.contains("--"));
    }

    // ── No-op write detection (#46) ───────────────────────────────────────────

    fn pairs(v: &[(&str, &str)]) -> Tags {
        v.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn tags_satisfied_needs_every_desired_key_with_the_same_value() {
        let existing = pairs(&[
            ("deckwatch.io/application", "atlas"),
            ("Team", "platform"),
            ("SetBySomeoneElse", "x"),
        ]);
        assert!(tags_satisfied(&existing, &pairs(&[("Team", "platform")])));
        assert!(tags_satisfied(&existing, &[]), "nothing desired");
        assert!(
            !tags_satisfied(&existing, &pairs(&[("Team", "rad")])),
            "value differs"
        );
        assert!(
            !tags_satisfied(&existing, &pairs(&[("CostCenter", "1")])),
            "key missing"
        );
        assert!(!tags_satisfied(&[], &pairs(&[("Team", "platform")])));
    }

    #[test]
    fn iam_role_tags_reads_only_the_roles_tag_list() {
        let xml = "<GetRoleResponse><GetRoleResult><Role><Path>/deckwatch-plugin/</Path>\
            <AssumeRolePolicyDocument>%7B%7D</AssumeRolePolicyDocument>\
            <Tags><member><Key>deckwatch.io/managed-by</Key><Value>deckwatch-plugin-aws</Value></member>\
            <member><Key>Team</Key><Value>a &amp; b</Value></member></Tags>\
            </Role></GetRoleResult><ResponseMetadata><member><Key>not-a-tag</Key><Value>x</Value>\
            </member></ResponseMetadata></GetRoleResponse>";
        assert_eq!(
            iam_role_tags(xml),
            pairs(&[
                ("deckwatch.io/managed-by", "deckwatch-plugin-aws"),
                ("Team", "a & b")
            ])
        );
        assert!(iam_role_tags("<Role><RoleName>r</RoleName></Role>").is_empty());
    }

    #[test]
    fn rds_instance_tags_reads_the_tag_list() {
        let xml = "<DBInstance><DBInstanceIdentifier>db</DBInstanceIdentifier><TagList>\
            <Tag><Key>deckwatch.io/application</Key><Value>shop</Value></Tag>\
            <Tag><Key>Team</Key><Value>platform</Value></Tag></TagList></DBInstance>";
        assert_eq!(
            rds_instance_tags(xml),
            pairs(&[("deckwatch.io/application", "shop"), ("Team", "platform")])
        );
        assert!(rds_instance_tags("<DBInstance><TagList/></DBInstance>").is_empty());
    }

    #[test]
    fn sqs_list_queue_tags_parse_as_tag_pairs() {
        let xml = "<ListQueueTagsResponse><ListQueueTagsResult><Tag><Key>Team</Key>\
            <Value>platform</Value></Tag></ListQueueTagsResult></ListQueueTagsResponse>";
        assert_eq!(xml_tag_pairs(xml, "Tag"), pairs(&[("Team", "platform")]));
    }

    #[test]
    fn secret_tags_parse_describe_secret_json() {
        let json = r#"{ "ARN": "arn:aws:secretsmanager:us-east-1:1:secret:x-AbCdEf", "Name": "x",
            "Tags": [ { "Key": "Team", "Value": "platform" }, { "Key": "Empty" } ] }"#;
        assert_eq!(
            secret_tags(json),
            pairs(&[("Team", "platform"), ("Empty", "")])
        );
        assert!(secret_tags(r#"{"ARN":"a"}"#).is_empty());
        assert!(secret_tags("not json").is_empty());
    }

    #[test]
    fn percent_decode_handles_iam_encoding() {
        assert_eq!(
            percent_decode("%7B%22a%22%3A%22b/%2A%22%7D"),
            r#"{"a":"b/*"}"#
        );
        assert_eq!(percent_decode("caf%C3%A9"), "café");
        assert_eq!(percent_decode("100%"), "100%", "trailing % kept");
        assert_eq!(percent_decode("%zz%2"), "%zz%2", "invalid escapes kept");
        assert_eq!(percent_decode("a+b"), "a+b", "+ isn't a space in RFC 3986");
        assert_eq!(
            percent_decode("%é"),
            "%é",
            "multi-byte char after % doesn't panic"
        );
    }

    #[test]
    fn iam_policy_matches_compares_parsed_json() {
        let desired = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"}]}"#;
        // As IAM and moto return it: URL-encoded, with `*` as %2A.
        let encoded = "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3AGetObject%22%2C%22Resource%22%3A%22arn%3Aaws%3As3%3A%3A%3Ab/%2A%22%7D%5D%7D";
        assert!(iam_policy_matches(encoded, desired));
        // Whitespace and key order don't matter, and XML escaping is undone.
        let reordered = r#"{ "Statement": [ { "Resource": "arn:aws:s3:::b/*", "Action": "s3:GetObject", "Effect": "Allow" } ], "Version": "2012-10-17" }"#;
        assert!(iam_policy_matches(reordered, desired));
        assert!(iam_policy_matches(&desired.replace('"', "&quot;"), desired));
        // A different resource, or anything unparseable, is a mismatch.
        assert!(!iam_policy_matches(
            &encoded.replace("b/%2A", "c/%2A"),
            desired
        ));
        assert!(!iam_policy_matches("%7Bnot-json", desired));
        assert!(!iam_policy_matches("", desired));
    }

    #[test]
    fn s3_versioning_enabled_reads_the_status() {
        let doc = |status: &str| {
            format!(
                r#"<VersioningConfiguration xmlns="x"><Status>{status}</Status></VersioningConfiguration>"#
            )
        };
        assert!(s3_versioning_enabled(&doc("Enabled")));
        assert!(!s3_versioning_enabled(&doc("Suspended")));
        assert!(
            !s3_versioning_enabled(r#"<VersioningConfiguration xmlns="x"/>"#),
            "never set"
        );
    }

    #[test]
    fn s3_public_access_fully_blocked_needs_all_four_flags() {
        let all = "<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls>\
            <IgnorePublicAcls>true</IgnorePublicAcls><BlockPublicPolicy>true</BlockPublicPolicy>\
            <RestrictPublicBuckets>true</RestrictPublicBuckets></PublicAccessBlockConfiguration>";
        assert!(s3_public_access_fully_blocked(all));
        assert!(!s3_public_access_fully_blocked(
            &all.replace("<BlockPublicPolicy>true", "<BlockPublicPolicy>false")
        ));
        assert!(
            !s3_public_access_fully_blocked(
                &all.replace("<RestrictPublicBuckets>true</RestrictPublicBuckets>", "")
            ),
            "flag missing"
        );
    }

    #[test]
    fn s3_lifecycle_has_expiry_rule_matches_only_the_plugins_rule() {
        let rule = |id: &str, status: &str, days: u32| {
            format!("<Rule><ID>{id}</ID><Status>{status}</Status><Filter></Filter><Expiration><Days>{days}</Days></Expiration></Rule>")
        };
        let doc = |rules: &str| format!("<LifecycleConfiguration>{rules}</LifecycleConfiguration>");
        let ours = |status: &str, days: u32| rule(S3_LIFECYCLE_RULE_ID, status, days);
        assert!(s3_lifecycle_has_expiry_rule(&doc(&ours("Enabled", 30)), 30));
        assert!(
            !s3_lifecycle_has_expiry_rule(&doc(&ours("Enabled", 7)), 30),
            "days differ"
        );
        assert!(!s3_lifecycle_has_expiry_rule(
            &doc(&ours("Disabled", 30)),
            30
        ));
        assert!(!s3_lifecycle_has_expiry_rule(
            &doc(&rule("other", "Enabled", 30)),
            30
        ));
        let with_other_rule = format!("{}{}", rule("archive", "Enabled", 365), ours("Enabled", 30));
        assert!(s3_lifecycle_has_expiry_rule(&doc(&with_other_rule), 30));
        // A transition's Days must not be read as the expiration's.
        let transition = format!(
            "<Rule><ID>{S3_LIFECYCLE_RULE_ID}</ID><Status>Enabled</Status>\
             <Transition><Days>30</Days></Transition><Expiration><Days>90</Days></Expiration></Rule>"
        );
        assert!(!s3_lifecycle_has_expiry_rule(&doc(&transition), 30));
    }

    // ── One resource prefix (#43) ─────────────────────────────────────────────

    #[test]
    fn s3_prefix_is_valid_follows_bucket_naming_rules() {
        for ok in ["acme-dw-", "myorg.", "dw", "1st-"] {
            assert!(s3_prefix_is_valid(ok), "{ok}");
        }
        for bad in ["", "K2-", "k2_dw-", "-k2", ".k2", "k2 dw"] {
            assert!(!s3_prefix_is_valid(bad), "{bad:?}");
        }
    }

    #[test]
    fn s3_bucket_names_prefer_bucket_prefix_then_resource_prefix() {
        let names = |a: &str, b: &str| (a.to_string(), b.to_string());
        // BUCKET_PREFIX (deprecated) still wins, exactly as before 0.8.1.
        assert_eq!(
            s3_bucket_names("assets", "myorg-", "acme-dw-"),
            names("myorg-assets", "myorg-assets")
        );
        // Otherwise new buckets get RESOURCE_NAME_PREFIX, and an existing
        // bucket keeps its bare name.
        assert_eq!(
            s3_bucket_names("assets", "", "acme-dw-"),
            names("acme-dw-assets", "assets")
        );
        assert_eq!(
            s3_bucket_names("acme-dw-assets", "", "acme-dw-"),
            names("acme-dw-assets", "acme-dw-assets"),
            "already prefixed"
        );
        assert_eq!(
            s3_bucket_names("assets", "", "K2_DW_"),
            names("assets", "assets"),
            "a prefix S3 can't use isn't applied to buckets"
        );
        assert_eq!(s3_bucket_names("assets", "", ""), names("assets", "assets"));
    }

    /// The pair `s3_bucket_names` hands `resolve_resource_name`, resolved with
    /// an `exists` that answers like `s3::bucket_exists` would, and a record of
    /// every bucket it was asked about.
    fn resolve_bucket(
        base: &str,
        bucket_prefix: &str,
        resource_prefix: &str,
        exists: impl Fn(&str) -> Result<bool, String>,
    ) -> (ResolvedName, Vec<String>) {
        let (candidate, legacy) = s3_bucket_names(base, bucket_prefix, resource_prefix);
        let mut probed = Vec::new();
        let chosen = resolve_resource_name(&candidate, &legacy, |b| {
            probed.push(b.to_string());
            exists(b)
        });
        (chosen, probed)
    }

    /// #62: with RESOURCE_NAME_PREFIX set and BUCKET_PREFIX empty, an app whose
    /// bucket predates the prefix keeps it — and the plugin has to probe for it
    /// to find that out, including when the bucket has no tag set, which is
    /// what production had. `s3::bucket_exists` maps GetBucketTagging's
    /// `NoSuchTagSet` to "exists", so an untagged bucket is indistinguishable
    /// here; what matters is that the probe is made at all.
    #[test]
    fn an_existing_bucket_is_probed_for_and_kept_under_the_prefix() {
        let (chosen, probed) = resolve_bucket("atlas-artifacts", "", "acme-dw-", |b| {
            // Only the unprefixed bucket exists; it carries no tags, which
            // bucket_exists still reports as Ok(true).
            Ok(b == "atlas-artifacts")
        });
        assert_eq!(chosen, resolved("atlas-artifacts", true));
        assert_eq!(
            probed,
            ["acme-dw-atlas-artifacts", "atlas-artifacts"],
            "both names are probed, candidate first"
        );
    }

    /// The incident itself, now defused: when neither probe can answer — in
    /// production every `GetBucketTagging` came back `403
    /// SignatureDoesNotMatch`, because the sub-resource query was signed
    /// without its `=` — the resolver no longer falls back to the candidate.
    /// Creating `<prefix><live bucket>` beside four buckets in use is what
    /// #62 did with exactly this input; the plugin now keeps the name the
    /// bucket already had and says why.
    #[test]
    fn a_failed_probe_no_longer_creates_the_double_prefixed_bucket() {
        let (chosen, probed) = resolve_bucket("atlas-artifacts", "", "acme-dw-", |_| {
            Err("S3 GetBucketTagging error 403 [SignatureDoesNotMatch]: ...".into())
        });
        assert_eq!(
            chosen.name, "atlas-artifacts",
            "the double-prefixed bucket of #62 must not be named"
        );
        assert!(
            !chosen.kept_existing,
            "nothing was established, so nothing is claimed to have been kept"
        );
        let warning = chosen.warning.expect("an unanswerable probe is surfaced");
        assert!(warning.contains("acme-dw-atlas-artifacts"), "{warning}");
        assert!(warning.contains("SignatureDoesNotMatch"), "{warning}");
        assert_eq!(
            probed.len(),
            2,
            "both probes were attempted and both failed"
        );
    }

    /// While the deprecated BUCKET_PREFIX is set, both names are the prefixed
    /// one on purpose (0.8.0 behaviour), so there is nothing to resolve and no
    /// probe to make.
    #[test]
    fn bucket_prefix_names_the_bucket_without_any_probe() {
        let (chosen, probed) = resolve_bucket("assets", "myorg-", "acme-dw-", |_| {
            panic!("BUCKET_PREFIX leaves nothing to probe for")
        });
        assert_eq!(chosen, resolved("myorg-assets", false));
        assert!(probed.is_empty());
    }

    /// A resolution both probes answered, so there is nothing to warn about.
    fn resolved(name: &str, kept_existing: bool) -> ResolvedName {
        ResolvedName {
            name: name.into(),
            kept_existing,
            warning: None,
        }
    }

    #[test]
    fn resolve_resource_name_keeps_existing_resources() {
        // Same name: nothing to check.
        let mut calls = Vec::new();
        let r = resolve_resource_name("acme-dw-q", "acme-dw-q", |n| {
            calls.push(n.to_string());
            Ok(true)
        });
        assert_eq!(r, resolved("acme-dw-q", false));
        assert!(calls.is_empty());

        // The prefixed name exists: use it, without looking up the old one.
        let mut calls = Vec::new();
        let r = resolve_resource_name("acme-dw-q", "q", |n| {
            calls.push(n.to_string());
            Ok(true)
        });
        assert_eq!(r, resolved("acme-dw-q", false));
        assert_eq!(calls, ["acme-dw-q"]);

        // Only the old, unprefixed name exists: keep it.
        let r = resolve_resource_name("acme-dw-q", "q", |n| Ok(n == "q"));
        assert_eq!(r, resolved("q", true));

        // Nothing exists yet: the new resource gets the prefix.
        let r = resolve_resource_name("acme-dw-q", "q", |_| Ok(false));
        assert_eq!(r, resolved("acme-dw-q", false));
    }

    /// `resolve_resource_name` with a record of the names it probed, in order.
    fn resolve_recording(
        candidate: &str,
        legacy: &str,
        exists: impl Fn(&str) -> Result<bool, String>,
    ) -> (ResolvedName, Vec<String>) {
        let mut probed = Vec::new();
        let chosen = resolve_resource_name(candidate, legacy, |n| {
            probed.push(n.to_string());
            exists(n)
        });
        (chosen, probed)
    }

    const DENIED: &str = "AccessDenied";

    /// The whole point of #62's second line of defence: a probe that *failed*
    /// is not a resource that *doesn't exist*. With nothing established about
    /// either name, the plugin keeps the name already in use rather than
    /// create a second resource beside one that may be live.
    #[test]
    fn an_indeterminate_legacy_probe_never_creates_a_duplicate() {
        let (chosen, probed) = resolve_recording("p-b", "b", |_| Err(DENIED.into()));
        assert_eq!(chosen.name, "b", "the name the resource already had");
        assert!(!chosen.kept_existing);
        let warning = chosen.warning.expect("the operator is told");
        assert!(
            warning.contains("'p-b'") && warning.contains("'b'"),
            "{warning}"
        );
        assert!(warning.contains(DENIED), "{warning}");
        assert_eq!(probed, ["p-b", "b"], "candidate first, then legacy");

        // Same when only the legacy probe fails but the candidate's answer was
        // itself indeterminate, e.g. a transient failure hitting both names.
        let (chosen, _) = resolve_recording("p-b", "b", |n| {
            if n == "p-b" {
                Err("S3 GetBucketTagging HTTP error: connection reset".into())
            } else {
                Err(DENIED.into())
            }
        });
        assert_eq!(chosen.name, "b");
        assert!(chosen.warning.is_some());
    }

    /// The contract for a plugin role scoped to `<prefix>*`, which is why a
    /// blanket fail-closed is wrong: the role *can* read the prefixed name and
    /// *cannot* read the unprefixed one. A definitive `Ok(false)` on the
    /// candidate is the evidence that the credentials work, so an
    /// unanswerable legacy probe means "out of scope", not "broken", and the
    /// prefix is adopted — with a warning naming the name that went
    /// unchecked, since it is still a judgement call.
    #[test]
    fn a_prefix_scoped_role_still_adopts_the_prefix() {
        let (chosen, probed) = resolve_recording("p-b", "b", |n| {
            if n == "p-b" {
                Ok(false) // in scope, and S3 says it isn't there
            } else {
                Err(DENIED.into()) // out of scope: the role can't look
            }
        });
        assert_eq!(chosen.name, "p-b", "the prefix is adopted");
        assert!(!chosen.kept_existing);
        let warning = chosen.warning.expect("the unchecked name is surfaced");
        assert!(warning.contains("'b'"), "{warning}");
        assert!(warning.contains(DENIED), "{warning}");
        assert_eq!(probed, ["p-b", "b"]);
    }

    /// An indeterminate candidate doesn't block anything on its own: the
    /// caller's create is idempotent for resources we own, and a legacy name
    /// the service accounts for either keeps the resource or frees the name.
    #[test]
    fn an_indeterminate_candidate_defers_to_whatever_the_legacy_probe_says() {
        let (chosen, probed) = resolve_recording("p-b", "b", |n| {
            if n == "p-b" {
                Err(DENIED.into())
            } else {
                Ok(true)
            }
        });
        assert_eq!(
            chosen,
            resolved("b", true),
            "a resource we can see beats one we can't"
        );
        assert_eq!(probed, ["p-b", "b"]);

        let (chosen, _) = resolve_recording("p-b", "b", |n| {
            if n == "p-b" {
                Err(DENIED.into())
            } else {
                Ok(false)
            }
        });
        assert_eq!(
            chosen,
            resolved("p-b", false),
            "the legacy name is definitively free, so nothing can be duplicated"
        );
    }

    /// Absence reaches the resolver differently from each service, and all
    /// three must mean the same thing to it: `Ok(false)` for that service's
    /// definitive not-found answer and `Err` for everything else. The clients
    /// are `#[cfg(target_arch = "wasm32")]` so they can't be called here;
    /// these closures restate their arms over the real error strings
    /// (`is_missing_queue_error` is the client's own matcher), which pins the
    /// contract both sides depend on.
    #[test]
    fn each_services_absence_creates_and_its_denial_does_not() {
        type Classify = fn(&str) -> Result<bool, String>;
        let services: [(&str, Classify, &str, &[&str]); 3] = [
            (
                // s3::bucket_exists
                "S3",
                |e| {
                    if e.contains("NoSuchTagSet") {
                        Ok(true)
                    } else if e.contains("NoSuchBucket") {
                        Ok(false)
                    } else {
                        Err(e.to_string())
                    }
                },
                "S3 GetBucketTagging error 404 [NoSuchBucket]: The specified bucket does not exist",
                &[
                    "S3 GetBucketTagging error 403 [AccessDenied]: Access Denied",
                    "S3 GetBucketTagging error 403 [SignatureDoesNotMatch]: ...",
                    "S3 GetBucketTagging error 301 [PermanentRedirect]: ...",
                    "S3 GetBucketTagging HTTP error: connection reset",
                ],
            ),
            (
                // sqs::queue_exists, via get_queue_url
                "SQS",
                |e| {
                    if is_missing_queue_error(e) {
                        Ok(false)
                    } else {
                        Err(e.to_string())
                    }
                },
                "SQS error 400 [AWS.SimpleQueueService.NonExistentQueue]: ...",
                &["SQS error 403 [AccessDenied]: ..."],
            ),
            (
                // secretsmanager::secret_exists, via describe_secret
                "Secrets Manager",
                |e| {
                    if e.contains("ResourceNotFoundException") {
                        Ok(false)
                    } else {
                        Err(e.to_string())
                    }
                },
                "Secrets Manager error 400 [ResourceNotFoundException]: ...",
                &["Secrets Manager error 400 [AccessDeniedException]: ..."],
            ),
        ];

        for (service, classify, not_found, denials) in services {
            let (chosen, probed) = resolve_recording("p-r", "r", |_| classify(not_found));
            assert_eq!(
                chosen,
                resolved("p-r", false),
                "{service}: a definitive absence creates under the prefix"
            );
            assert_eq!(probed, ["p-r", "r"], "{service}");

            for denial in denials {
                let (chosen, _) = resolve_recording("p-r", "r", |_| classify(denial));
                assert_eq!(
                    chosen.name, "r",
                    "{service}: {denial} must not name a new resource"
                );
                assert!(chosen.warning.is_some(), "{service}: {denial} is surfaced");
            }
        }

        // The older SQS spelling is the same definitive answer.
        assert!(is_missing_queue_error(
            "SQS error 400 [QueueDoesNotExist]: ..."
        ));
    }

    /// The probe budget the doc comment promises, which is also what keeps
    /// reconciles cheap: nothing when the names are equal, one probe when the
    /// candidate is there, two at most — ever.
    #[test]
    fn the_resolver_probes_at_most_twice_candidate_first() {
        let (chosen, probed) = resolve_recording("p-b", "p-b", |_| {
            panic!("an equal pair leaves nothing to resolve")
        });
        assert_eq!(chosen, resolved("p-b", false));
        assert!(probed.is_empty());

        // A caller with no legacy name passes an empty one. There is nothing
        // to resolve against, and an empty name must never be the answer.
        let (chosen, probed) = resolve_recording("p-b", "", |_| {
            panic!("there is no legacy name to probe for")
        });
        assert_eq!(chosen, resolved("p-b", false));
        assert!(probed.is_empty());

        let (chosen, probed) = resolve_recording("p-b", "b", |_| Ok(true));
        assert_eq!(chosen, resolved("p-b", false));
        assert_eq!(probed, ["p-b"], "a present candidate ends it");

        for exists in [
            &(|_: &str| Ok(false)) as &dyn Fn(&str) -> Result<bool, String>,
            &|_: &str| Err(DENIED.into()),
            &|n: &str| if n == "b" { Ok(true) } else { Ok(false) },
        ] {
            let (_, probed) = resolve_recording("p-b", "b", exists);
            assert_eq!(probed, ["p-b", "b"]);
        }
    }

    #[test]
    fn deprovision_secret_id_uses_the_recorded_secret() {
        let id = deprovision_secret_id;
        assert_eq!(
            id(
                Some("arn:aws:secretsmanager:us-east-1:1:secret:ns/app-AbCdEf"),
                Some("ns/app"),
                None,
                "ns/app",
                "acme-dw-"
            ),
            "arn:aws:secretsmanager:us-east-1:1:secret:ns/app-AbCdEf"
        );
        // A secret created before the prefix was set: its recorded name is
        // used as is, not re-prefixed.
        assert_eq!(
            id(None, Some("ns/app"), None, "ns/app", "acme-dw-"),
            "ns/app"
        );
        // Nothing recorded: derive the name provisioning would use now.
        assert_eq!(
            id(None, None, Some("custom"), "ns/app", "acme-dw-"),
            "acme-dw-custom"
        );
        assert_eq!(id(None, None, None, "ns/app", "acme-dw-"), "acme-dw-ns/app");
        assert_eq!(
            id(Some(""), Some(""), Some(""), "ns/app", ""),
            "ns/app",
            "empty means unset"
        );
    }

    #[test]
    fn provisioning_messages_name_what_to_do() {
        let note = kept_existing_note("S3 bucket", "assets");
        assert!(
            note.contains("'assets'") && note.contains("RESOURCE_NAME_PREFIX"),
            "{note}"
        );
        assert!(BUCKET_PREFIX_DEPRECATED.contains("RESOURCE_NAME_PREFIX"));
    }

    #[test]
    fn set_env_replaces_in_place() {
        let mut result = PluginResult {
            env_vars: vec![
                EnvVarSpec::value("A", "1"),
                EnvVarSpec::value("S3_BUCKET", "acme-dw-assets"),
                EnvVarSpec::value("C", "3"),
            ],
            ..Default::default()
        };
        set_env(&mut result, "S3_BUCKET", "assets");
        set_env(&mut result, "D", "4");
        let got: Vec<(&str, &str)> = result
            .env_vars
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_str()))
            .collect();
        assert_eq!(
            got,
            [("A", "1"), ("S3_BUCKET", "assets"), ("C", "3"), ("D", "4")]
        );
    }

    /// The credential-less fallback can't probe for a bucket, so it advertises
    /// the bucket the annotation names — which is the one provision() resolved
    /// to and stamped. Applying RESOURCE_NAME_PREFIX again here would point the
    /// workload at the double-prefixed bucket of #62, on exactly the path that
    /// runs when AWS is unreachable. BUCKET_PREFIX is still applied, because
    /// provision() stamps the bare name while it's set.
    #[test]
    fn apply_inner_advertises_the_stamped_bucket_not_a_re_prefixed_one() {
        let bucket_env = |bucket: &str, bucket_prefix: &str, resource_prefix: &str| {
            let anns = [
                ("s3.deckwatch.io/enabled", "true"),
                ("s3.deckwatch.io/bucket-name", bucket),
            ];
            let result = apply_inner_with_prefixes(&ctx(&anns), bucket_prefix, resource_prefix);
            find_env(&result, "S3_BUCKET").map(str::to_string)
        };
        // A bucket kept under its old name stays that bucket.
        assert_eq!(
            bucket_env("atlas-artifacts", "", "acme-dw-").as_deref(),
            Some("atlas-artifacts")
        );
        // A bucket provisioned under the prefix keeps its stamped name, and
        // isn't prefixed twice.
        assert_eq!(
            bucket_env("acme-dw-assets", "", "acme-dw-").as_deref(),
            Some("acme-dw-assets")
        );
        // BUCKET_PREFIX is still apply()'s to add.
        assert_eq!(
            bucket_env("assets", "myorg-", "acme-dw-").as_deref(),
            Some("myorg-assets")
        );
        assert_eq!(bucket_env("assets", "", "").as_deref(), Some("assets"));
    }
}
