# Configuration

This page covers installing the plugin in deckwatch, giving it AWS credentials,
the hosts it needs to reach, every config key, and the IAM permissions the
plugin's own role needs.

- [Installing the plugin](#installing-the-plugin)
- [Credentials](#credentials)
- [Allowed hosts](#allowed-hosts)
- [Config reference](#config-reference)
- [Plugin IAM permissions](#plugin-iam-permissions)

## Installing the plugin

deckwatch can load the plugin from a GitHub release, a URL, or an uploaded file.

**From a GitHub release (recommended for production):** release builds attach
`plugin.wasm` to each `v*` tag.

```json
{
  "name": "AWS",
  "enabled": true,
  "source": {
    "type": "github",
    "repo": "alexconrey/deckwatch-plugin-aws",
    "ref": "v0.8.0",
    "path": "plugin.wasm",
    "use_release": true
  }
}
```

**By upload (for testing a build before it's released):** the upload endpoint takes
the **raw WASM bytes as the request body**, not multipart form data. A
`-F file=@…` upload is rejected with `400 not a valid WASM binary`.

```bash
curl -X POST \
  -H 'Content-Type: application/wasm' \
  --data-binary @dist/plugin.wasm \
  https://<deckwatch-host>/api/plugins/AWS/upload
```

- `AWS` must match the plugin's name in deckwatch settings, and the plugin must
  already exist there.
- A successful upload returns `204 No Content`. deckwatch then reloads the plugin
  in the background.
- If deckwatch has API auth enabled, add `-H "Authorization: Bearer <token>"`.
- To confirm the new binary is the one loaded, see
  [Operations → Verifying the loaded binary](operations.md#verifying-the-loaded-binary).

## Credentials

The plugin resolves AWS credentials on every call, in this order:

1. **Workload identity (IRSA, recommended).** If the plugin config contains both
   `AWS_IDENTITY_TOKEN` and `AWS_ROLE_ARN`, the plugin exchanges the token for
   temporary credentials with STS `AssumeRoleWithWebIdentity`, at
   `sts.<AWS_REGION>.amazonaws.com`.
2. **Static keys.** `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, plus an optional
   `AWS_SESSION_TOKEN`.

The plugin has no filesystem access. To use deckwatch's own IRSA identity, tell
deckwatch to read the values from its pod environment when it calls the plugin:

```json
{
  "inherit_env_keys": ["AWS_ROLE_ARN", "AWS_REGION"],
  "inherit_env_file_keys": { "AWS_IDENTITY_TOKEN": "AWS_WEB_IDENTITY_TOKEN_FILE" }
}
```

`inherit_env_file_keys` reads the file named by the environment variable
`AWS_WEB_IDENTITY_TOKEN_FILE` and injects its contents as `AWS_IDENTITY_TOKEN`. The
plugin also uses `AWS_ROLE_ARN` to find the AWS account ID for the RDS
`rds-db:connect` policy.

deckwatch also injects `CURRENT_TIMESTAMP` on every call. WASM has no system clock,
and SigV4 request signing needs the current time. You don't need to set it.

## Allowed hosts

extism only lets the plugin reach hosts listed in the plugin's `allowed_hosts`. List
the endpoints for your region. Every service the plugin uses is shown below; leave
out the ones you don't use.

| Service | Commercial (`us-east-1` example) | GovCloud (`us-gov-west-1`) |
|---|---|---|
| IAM | `iam.amazonaws.com` | `iam.us-gov.amazonaws.com` |
| STS (IRSA) | `sts.us-east-1.amazonaws.com` | `sts.us-gov-west-1.amazonaws.com` |
| RDS | `rds.us-east-1.amazonaws.com` | `rds.us-gov-west-1.amazonaws.com` |
| S3 (per-bucket hostnames) | `*.s3.us-east-1.amazonaws.com` | `*.s3.us-gov-west-1.amazonaws.com` |
| SQS | `sqs.us-east-1.amazonaws.com` | `sqs.us-gov-west-1.amazonaws.com` |
| Secrets Manager | `secretsmanager.us-east-1.amazonaws.com` | `secretsmanager.us-gov-west-1.amazonaws.com` |
| AWS Backup | `backup.us-east-1.amazonaws.com` | `backup.us-gov-west-1.amazonaws.com` |

- S3 requests go to `<bucket>.s3.<region>.amazonaws.com` (virtual-hosted style, which
  GovCloud requires), so the S3 entry needs the `*.` wildcard.
- If you set `AWS_ENDPOINT_URL` (testing only), add that host as well.

## Config reference

Set these keys in the plugin's `config`. Defaults come from the plugin's
`metadata()`, so deckwatch shows them in the UI.

### Core

| Key | Default | Description |
|---|---|---|
| `AWS_REGION` | `us-east-1` | Region for API calls and provisioned resources. Selects the partition: `us-gov-*` uses GovCloud endpoints and `arn:aws-us-gov` ARNs. |
| `OIDC_PROVIDER_ARN` | *(none)* | ARN of the cluster's IAM OIDC provider, e.g. `arn:aws-us-gov:iam::<account>:oidc-provider/oidc.eks.us-gov-west-1.amazonaws.com/id/<id>`. **Required for IRSA:** without it, workload roles get an empty trust policy and pods can't assume them. |
| `ROLE_PATH` | `/deckwatch-plugin/` | IAM path for every role the plugin creates. Must start and end with `/`. Scope the plugin's IAM permissions to this path. |
| `BUCKET_PREFIX` | *(empty)* | **Deprecated; use `RESOURCE_NAME_PREFIX`.** While set, it's still prepended to every S3 bucket name instead of `RESOURCE_NAME_PREFIX` (e.g. `myorg-` turns `uploads` into `myorg-uploads`), and provisioning warns. See [moving from `BUCKET_PREFIX`](#scoping-the-plugin-to-a-prefix). |
| `RESOURCE_NAME_PREFIX` | *(empty)* | Prepended to the names of new SQS queues, Secrets Manager secrets and S3 buckets, both defaults and names chosen in the UI, e.g. `acme-dw-` produces `acme-dw-<namespace>-<app>-queue`. It's never added twice, and existing resources keep their names. Set it so the plugin's IAM policy can be [scoped to `<prefix>*`](#scoping-the-plugin-to-a-prefix) instead of every queue, secret and bucket in the account. |
| `RESOURCE_TAGS` | *(empty)* | Tags applied to every AWS resource the plugin manages: IAM roles, RDS instances (and their snapshots), S3 buckets, SQS queues, secrets and backup plans. Write them as `Key=Value` pairs separated by commas or newlines, e.g. `Team=platform,CostCenter=1234`. A JSON object of string values (`{"Team":"platform"}`) is also accepted; that's how deckwatch will store the field once its row-per-tag editor ships. Validated against AWS's tag rules (at most 47 tags; no `aws:` or `deckwatch.io/` keys). See [Resource tags](#resource-tags). |

### Credentials

| Key | Description |
|---|---|
| `AWS_ROLE_ARN` + `AWS_IDENTITY_TOKEN` | IRSA credentials. Usually injected by deckwatch, see [Credentials](#credentials). |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` | Static credentials (secret fields). Leave empty when using IRSA. |

### Endpoints

| Key | Default | Description |
|---|---|---|
| `IAM_ENDPOINT` | auto | IAM hostname override. Auto: `iam.us-gov.amazonaws.com` for `us-gov-*`, otherwise `iam.amazonaws.com`. Takes priority over `AWS_ENDPOINT_URL` for IAM. |
| `IAM_SIGNING_REGION` | auto | SigV4 signing region for IAM. Auto: `us-gov-west-1` for GovCloud, otherwise `us-east-1`. |
| `AWS_ENDPOINT_URL` | *(none)* | **Testing only.** Sends every AWS call to one `http(s)://host[:port]`, e.g. moto or LocalStack, and switches S3 to path-style addressing. A malformed value fails the call instead of falling back to AWS. Leave empty in production. |

### RDS

| Key | Default | Description |
|---|---|---|
| `RDS_DEFAULT_SUBNET_GROUP` | *(none)* | DB subnet group for new instances. Needed to place them in the right VPC. |
| `RDS_DEFAULT_SECURITY_GROUPS` | *(none)* | Comma-separated VPC security group IDs for new instances. |
| `RDS_DEFAULT_IAM_AUTH` | `true` | Enables IAM database auth on new instances unless the resource or annotation says otherwise. |
| `RDS_BACKUP_RETENTION_DAYS` | `14` | Days of automated backups (point-in-time recovery) to keep, 1–35. Existing instances below this are **raised** on reconcile and never lowered. `0` and invalid values fall back to 14; the plugin never disables backups. See [Operations → Backups](operations.md#backups). |
| `RDS_BACKUP_WINDOW` | *(RDS chooses)* | Daily backup window for new instances, `hh24:mi-hh24:mi` in UTC, at least 30 minutes. |
| `DB_BOOTSTRAP_AWSCLI_IMAGE` | `amazon/aws-cli:2.42.2` | Init-container image for the [IAM database user bootstrap Job](identity.md#rds-iam-authentication). |
| `DB_BOOTSTRAP_PSQL_IMAGE` | `postgres:19-alpine` | psql image for the bootstrap Job. Must be the same as, or newer than, the RDS engine major version. |

### MCP tuning hints

The plugin also declares MCP tuning fields. deckwatch's AI assistant uses them when
it suggests names: `rds_naming_convention`, `s3_bucket_prefix_convention`,
`iam_role_path` and `preferred_rds_instance_class`. They don't change plugin
behaviour.

## Plugin IAM permissions

The plugin's own credentials (the role in `AWS_ROLE_ARN`, or the static keys) need
the permissions below. The list comes from the API calls in `src/`. Replace
`<partition>` (`aws` or `aws-us-gov`), `<account>`, and the role path if you changed
`ROLE_PATH`. Drop the statements for services you don't use.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "WorkloadRoles",
      "Effect": "Allow",
      "Action": [
        "iam:CreateRole", "iam:TagRole", "iam:UpdateAssumeRolePolicy",
        "iam:PutRolePolicy", "iam:GetRolePolicy", "iam:DeleteRolePolicy",
        "iam:DeleteRole"
      ],
      "Resource": "arn:<partition>:iam::<account>:role/deckwatch-plugin/*"
    },
    {
      "Sid": "WorkloadRoleLookups",
      "Effect": "Allow",
      "Action": ["iam:GetRole", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies"],
      "Resource": "arn:<partition>:iam::<account>:role/*"
    },
    {
      "Sid": "Rds",
      "Effect": "Allow",
      "Action": [
        "rds:CreateDBInstance", "rds:DescribeDBInstances", "rds:ModifyDBInstance",
        "rds:DeleteDBInstance", "rds:CreateDBSnapshot", "rds:AddTagsToResource"
      ],
      "Resource": "*"
    },
    {
      "Sid": "RdsManagedMasterPassword",
      "Effect": "Allow",
      "Action": ["secretsmanager:CreateSecret", "secretsmanager:TagResource"],
      "Resource": "arn:<partition>:secretsmanager:*:<account>:secret:rds!*"
    },
    {
      "Sid": "S3",
      "Effect": "Allow",
      "Action": [
        "s3:CreateBucket", "s3:PutBucketVersioning", "s3:GetBucketVersioning",
        "s3:PutBucketPublicAccessBlock", "s3:GetBucketPublicAccessBlock",
        "s3:PutLifecycleConfiguration", "s3:GetLifecycleConfiguration",
        "s3:GetBucketTagging", "s3:PutBucketTagging"
      ],
      "Resource": "arn:<partition>:s3:::*"
    },
    {
      "Sid": "Sqs",
      "Effect": "Allow",
      "Action": [
        "sqs:CreateQueue", "sqs:GetQueueUrl", "sqs:GetQueueAttributes",
        "sqs:DeleteQueue", "sqs:TagQueue", "sqs:ListQueueTags"
      ],
      "Resource": "arn:<partition>:sqs:*:<account>:<RESOURCE_NAME_PREFIX>*"
    },
    {
      "Sid": "SecretsManager",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:CreateSecret", "secretsmanager:DescribeSecret",
        "secretsmanager:DeleteSecret", "secretsmanager:TagResource"
      ],
      "Resource": "arn:<partition>:secretsmanager:*:<account>:secret:<RESOURCE_NAME_PREFIX>*"
    },
    {
      "Sid": "Backup",
      "Effect": "Allow",
      "Action": [
        "backup:CreateBackupPlan", "backup:ListBackupPlans",
        "backup:CreateBackupSelection", "backup:TagResource"
      ],
      "Resource": "*"
    },
    {
      "Sid": "PassBackupRole",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "<backup-role-arn>",
      "Condition": { "StringEquals": { "iam:PassedToService": "backup.amazonaws.com" } }
    }
  ]
}
```

Notes:
- **Why the lookups aren't path-scoped:** IAM authorizes calls on a role that
  doesn't exist (yet, or any more) against `role/<name>`, without the path. A
  `role/deckwatch-plugin/*` grant would therefore deny `GetRole` before the role is
  created, and the `ListRolePolicies` checks that deprovisioning runs. Those three
  are read-only, so they're granted on `role/*`. Everything that changes a role
  stays path-scoped, and deprovisioning lists before it deletes, so it never calls
  `DeleteRolePolicy` on a role that isn't there.
- **Why `PutRolePolicy` on workload roles is enough:** every permission the plugin
  grants to workloads is an inline policy on a role under `ROLE_PATH`. The plugin
  never attaches managed policies and never touches other roles.
- **RDS managed passwords:** instances are created with `ManageMasterUserPassword`,
  so RDS creates the master secret on the plugin's behalf. Hence the
  `secretsmanager:CreateSecret` on `rds!*` secrets. If you use a customer-managed
  KMS key, the plugin also needs `kms:DescribeKey`, `kms:CreateGrant` and
  `kms:GenerateDataKey` on it.
- **`iam:PassRole`** is only needed if you schedule snapshots with AWS Backup. Scope
  it to the role in `rds.deckwatch.io/backup-role-arn`.
- **Trust for `AssumeRoleWithWebIdentity`** goes on the plugin role's trust policy,
  for deckwatch's ServiceAccount, not in this permissions policy.
- **The tagging permissions are required, not optional.** Every create call
  carries at least the managed `deckwatch.io/*` [tags](#resource-tags), and AWS
  checks tags passed at creation against the tagging action. Without
  `iam:TagRole`, `CreateRole` fails, and so the workload gets no role or
  ServiceAccount. The same goes for `rds:AddTagsToResource` (`CreateDBInstance`),
  `sqs:TagQueue` (`CreateQueue`) and `secretsmanager:TagResource`
  (`CreateSecret`). `backup:TagResource` covers the backup plan's tags.
  `s3:GetBucketTagging` and `s3:PutBucketTagging` merge bucket tags after the
  bucket is created.
- **Read permissions that save writes (optional):** `iam:GetRolePolicy`,
  `s3:GetBucketVersioning`, `s3:GetBucketPublicAccessBlock`,
  `s3:GetLifecycleConfiguration` and `sqs:ListQueueTags`. deckwatch can
  reconcile every few seconds, so the plugin compares before it writes: an
  unchanged policy, setting or tag set costs a read instead of a write.
  Without these permissions, the read fails and the plugin writes as it always
  has. `s3:GetBucketTagging` also serves as the bucket existence check, so a
  bucket that's already there isn't sent another `CreateBucket`.
- **moto doesn't check IAM**, so the integration tests can't catch a missing
  permission. This list is maintained by hand from the API calls in `src/`.

### Scoping the plugin to a prefix

Granting the SQS, Secrets Manager and S3 actions on every queue, secret or bucket
would let deckwatch change unrelated ones, such as a Karpenter interruption
queue, application credentials or another team's bucket. Set
`RESOURCE_NAME_PREFIX` (for example `acme-dw-`) instead, and scope those
statements to the prefix:

| Statement | Resource |
|---|---|
| `Sqs` | `arn:<partition>:sqs:*:<account>:<prefix>*` |
| `SecretsManager` | `arn:<partition>:secretsmanager:*:<account>:secret:<prefix>*` |
| `S3` | `arn:<partition>:s3:::<prefix>*`, plus each existing bucket (see below) |

Every queue, secret and bucket the plugin creates carries the prefix, including
names entered in the UI. For buckets, the prefix applies when `BUCKET_PREFIX` is
empty, and only when it's a valid start of a bucket name: lowercase letters,
digits, hyphens and dots, beginning with a letter or digit.

**Existing resources keep their names.** If a queue, secret or bucket was created
before the prefix was set, a refresh or reconcile finds it under its old,
unprefixed name and keeps using it, and provisioning reports that. Only new
resources get the prefix. Some caveats:

- **The plugin must be able to read the old resources** (`sqs:GetQueueUrl`,
  `secretsmanager:DescribeSecret`, `s3:GetBucketTagging`). Before scoping a
  statement to `<prefix>*`, add the existing resources to it explicitly.
  What the plugin does when a lookup *fails* rather than answering depends on
  which of the two lookups failed, because only one of them can create a
  duplicate:

  | Prefixed name | Unprefixed name | Result |
  |---|---|---|
  | exists | *(not looked up)* | the prefixed resource is used |
  | does not exist | exists | the unprefixed resource is kept |
  | does not exist | does not exist | a new, prefixed resource is created |
  | does not exist | lookup failed | the prefixed name is used, with a warning — this is the scoped-role case above |
  | lookup failed | exists | the unprefixed resource is kept |
  | lookup failed | does not exist | a new, prefixed resource is created |
  | lookup failed | lookup failed | **the unprefixed name is kept, with a warning, and the prefix is not applied** |

  The last row is the important one: when nothing could be established about
  either name, the plugin will not create a differently named resource beside
  one that may be in use. It keeps reconciling under the name already in use
  and warns until the lookups work again. Fix the plugin's access (or whatever
  made the lookups fail) and reconcile; nothing adopts the prefix in the
  meantime. Credentials that can read `<prefix>*` but not the unprefixed names
  — the scoping this section recommends — are the fourth row, not the last,
  and still adopt the prefix.
- **A secret kept under its old name stays readable** by the application, but
  `PutSecretValue` is only granted on secrets under the prefix.
- **Switching from one prefix to another isn't supported.** Existing resources
  are found only under their unprefixed name or the current prefix.

**Moving from `BUCKET_PREFIX`:** set `RESOURCE_NAME_PREFIX` to the same value,
then clear `BUCKET_PREFIX`. The existing buckets' names already start with the
prefix, so nothing changes for them.

## Resource tags

Every AWS resource the plugin manages gets `RESOURCE_TAGS` plus three managed
tags, which configuration can't override:

| Tag | Value |
|---|---|
| `deckwatch.io/managed-by` | `deckwatch-plugin-aws` |
| `deckwatch.io/application` | the application name |
| `deckwatch.io/namespace` | the application's namespace |

| Resource | On create | Existing resources (every reconcile) |
|---|---|---|
| IAM role | `CreateRole` tags | `TagRole` |
| RDS instance | `CreateDBInstance` tags (copied to snapshots) | `AddTagsToResource` |
| S3 bucket | merged into the bucket's tag set | merged; tags set by others are kept |
| SQS queue | `CreateQueue` tags | `TagQueue` |
| Secret | `CreateSecret` tags | `TagResource` |
| AWS Backup plan | `CreateBackupPlan` tags | (not re-tagged) |

Tagging only adds or updates the plugin's keys. Other tags on a resource are left
alone, and removing a key from `RESOURCE_TAGS` doesn't remove it from existing
resources. If `RESOURCE_TAGS` is invalid, the plugin applies only the managed
tags and reports the problem as a provisioning warning.

Re-tagging an existing resource (`TagRole`, `AddTagsToResource`, `TagQueue`,
`TagResource`, the S3 merge) is best-effort: a failure is logged or reported as a
warning and never blocks provisioning. **Creates are different.** Tags are part
of the create call, so if the plugin lacks a
[tagging permission](#plugin-iam-permissions), the create itself is denied.
