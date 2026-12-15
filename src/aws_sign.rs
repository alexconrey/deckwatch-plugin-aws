//! AWS Signature Version 4 signing for WASM plugins.
//!
// The crypto and signing functions below are only called from WASM-only modules
// (iam, rds, s3, backup). On native host builds they appear unused, so suppress
// the lint here rather than sprinkling cfg attributes across every helper.
#![allow(dead_code)]
//!
//! Implements the signing algorithm using only pure-Rust crates (hmac + sha2)
//! that compile to wasm32-unknown-unknown without WASI.
//!
//! Reference: https://docs.aws.amazon.com/general/latest/gr/sigv4-create-canonical-request.html

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(data: &str) -> String {
    hex(&Sha256::digest(data.as_bytes()))
}

fn hmac_sha256(key: &[u8], data: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date);
    let k_region = hmac_sha256(&k_date, region);
    let k_service = hmac_sha256(&k_region, service);
    hmac_sha256(&k_service, "aws4_request")
}

/// The canonical query string SigV4 signs, from a request's query string.
///
/// Every parameter in the canonical request must be `name=value`, and a
/// parameter with no value still needs its `=`. So the S3 sub-resource
/// requests the plugin sends as `?tagging` have to be signed as `tagging=`,
/// the way the AWS SDKs do; signing the bare `tagging` makes AWS compute a
/// different signature and answer `403 SignatureDoesNotMatch` (#62).
///
/// Parameters are left in the order the caller passed them, which SigV4
/// requires to be sorted by name: every caller passes one parameter.
fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    query
        .split('&')
        .map(|p| {
            if p.contains('=') {
                p.to_string()
            } else {
                format!("{p}=")
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[allow(clippy::too_many_arguments)]
/// Build the `Authorization` header value for an AWS Signature V4 request.
///
/// - `method`        — HTTP method (e.g. `"PUT"`)
/// - `host`          — the service hostname (e.g. `"s3.us-east-1.amazonaws.com"`)
/// - `path`          — URI path (e.g. `"/my-bucket"`)
/// - `query`         — the request's query string (e.g. `"versioning"`, empty for POST
///   body requests), canonicalized here by [`canonical_query`]
/// - `body`          — request body (XML, URL-encoded, or empty)
/// - `datetime`      — `YYYYMMDDTHHmmSSZ` — must match `X-Amz-Date` header
/// - `region` / `service` — e.g. `"us-east-1"` / `"s3"`
/// - `access_key` / `secret_key` / `session_token`
/// - `content_type` — `Some("application/xml")` or `Some("application/x-www-form-urlencoded")`
///   for requests with a body; `None` to omit the `Content-Type` header from
///   the signed headers (appropriate for HEAD requests).
///
/// Returns `(authorization_header, payload_hash)`. `payload_hash` (hex SHA256
/// of `body`) must be sent as `X-Amz-Content-Sha256`; required by S3 —
/// other services (IAM, RDS) may omit it from the request.
pub fn authorization_header(
    method: &str,
    host: &str,
    path: &str,
    query: &str,
    body: &str,
    datetime: &str,
    region: &str,
    service: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    content_type: Option<&str>,
) -> (String, String) {
    let date = &datetime[..8]; // YYYYMMDD

    // ── Canonical request ─────────────────────────────────────────────────────
    let payload_hash = sha256_hex(body);

    let mut signed_headers_list = vec!["host", "x-amz-content-sha256", "x-amz-date"];
    if content_type.is_some() {
        signed_headers_list.push("content-type");
    }
    if session_token.is_some() {
        signed_headers_list.push("x-amz-security-token");
    }
    signed_headers_list.sort();
    let signed_headers = signed_headers_list.join(";");

    let mut canonical_headers = String::new();
    if let Some(ct) = content_type {
        canonical_headers.push_str(&format!("content-type:{ct}\n"));
    }
    canonical_headers.push_str(&format!(
        "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{datetime}\n"
    ));
    if let Some(tok) = session_token {
        canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
    }

    let canonical_request = format!(
        "{method}\n{path}\n{}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        canonical_query(query)
    );

    // ── String to sign ────────────────────────────────────────────────────────
    let credential_scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{datetime}\n{credential_scope}\n{}",
        sha256_hex(&canonical_request)
    );

    // ── Signature ─────────────────────────────────────────────────────────────
    let key = signing_key(secret_key, date, region, service);
    let signature = hex(&hmac_sha256(&key, &string_to_sign));

    (
        format!(
            "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, \
             SignedHeaders={signed_headers}, Signature={signature}"
        ),
        payload_hash,
    )
}

/// UTC datetime in the `YYYYMMDDTHHmmSSZ` format required by AWS Sig V4.
///
/// Reads `CURRENT_TIMESTAMP` from the extism config namespace. Deckwatch
/// injects this at call time (`run_plugin`, `run_provision`) so plugins
/// always have an accurate clock without needing `SystemTime::now()`
/// (unavailable in `wasm32-unknown-unknown`) or a network round-trip.
#[cfg(target_arch = "wasm32")]
pub(crate) fn utc_now_iso8601(_region: &str) -> String {
    use extism_pdk::config;
    let secs: u64 = config::get("CURRENT_TIMESTAMP")
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let h = time_of_day / 3600;
    let m = (time_of_day % 3600) / 60;
    let s = time_of_day % 60;
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{y:04}{mo:02}{d:02}T{h:02}{m:02}{s:02}Z")
}

/// Convert days since Unix epoch to (year, month, day). Proleptic Gregorian calendar.
/// Used by `utc_now_iso8601` on the WASM target where `chrono`/`time` crates
/// are unavailable without WASI.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    (y, mo, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_from_days_known_dates() {
        // Unix epoch: day 0 = 1970-01-01
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // 2026-08-12: days since epoch
        let days_2026_08_12: i64 =
            (2026 - 1970) * 365 + 14 + 31 + 28 + 31 + 30 + 31 + 30 + 31 + 12 - 1;
        // Just verify it's in the right ballpark (year 2026, month 8)
        let (y, mo, _d) = civil_from_days(days_2026_08_12);
        assert_eq!(y, 2026);
        assert_eq!(mo, 8);
    }

    // ── Known-answer tests for the crypto primitives ──────────────────────────
    //
    // moto does not verify signatures, so these are the only tests that catch
    // a hashing or HMAC regression (e.g. from a hmac/sha2 upgrade) before it
    // reaches real AWS.

    #[test]
    fn sha256_matches_published_vectors() {
        assert_eq!(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    // RFC 4231 §4.3, test case 2.
    #[test]
    fn hmac_sha256_matches_rfc4231() {
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", "what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    // Signing-key derivation example from the AWS SigV4 documentation.
    #[test]
    fn signing_key_matches_aws_documented_example() {
        let key = signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20120215",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            hex(&key),
            "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
        );
    }

    // A valueless query parameter is signed as `name=`; the bare name AWS
    // rejects with 403 SignatureDoesNotMatch (#62). One with a value, and an
    // empty query, are passed through unchanged.
    #[test]
    fn canonical_query_gives_every_parameter_a_value() {
        assert_eq!(canonical_query("tagging"), "tagging=");
        assert_eq!(canonical_query("publicAccessBlock"), "publicAccessBlock=");
        assert_eq!(canonical_query("tagging="), "tagging=");
        assert_eq!(canonical_query("MaxResults=100"), "MaxResults=100");
        assert_eq!(
            canonical_query("MaxResults=100&tagging"),
            "MaxResults=100&tagging="
        );
        assert_eq!(canonical_query(""), "");
    }

    // Cross-check against botocore (aws-cli 2.43.3), which signed exactly this
    // GetBucketTagging request: `aws s3api get-bucket-tagging --bucket
    // acme-atlas-artifacts --endpoint-url http://127.0.0.1:9 --debug` with
    // these credentials logs CanonicalRequest `GET /acme-atlas-artifacts
    // tagging= …` and this signature. It is an outside implementation's
    // answer, not a value captured from this code, so it pins the `=` that
    // #62 turned on rather than whatever this code happens to produce.
    #[test]
    fn subresource_get_matches_botocore() {
        let (auth, _) = authorization_header(
            "GET",
            "127.0.0.1:9",
            "/acme-atlas-artifacts",
            "tagging",
            "",
            "20261215T210949Z",
            "us-gov-west-1",
            "s3",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            None,
        );
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 \
             Credential=AKIDEXAMPLE/20261215/us-gov-west-1/s3/aws4_request, \
             SignedHeaders=host;x-amz-content-sha256;x-amz-date, \
             Signature=4e96d5948094b22ad432f927d9c970db027531754432d4c9233ad4906e54c615"
        );
    }

    // End-to-end golden value for a GovCloud S3 PutBucketVersioning request.
    // Captured with hmac 0.12 / sha2 0.10; any dependency upgrade must
    // reproduce it byte for byte.
    //
    // The value changed once, in the #62 fix: the request now signs
    // `versioning=` instead of the bare `versioning`, so the string being
    // signed is a different one. The crypto is unchanged — re-derive it by
    // hand before ever touching it again.
    #[test]
    fn authorization_header_is_stable() {
        let (auth, payload_hash) = authorization_header(
            "PUT",
            "acme-atlas-artifacts.s3.us-gov-west-1.amazonaws.com",
            "/",
            "versioning",
            r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>"#,
            "20261124T170000Z",
            "us-gov-west-1",
            "s3",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            Some("session-token-example"),
            Some("application/xml"),
        );
        assert_eq!(payload_hash, GOLDEN_PAYLOAD_HASH);
        assert_eq!(auth, GOLDEN_AUTH);
    }

    const GOLDEN_PAYLOAD_HASH: &str =
        "482d4e510b5cdcf0bbf3a044e82832dc711f4f28757a6c06eb21758282a73ef7";
    const GOLDEN_AUTH: &str = "AWS4-HMAC-SHA256 \
        Credential=AKIDEXAMPLE/20261124/us-gov-west-1/s3/aws4_request, \
        SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, \
        Signature=40e6cd0e9fc24334caa01a8180449e561b40dbaf2a0d30e6d2e2f838e90fe38c";
}
