mod common;

use std::path::Path;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use axum::http::StatusCode;
use common::{
    Harness, TEST_ISSUER, add_binding, authorize_context, get, make_simple_repo, pre_receive,
    ref_command,
};
use grit::model::{Action, VisibilityPreset};
use grit::proto::enroute::hook::v1alpha1 as hook;
use grit::store::Store;
use rusqlite::Connection;

#[derive(Debug)]
struct AuditRow {
    issuer: String,
    subject: String,
    client_id: Option<String>,
    scopes: String,
    jti: Option<String>,
    delegator: Option<String>,
    resource: String,
    action: String,
    refname: Option<String>,
    decision: i64,
    reason: Option<String>,
}

fn load_audit_rows(path: &Path) -> Result<Vec<AuditRow>> {
    let connection = Connection::open(path)?;
    let mut statement = connection.prepare(
        "SELECT issuer, subject, client_id, scopes, jti, delegator, resource, action, refname, decision, reason
         FROM audit_events ORDER BY id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(AuditRow {
            issuer: row.get(0)?,
            subject: row.get(1)?,
            client_id: row.get(2)?,
            scopes: row.get(3)?,
            jti: row.get(4)?,
            delegator: row.get(5)?,
            resource: row.get(6)?,
            action: row.get(7)?,
            refname: row.get(8)?,
            decision: row.get(9)?,
            reason: row.get(10)?,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

#[tokio::test]
async fn audit_records_api_and_hook_decisions_without_tokens() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let db_path = directory.path().join("grit.sqlite3");
    let store = Arc::new(Store::open(&db_path)?);
    let harness = Harness::from_store(store)?;

    let (org, repo) = make_simple_repo(&harness.store, "widget", VisibilityPreset::Private)?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:alice",
        Action::ContentsRead,
        None,
    )?;
    add_binding(
        &harness.store,
        &org,
        Some(&repo),
        "user:ci",
        Action::ContentsWrite,
        Some("refs/heads/feature/*"),
    )?;

    let allowed = get(
        &harness.router,
        "/api/v1/orgs/acme/repos/widget",
        Some("alice-read"),
    )
    .await?;
    assert_eq!(allowed.status, StatusCode::OK);

    let anonymous = get(&harness.router, "/api/v1/orgs/acme/repos/widget", None).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let context = authorize_context(
        &harness,
        "/acme/widget",
        Some("ci-branch"),
        hook::Access::Write,
    )
    .await?;
    let old = "1".repeat(40);
    let new = "2".repeat(40);
    let response = pre_receive(
        &harness,
        &repo.storage_key,
        context,
        vec![
            ref_command("refs/heads/feature/add", Some(&old), Some(&new), false),
            ref_command("refs/heads/main", Some(&old), Some(&new), false),
        ],
    )
    .await?;
    assert_eq!(response.judgements.len(), 2);
    assert_eq!(
        response.judgements[0].judgement,
        hook::Judgement::Allow as i32
    );
    assert_eq!(
        response.judgements[1].judgement,
        hook::Judgement::Refuse as i32
    );

    let rows = load_audit_rows(&db_path)?;
    assert!(rows.len() >= 5, "expected at least 5 audit rows: {rows:?}");

    let alice_row = rows
        .iter()
        .find(|row| row.subject == "alice" && row.action == "contents:read" && row.decision == 1)
        .ok_or_else(|| anyhow!("missing allowed API audit row: {rows:?}"))?;
    assert_eq!(alice_row.issuer, TEST_ISSUER);
    assert_eq!(alice_row.client_id.as_deref(), Some("grit-cli"));
    assert_eq!(alice_row.jti.as_deref(), Some("jti-alice-1"));
    assert_eq!(alice_row.scopes, "repo:read");
    assert_eq!(alice_row.resource, "repo:acme/widget");
    assert_eq!(alice_row.refname, None);
    assert_eq!(alice_row.reason, None);
    assert_eq!(alice_row.delegator, None);

    let anonymous_row = rows
        .iter()
        .find(|row| row.subject == "anonymous" && row.decision == 0)
        .ok_or_else(|| anyhow!("missing denied anonymous API audit row: {rows:?}"))?;
    assert_eq!(anonymous_row.issuer, "anonymous");
    assert_eq!(anonymous_row.jti, None);
    assert_eq!(anonymous_row.resource, "repo:acme/widget");
    assert_eq!(anonymous_row.action, "contents:read");
    assert!(
        anonymous_row
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );

    let authorize_row = rows
        .iter()
        .find(|row| {
            row.subject == "ci"
                && row.action == "contents:write"
                && row.refname.is_none()
                && row.decision == 1
        })
        .ok_or_else(|| anyhow!("missing hook authorize audit row: {rows:?}"))?;
    assert_eq!(authorize_row.issuer, TEST_ISSUER);
    assert_eq!(authorize_row.jti.as_deref(), Some("jti-ci-1"));

    let hook_allow = rows
        .iter()
        .find(|row| {
            row.subject == "ci"
                && row.action == "contents:write"
                && row.refname.as_deref() == Some("refs/heads/feature/add")
        })
        .ok_or_else(|| anyhow!("missing allowed hook audit row: {rows:?}"))?;
    assert_eq!(hook_allow.decision, 1);
    assert_eq!(hook_allow.resource, "repo:acme/widget");
    assert_eq!(hook_allow.issuer, TEST_ISSUER);
    assert_eq!(hook_allow.jti.as_deref(), Some("jti-ci-1"));
    assert_eq!(
        hook_allow.scopes,
        "repo:acme/widget:contents:write@refs/heads/feature/*"
    );
    assert_eq!(hook_allow.reason, None);

    let hook_refuse = rows
        .iter()
        .find(|row| {
            row.subject == "ci"
                && row.action == "contents:write"
                && row.refname.as_deref() == Some("refs/heads/main")
        })
        .ok_or_else(|| anyhow!("missing refused hook audit row: {rows:?}"))?;
    assert_eq!(hook_refuse.decision, 0);
    assert!(
        hook_refuse
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );

    let raw_tokens = ["alice-read", "ci-branch", "alice-owner", "bob-write"];
    for row in &rows {
        let fields = [
            Some(row.issuer.as_str()),
            Some(row.subject.as_str()),
            row.client_id.as_deref(),
            Some(row.scopes.as_str()),
            row.jti.as_deref(),
            row.delegator.as_deref(),
            Some(row.resource.as_str()),
            Some(row.action.as_str()),
            row.refname.as_deref(),
            row.reason.as_deref(),
        ];
        for field in fields.into_iter().flatten() {
            for token in raw_tokens {
                assert!(
                    !field.contains(token),
                    "raw token {token} leaked in audit field {field:?}"
                );
            }
        }
    }

    Ok(())
}
