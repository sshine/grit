mod common;

use anyhow::{Result, anyhow, ensure};
use axum::http::StatusCode;
use common::{Harness, get};
use serde_json::Value;

const PUBLIC_PATHS: &[&str] = &[
    "/healthz",
    "/api/v1/openapi.json",
    "/api/v1/me",
    "/api/v1/orgs",
    "/api/v1/orgs/{org}",
    "/api/v1/orgs/{org}/bindings",
    "/api/v1/orgs/{org}/bindings/{id}",
    "/api/v1/orgs/{org}/repos",
    "/api/v1/orgs/{org}/repos/{repo}",
    "/api/v1/orgs/{org}/repos/{repo}/visibility",
    "/api/v1/orgs/{org}/repos/{repo}/transfer",
    "/api/v1/orgs/{org}/repos/{repo}/bindings",
    "/api/v1/orgs/{org}/repos/{repo}/bindings/{id}",
    "/api/v1/orgs/{org}/repos/{repo}/config",
    "/api/v1/orgs/{org}/repos/{repo}/rules",
    "/api/v1/orgs/{org}/repos/{repo}/refs",
    "/api/v1/orgs/{org}/repos/{repo}/commits",
    "/api/v1/orgs/{org}/repos/{repo}/tree",
    "/api/v1/orgs/{org}/repos/{repo}/blob",
    "/api/v1/orgs/{org}/repos/{repo}/diff",
    "/api/v1/orgs/{org}/repos/{repo}/languages",
    "/api/v1/orgs/{org}/repos/{repo}/releases",
    "/api/v1/orgs/{org}/repos/{repo}/releases/latest",
    "/api/v1/orgs/{org}/repos/{repo}/releases/tags/{*tag}",
    "/api/v1/orgs/{org}/repos/{repo}/releases/generate-notes",
    "/api/v1/orgs/{org}/repos/{repo}/releases/{id}",
    "/api/v1/orgs/{org}/repos/{repo}/releases/{id}/assets",
    "/api/v1/orgs/{org}/repos/{repo}/releases/{id}/assets/{asset_id}",
    "/api/v1/orgs/{org}/repos/{repo}/releases/{id}/assets/{asset_id}/download",
];

#[tokio::test]
async fn openapi_document_is_public_and_documents_the_api() -> Result<()> {
    let harness = Harness::new()?;
    let response = get(&harness.router, "/api/v1/openapi.json", None).await?;
    assert_eq!(response.status, StatusCode::OK);
    ensure!(
        response
            .header("content-type")
            .is_some_and(|value| value.starts_with("application/json")),
        "openapi response is not JSON: {:?}",
        response.header("content-type")
    );

    let doc = response.json()?;
    assert_eq!(doc["openapi"], "3.1.0");
    assert_eq!(doc["info"]["title"], "grit");
    assert_eq!(doc["info"]["version"], env!("CARGO_PKG_VERSION"));
    ensure!(
        doc["info"]["description"].is_string(),
        "info.description missing"
    );

    let paths = doc["paths"]
        .as_object()
        .ok_or_else(|| anyhow!("paths object missing"))?;
    for path in PUBLIC_PATHS {
        ensure!(paths.contains_key(*path), "missing public path `{path}`");
    }
    ensure!(
        !paths.contains_key("/api/enroute/hooks"),
        "internal hook endpoint must be excluded"
    );
    ensure!(!paths.contains_key("/"), "HTML landing must be excluded");
    ensure!(
        !paths.contains_key("/r/{org}/{repo}"),
        "HTML repository page must be excluded"
    );

    assert_eq!(
        doc["paths"]["/api/v1/orgs"]["post"]["operationId"],
        "createOrg"
    );
    assert!(
        doc["paths"]["/api/v1/orgs"]["post"]["requestBody"].is_object(),
        "create organisation request body missing"
    );
    assert_eq!(
        doc["paths"]["/api/v1/orgs/{org}/repos"]["post"]["operationId"],
        "createRepo"
    );
    assert_eq!(
        doc["paths"]["/api/v1/orgs/{org}/repos"]["get"]["operationId"],
        "listRepos"
    );
    assert!(
        doc["paths"]["/api/v1/orgs/{org}/repos"]["post"]["requestBody"].is_object(),
        "create repository request body missing"
    );
    assert_eq!(
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/transfer"]["post"]["operationId"],
        "transferRepo"
    );
    assert!(
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/transfer"]["post"]["requestBody"].is_object(),
        "transfer repository request body missing"
    );
    assert_eq!(
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/rules"]["get"]["operationId"],
        "getRepoRules"
    );
    assert_eq!(
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/rules"]["put"]["operationId"],
        "updateRepoRules"
    );
    assert!(
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/rules"]["put"]["requestBody"].is_object(),
        "rules update request body missing"
    );
    assert!(
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/blob"]["get"]["responses"]["200"]["content"]
            ["application/octet-stream"]
            .is_object(),
        "blob 200 binary content missing"
    );
    assert!(
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/blob"]["get"]["responses"]["413"].is_object(),
        "blob 413 response missing"
    );
    assert!(
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/commits"]["get"]["parameters"]
            .as_array()
            .is_some_and(|parameters| {
                parameters
                    .iter()
                    .any(|parameter| parameter["name"] == "ref" && parameter["in"] == "query")
            }),
        "ref query parameter missing"
    );
    assert!(
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/commits"]["get"]["parameters"]
            .as_array()
            .is_some_and(|parameters| {
                parameters
                    .iter()
                    .any(|parameter| parameter["name"] == "org" && parameter["in"] == "path")
            }),
        "org path parameter missing"
    );

    let rules_schema = &doc["components"]["schemas"]["RulesDocView"];
    ensure!(
        rules_schema["properties"]["config_from"].is_object(),
        "RulesDocView config_from field missing"
    );
    ensure!(
        !rules_schema["required"]
            .as_array()
            .is_some_and(|required| required.iter().any(|field| field == "config_from")),
        "RulesDocView config_from must be optional"
    );
    let rules_get_description =
        doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/rules"]["get"]["description"]
            .as_str()
            .unwrap_or("");
    ensure!(
        rules_get_description.contains("config_from")
            && rules_get_description.contains("can_manage"),
        "getRepoRules description should mention inherited config_from rules: {rules_get_description}"
    );

    let schemas = doc["components"]["schemas"]
        .as_object()
        .ok_or_else(|| anyhow!("components.schemas missing"))?;
    for schema in [
        "OrgRecord",
        "RepoRecord",
        "BindingRecord",
        "ErrorResponse",
        "RefsView",
        "CommitsView",
        "TreeView",
        "DiffView",
        "LanguageDistribution",
        "LanguageStat",
        "Action",
        "VisibilityPreset",
        "ConfigDocView",
        "ConfigFileView",
        "RulesDocView",
        "RulesUpdateBody",
        "RuleSpec",
        "RuleEnforcement",
        "CommitMetadataRule",
        "ReleaseRecord",
        "ReleaseAssetRecord",
        "ReleaseAuthor",
        "GeneratedNotes",
    ] {
        ensure!(
            schemas.contains_key(schema),
            "missing component schema `{schema}`"
        );
    }
    assert_eq!(
        doc["components"]["schemas"]["Action"]["enum"],
        serde_json::json!([
            "org:read",
            "org:manage",
            "repo:create",
            "repo:manage",
            "contents:read",
            "contents:write",
            "ref:force",
            "ref:delete",
            "release:read",
            "release:write",
            "rule:manage",
            "runner:exec",
            "runner:manage"
        ])
    );
    let visibility_values = doc["components"]["schemas"]["VisibilityPreset"]["oneOf"]
        .as_array()
        .ok_or_else(|| anyhow!("VisibilityPreset oneOf missing"))?
        .iter()
        .filter_map(|variant| variant["const"].as_str())
        .collect::<Vec<_>>();
    assert_eq!(visibility_values, vec!["public", "internal", "private"]);
    ensure!(
        doc["components"]["securitySchemes"]["bearerAuth"].is_object(),
        "bearerAuth security scheme missing"
    );
    let blob_get = &doc["paths"]["/api/v1/orgs/{org}/repos/{repo}/blob"]["get"];
    assert!(
        blob_get["security"]
            .as_array()
            .is_some_and(|security| security
                .iter()
                .any(|entry| entry.as_object().is_some_and(|entry| entry.is_empty()))),
        "public reads should allow anonymous access"
    );
    let create_post = &doc["paths"]["/api/v1/orgs/{org}/repos"]["post"];
    assert!(
        create_post["security"]
            .as_array()
            .is_some_and(|security| security
                .iter()
                .any(|entry| entry.get("bearerAuth").is_some())),
        "write operation should require bearer auth"
    );

    let Value::Object(_) = doc else {
        return Err(anyhow!("openapi document is not an object"));
    };
    Ok(())
}
