use std::collections::HashMap;

use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct TokensQuery {
    status: Option<String>,
    page: Option<u64>,
}

#[derive(Debug, Deserialize)]
pub(super) struct RevocationsQuery {
    page: Option<u64>,
}

struct Nav {
    active: &'static str,
    services: usize,
    capabilities: usize,
    tokens: TokenCounts,
}

impl Nav {
    fn from_data(services: &[ServiceOverview], tokens: TokenCounts) -> Self {
        Self {
            active: "",
            services: services.len(),
            capabilities: configured_capability_count(services),
            tokens,
        }
    }

    fn on(mut self, active: &'static str) -> Self {
        self.active = active;
        self
    }
}

pub(super) async fn overview(
    State(state): State<AppState>,
    Extension(session): Extension<UiSession>,
) -> Response {
    let now = util::unix_now();
    let (services, counts, recent) = match (
        state.core.store().list_service_overviews(now),
        state.core.store().token_counts(now),
        state.core.store().list_tokens(now, TokenFilter::All, 8, 0),
    ) {
        (Ok(services), Ok(counts), Ok(recent)) => (services, counts, recent),
        (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => {
            return store_error(error);
        }
    };
    let nav = Nav::from_data(&services, counts).on("overview");
    let Some(ui) = state.ui.as_ref() else {
        return not_configured();
    };
    let main = format!(
        r#"<section class="stat-grid">
  <div class="stat stat-primary"><div class="stat-label">Active JWTs right now</div><div class="stat-value">{active}</div><div class="stat-hint">unrevoked and unexpired</div></div>
  <div class="stat"><div class="stat-label">Total issued JWTs</div><div class="stat-value">{total}</div><div class="stat-hint">roots and exchanged children</div></div>
  <div class="stat"><div class="stat-label">Revoked</div><div class="stat-value">{revoked}</div><div class="stat-hint">including cascaded descendants</div></div>
  <div class="stat"><div class="stat-label">Expired</div><div class="stat-value">{expired}</div><div class="stat-hint">not revoked</div></div>
</section>
<section class="panel">
  <div class="panel-head"><div><h2>Services</h2><p class="muted">{service_count} registered service{service_plural}, {schema_count} with a schema</p></div><a class="link" href="/services">All services</a></div>
  {services_table}
</section>
<section class="panel">
  <div class="panel-head"><div><h2>Recently issued JWTs</h2><p class="muted">Latest root and exchanged tokens</p></div><a class="link" href="/tokens">All tokens</a></div>
  {recent_table}
</section>"#,
        active = counts.active,
        total = counts.total,
        revoked = counts.revoked,
        expired = counts.expired,
        service_count = services.len(),
        service_plural = if services.len() == 1 { "" } else { "s" },
        schema_count = services
            .iter()
            .filter(|service| service.schema.is_some())
            .count(),
        services_table = services_table(&services),
        recent_table = tokens_table(&recent.items, now, true),
    );
    let rail = about_rail(ui, state.core.issuer(), &session.record, now);
    render_page(
        &session.record,
        "Overview",
        "Overview",
        &nav,
        main,
        rail,
        now,
    )
}

pub(super) async fn services_page(
    State(state): State<AppState>,
    Extension(session): Extension<UiSession>,
) -> Response {
    let now = util::unix_now();
    let (services, counts) = match (
        state.core.store().list_service_overviews(now),
        state.core.store().token_counts(now),
    ) {
        (Ok(services), Ok(counts)) => (services, counts),
        (Err(error), _) | (_, Err(error)) => return store_error(error),
    };
    let nav = Nav::from_data(&services, counts).on("services");
    let Some(ui) = state.ui.as_ref() else {
        return not_configured();
    };
    let main = format!(
        r#"<section class="panel">
  <div class="panel-head"><div><h2>Services</h2><p class="muted">Registered issuers and the capability schemas they configured</p></div></div>
  {table}
</section>"#,
        table = services_table(&services),
    );
    let rail = about_rail(ui, state.core.issuer(), &session.record, now);
    render_page(
        &session.record,
        "Services",
        "Services",
        &nav,
        main,
        rail,
        now,
    )
}

pub(super) async fn service_detail(
    State(state): State<AppState>,
    Extension(session): Extension<UiSession>,
    Path(name): Path<String>,
) -> Response {
    let now = util::unix_now();
    let services = match state.core.store().list_service_overviews(now) {
        Ok(services) => services,
        Err(error) => return store_error(error),
    };
    let Some(service) = services.iter().find(|service| service.name == name) else {
        return not_found(
            "Service not found",
            "No service with that name is registered.",
        );
    };
    let counts = match state.core.store().token_counts(now) {
        Ok(counts) => counts,
        Err(error) => return store_error(error),
    };
    let usage = match state.core.store().capability_usage(now) {
        Ok(usage) => usage,
        Err(error) => return store_error(error),
    };
    let nav = Nav::from_data(&services, counts).on("services");
    let Some(ui) = state.ui.as_ref() else {
        return not_configured();
    };
    let main = service_detail_main(service, &usage, now);
    let rail = about_rail(ui, state.core.issuer(), &session.record, now);
    render_page(
        &session.record,
        &service.name,
        "Service",
        &nav,
        main,
        rail,
        now,
    )
}

pub(super) async fn capabilities_page(
    State(state): State<AppState>,
    Extension(session): Extension<UiSession>,
) -> Response {
    let now = util::unix_now();
    let services = match state.core.store().list_service_overviews(now) {
        Ok(services) => services,
        Err(error) => return store_error(error),
    };
    let counts = match state.core.store().token_counts(now) {
        Ok(counts) => counts,
        Err(error) => return store_error(error),
    };
    let usage = match state.core.store().capability_usage(now) {
        Ok(usage) => usage,
        Err(error) => return store_error(error),
    };
    let nav = Nav::from_data(&services, counts).on("capabilities");
    let Some(ui) = state.ui.as_ref() else {
        return not_configured();
    };
    let mut cards = String::new();
    for service in &services {
        cards.push_str(&capability_card(
            &service.name,
            &service.namespace,
            service.schema.as_ref(),
            &usage,
        ));
    }
    cards.push_str(&capability_card(
        "Built-in delegation",
        "delegation",
        Some(&crate::schema::delegation_schema()),
        &usage,
    ));
    let main = format!(
        r#"<section class="intro-row">
  <div><h2>Configured and issued capabilities</h2><p class="muted">Schema definitions from each namespace, alongside the exact capabilities currently recorded on issued JWTs.</p></div>
  <div class="intro-count"><strong>{configured}</strong><span>configured action definitions</span></div>
</section>
{cards}"#,
        configured = nav.capabilities,
    );
    let rail = about_rail(ui, state.core.issuer(), &session.record, now);
    render_page(
        &session.record,
        "Capabilities",
        "Capabilities",
        &nav,
        main,
        rail,
        now,
    )
}

pub(super) async fn tokens_page(
    State(state): State<AppState>,
    Extension(session): Extension<UiSession>,
    Query(query): Query<TokensQuery>,
) -> Response {
    let now = util::unix_now();
    let filter = TokenFilter::from_query(query.status.as_deref());
    let page = query.page.unwrap_or(1).max(1);
    let offset = (page - 1).saturating_mul(TOKEN_PAGE_SIZE);
    let (services, counts, tokens) = match (
        state.core.store().list_service_overviews(now),
        state.core.store().token_counts(now),
        state
            .core
            .store()
            .list_tokens(now, filter, TOKEN_PAGE_SIZE, offset),
    ) {
        (Ok(services), Ok(counts), Ok(tokens)) => (services, counts, tokens),
        (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => {
            return store_error(error);
        }
    };
    let nav = Nav::from_data(&services, counts).on("tokens");
    let Some(ui) = state.ui.as_ref() else {
        return not_configured();
    };
    let filter_links = filter_links(filter, &counts);
    let table = if tokens.items.is_empty() {
        empty_state("No JWTs match this filter.")
    } else {
        tokens_table(&tokens.items, now, false)
    };
    let main = format!(
        r#"<section class="panel">
  <div class="panel-head"><div><h2>Issued JWTs</h2><p class="muted"><strong>{active}</strong> active right now · <strong>{total}</strong> total issued</p></div></div>
  <div class="filter-row">{filter_links}</div>
  {table}
  {pagination}
</section>"#,
        active = counts.active,
        total = counts.total,
        pagination = pagination(
            "/tokens",
            filter.query_value(),
            page,
            tokens.total,
            TOKEN_PAGE_SIZE
        ),
    );
    let rail = about_rail(ui, state.core.issuer(), &session.record, now);
    render_page(&session.record, "Tokens", "Tokens", &nav, main, rail, now)
}

pub(super) async fn token_detail(
    State(state): State<AppState>,
    Extension(session): Extension<UiSession>,
    Path(jti): Path<String>,
) -> Response {
    let now = util::unix_now();
    let token = match state.core.store().find_token(&jti) {
        Ok(Some(token)) => token,
        Ok(None) => return not_found("Token not found", "No issued JWT has that identifier."),
        Err(error) => return store_error(error),
    };
    let lineage = match state.core.store().token_lineage(&token.root_jti) {
        Ok(lineage) if !lineage.is_empty() => lineage,
        Ok(_) => vec![token.clone()],
        Err(error) => return store_error(error),
    };
    let services = match state.core.store().list_service_overviews(now) {
        Ok(services) => services,
        Err(error) => return store_error(error),
    };
    let counts = match state.core.store().token_counts(now) {
        Ok(counts) => counts,
        Err(error) => return store_error(error),
    };
    let nav = Nav::from_data(&services, counts).on("tokens");
    let Some(ui) = state.ui.as_ref() else {
        return not_configured();
    };
    let main = token_detail_main(&token, &lineage, now);
    let rail = about_rail(ui, state.core.issuer(), &session.record, now);
    render_page(
        &session.record,
        "Token lineage",
        "Token",
        &nav,
        main,
        rail,
        now,
    )
}

pub(super) async fn revocations_page(
    State(state): State<AppState>,
    Extension(session): Extension<UiSession>,
    Query(query): Query<RevocationsQuery>,
) -> Response {
    let now = util::unix_now();
    let page = query.page.unwrap_or(1).max(1);
    let offset = (page - 1).saturating_mul(REVOCATION_PAGE_SIZE);
    let (services, counts, revocations) = match (
        state.core.store().list_service_overviews(now),
        state.core.store().token_counts(now),
        state
            .core
            .store()
            .list_revocations(REVOCATION_PAGE_SIZE, offset),
    ) {
        (Ok(services), Ok(counts), Ok(revocations)) => (services, counts, revocations),
        (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => {
            return store_error(error);
        }
    };
    let nav = Nav::from_data(&services, counts).on("revocations");
    let Some(ui) = state.ui.as_ref() else {
        return not_configured();
    };
    let main = format!(
        r#"<section class="panel">
  <div class="panel-head"><div><h2>Revoked JWTs</h2><p class="muted">{total} revoked token{plural}; revoking a parent also revokes its descendants</p></div></div>
  {table}
  {pagination}
</section>"#,
        total = revocations.total,
        plural = if revocations.total == 1 { "" } else { "s" },
        table = revocations_table(&revocations.items, now),
        pagination = pagination(
            "/revocations",
            None,
            page,
            revocations.total,
            REVOCATION_PAGE_SIZE
        ),
    );
    let rail = about_rail(ui, state.core.issuer(), &session.record, now);
    render_page(
        &session.record,
        "Revocations",
        "Revocations",
        &nav,
        main,
        rail,
        now,
    )
}

fn configured_capability_count(services: &[ServiceOverview]) -> usize {
    1 + services
        .iter()
        .filter_map(|service| service.schema.as_ref())
        .map(|schema| schema.actions.len())
        .sum::<usize>()
}

impl TokenFilter {
    fn from_query(value: Option<&str>) -> Self {
        match value {
            Some("active") => Self::Active,
            Some("expired") => Self::Expired,
            Some("revoked") => Self::Revoked,
            _ => Self::All,
        }
    }

    fn query_value(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Active => Some("active"),
            Self::Expired => Some("expired"),
            Self::Revoked => Some("revoked"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Active => "Active",
            Self::Expired => "Expired",
            Self::Revoked => "Revoked",
        }
    }
}

fn filter_links(active: TokenFilter, counts: &TokenCounts) -> String {
    let entries = [
        (TokenFilter::All, counts.total),
        (TokenFilter::Active, counts.active),
        (TokenFilter::Expired, counts.expired),
        (TokenFilter::Revoked, counts.revoked),
    ];
    let mut html = String::new();
    for (filter, count) in entries {
        let href = match filter.query_value() {
            Some(value) => format!("/tokens?status={value}"),
            None => "/tokens".to_string(),
        };
        let class = if filter == active {
            "filter-chip active"
        } else {
            "filter-chip"
        };
        html.push_str(&format!(
            r#"<a class="{class}" href="{href}">{} <span>{count}</span></a>"#,
            filter.label()
        ));
    }
    html
}

fn services_table(services: &[ServiceOverview]) -> String {
    if services.is_empty() {
        return empty_state("No services are registered yet.");
    }
    let mut rows = String::new();
    for service in services {
        let schema = match &service.schema {
            Some(schema) => format!(
                "{} resource type{} · {} action{} · {} constraint{}",
                schema.resource_types.len(),
                plural(schema.resource_types.len()),
                schema.actions.len(),
                plural(schema.actions.len()),
                schema.constraints.len(),
                plural(schema.constraints.len()),
            ),
            None => r#"<span class="muted">No schema registered</span>"#.to_string(),
        };
        rows.push_str(&format!(
            r#"<tr>
  <td><a class="row-title" href="/services/{name}">{name}</a></td>
  <td><code>{namespace}</code></td>
  <td>{schema}</td>
  <td class="num"><span class="state state-active">{active}</span><span class="sep">/</span>{total}</td>
</tr>"#,
            name = escape_html(&service.name),
            namespace = escape_html(&service.namespace),
            schema = schema,
            active = service.tokens.active,
            total = service.tokens.total,
        ));
    }
    format!(
        r#"<div class="table-wrap"><table class="data-table">
  <thead><tr><th>Service</th><th>Namespace</th><th>Configured schema</th><th class="num">Active / total JWTs</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#
    )
}

fn service_detail_main(
    service: &ServiceOverview,
    usage: &HashMap<String, TokenCounts>,
    now: u64,
) -> String {
    let mut html = format!(
        r#"<div class="breadcrumb"><a href="/services">Services</a><span>/</span><span>{name}</span></div>
<section class="panel">
  <div class="panel-head"><div><h2>{name}</h2><p class="muted">Namespace <code>{namespace}</code> · registered {created}</p></div><span class="pill">service</span></div>
  <div class="mini-stats">
    <div><span class="mini-value state-active">{active}</span><span class="mini-label">Active now</span></div>
    <div><span class="mini-value">{total}</span><span class="mini-label">Total issued</span></div>
    <div><span class="mini-value">{revoked}</span><span class="mini-label">Revoked</span></div>
    <div><span class="mini-value">{expired}</span><span class="mini-label">Expired</span></div>
  </div>
</section>"#,
        name = escape_html(&service.name),
        namespace = escape_html(&service.namespace),
        created = relative_time(now, service.created_at),
        active = service.tokens.active,
        total = service.tokens.total,
        revoked = service.tokens.revoked,
        expired = service.tokens.expired,
    );
    match &service.schema {
        Some(schema) => {
            html.push_str(&schema_panel(schema, service.schema_updated_at, now));
            html.push_str(&issued_capability_panel(
                &service.namespace,
                usage,
                "Issued capabilities in this namespace",
            ));
        }
        None => {
            html.push_str(
                r#"<section class="panel"><div class="empty">This service has not registered a capability schema. Only the built-in delegation capability can be issued for it.</div></section>"#,
            );
        }
    }
    html
}

fn schema_panel(schema: &Schema, updated_at: Option<u64>, now: u64) -> String {
    let resource_types = if schema.resource_types.is_empty() {
        r#"<span class="muted">None</span>"#.to_string()
    } else {
        schema
            .resource_types
            .iter()
            .map(|resource_type| match &resource_type.parent {
                Some(parent) => format!(
                    r#"<span class="chip">{name} <span class="chip-note">child of {parent}</span></span>"#,
                    name = escape_html(&resource_type.name),
                    parent = escape_html(parent),
                ),
                None => format!(
                    r#"<span class="chip">{}</span>"#,
                    escape_html(&resource_type.name)
                ),
            })
            .collect::<Vec<_>>()
            .join("")
    };
    let actions = chips(&schema.actions);
    let constraints = if schema.constraints.is_empty() {
        r#"<span class="muted">None</span>"#.to_string()
    } else {
        schema
            .constraints
            .iter()
            .map(|constraint| {
                format!(
                    r#"<span class="chip">{name} <span class="chip-note">{kind}</span></span>"#,
                    name = escape_html(&constraint.name),
                    kind = match constraint.kind {
                        crate::schema::ConstraintKind::Glob => "glob",
                        crate::schema::ConstraintKind::String => "string",
                    },
                )
            })
            .collect::<Vec<_>>()
            .join("")
    };
    let updated = updated_at
        .map(|time| format!("Updated {}", relative_time(now, time)))
        .unwrap_or_default();
    format!(
        r#"<section class="panel">
  <div class="panel-head"><div><h2>Configured schema</h2><p class="muted">Namespace <code>{namespace}</code> · {updated}</p></div></div>
  <div class="schema-grid">
    <div class="schema-block"><h3>Resource types</h3><div class="chip-row">{resource_types}</div></div>
    <div class="schema-block"><h3>Actions</h3><div class="chip-row">{actions}</div></div>
    <div class="schema-block"><h3>Constraints</h3><div class="chip-row">{constraints}</div></div>
  </div>
</section>"#,
        namespace = escape_html(&schema.namespace),
    )
}

fn capability_card(
    title: &str,
    namespace: &str,
    schema: Option<&Schema>,
    usage: &HashMap<String, TokenCounts>,
) -> String {
    let schema_html = match schema {
        Some(schema) => {
            let resource_types = schema
                .resource_types
                .iter()
                .map(|resource_type| match &resource_type.parent {
                    Some(parent) => format!(
                        "{} &larr; {}",
                        escape_html(&resource_type.name),
                        escape_html(parent)
                    ),
                    None => escape_html(&resource_type.name),
                })
                .collect::<Vec<_>>()
                .join(" · ");
            let actions = schema
                .actions
                .iter()
                .map(|action| format!("<code>{}</code>", escape_html(action)))
                .collect::<Vec<_>>()
                .join(" ");
            let constraints = if schema.constraints.is_empty() {
                r#"<span class="muted">none</span>"#.to_string()
            } else {
                schema
                    .constraints
                    .iter()
                    .map(|constraint| {
                        format!(
                            "{} ({})",
                            escape_html(&constraint.name),
                            match constraint.kind {
                                crate::schema::ConstraintKind::Glob => "glob",
                                crate::schema::ConstraintKind::String => "string",
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!(
                r#"<div class="cap-schema">
  <div><span class="field-label">Resource types</span><span>{resource_types}</span></div>
  <div><span class="field-label">Actions</span><span class="action-list">{actions}</span></div>
  <div><span class="field-label">Constraints</span><span>{constraints}</span></div>
</div>"#,
                resource_types = if resource_types.is_empty() {
                    r#"<span class="muted">none</span>"#.to_string()
                } else {
                    resource_types
                }
            )
        }
        None => r#"<div class="empty">No schema has been registered for this namespace.</div>"#
            .to_string(),
    };
    format!(
        r#"<section class="panel capability-card">
  <div class="panel-head"><div><h2>{title}</h2><p class="muted">Namespace <code>{namespace}</code></p></div></div>
  {schema_html}
  {issued}
</section>"#,
        title = escape_html(title),
        namespace = escape_html(namespace),
        issued = issued_capability_panel(namespace, usage, "Exact capabilities recorded on JWTs"),
    )
}

fn issued_capability_panel(
    namespace: &str,
    usage: &HashMap<String, TokenCounts>,
    heading: &str,
) -> String {
    let mut entries: Vec<(&String, &TokenCounts)> = usage
        .iter()
        .filter(|(capability, _)| capability_namespace(capability) == namespace)
        .collect();
    entries.sort_by(|(left_cap, left), (right_cap, right)| {
        right
            .active
            .cmp(&left.active)
            .then_with(|| right.total.cmp(&left.total))
            .then_with(|| left_cap.cmp(right_cap))
    });
    let mut rows = String::new();
    for (capability, counts) in entries {
        rows.push_str(&format!(
            r#"<tr>
  <td><code class="capability">{}</code></td>
  <td class="num"><span class="state state-active">{}</span></td>
  <td class="num">{}</td>
  <td class="num">{}</td>
</tr>"#,
            escape_html(capability),
            counts.active,
            counts.expired,
            counts.total,
        ));
    }
    let body = if rows.is_empty() {
        empty_state("No issued JWT carries a capability in this namespace.")
    } else {
        format!(
            r#"<div class="table-wrap"><table class="data-table compact">
  <thead><tr><th>Capability</th><th class="num">Active now</th><th class="num">Expired</th><th class="num">Total</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#
        )
    };
    format!(
        r#"<div class="sub-section"><h3>{heading}</h3>{body}</div>"#,
        heading = escape_html(heading)
    )
}

fn tokens_table(tokens: &[TokenRecord], now: u64, compact: bool) -> String {
    if tokens.is_empty() {
        return empty_state("No JWTs have been issued yet.");
    }
    let mut rows = String::new();
    for token in tokens {
        let status = token.status(now);
        let jti = short_jti(&token.jti);
        let capability_count = token.capabilities.len();
        let child = if token.depth == 0 {
            "root".to_string()
        } else {
            format!("depth {}", token.depth)
        };
        let expiry = match status {
            TokenStatus::Active => format!("expires {}", relative_future(now, token.expires_at)),
            TokenStatus::Expired => format!("expired {}", relative_time(now, token.expires_at)),
            TokenStatus::Revoked => format!(
                "revoked {}",
                token
                    .revoked_at
                    .map(|time| relative_time(now, time))
                    .unwrap_or_default()
            ),
        };
        if compact {
            rows.push_str(&format!(
                r#"<tr>
  <td><a class="mono-link" href="/tokens/{full_jti}" title="{full_jti}">{jti}</a></td>
  <td class="subject-cell">{subject}</td>
  <td><code>{issued_by}</code></td>
  <td>{state_badge}</td>
  <td class="time-cell">{expiry}</td>
</tr>"#,
                full_jti = escape_html(&token.jti),
                jti = escape_html(&jti),
                subject = escape_html(&token.subject),
                issued_by = escape_html(&token.issued_by),
                state_badge = state_badge(status),
                expiry = escape_html(&expiry),
            ));
        } else {
            rows.push_str(&format!(
                r#"<tr>
  <td><a class="mono-link" href="/tokens/{full_jti}" title="{full_jti}">{jti}</a><div class="row-sub">{child}</div></td>
  <td class="subject-cell">{subject}</td>
  <td><code>{issued_by}</code></td>
  <td>{capability_count} capabilit{cap_plural}</td>
  <td>{state_badge}</td>
  <td class="time-cell">{expiry}</td>
</tr>"#,
                full_jti = escape_html(&token.jti),
                jti = escape_html(&jti),
                child = escape_html(&child),
                subject = escape_html(&token.subject),
                issued_by = escape_html(&token.issued_by),
                capability_count = capability_count,
                cap_plural = if capability_count == 1 { "y" } else { "ies" },
                state_badge = state_badge(status),
                expiry = escape_html(&expiry),
            ));
        }
    }
    if compact {
        format!(
            r#"<div class="table-wrap"><table class="data-table">
  <thead><tr><th>JWT</th><th>Subject</th><th>Issued by</th><th>State</th><th>Validity</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#
        )
    } else {
        format!(
            r#"<div class="table-wrap"><table class="data-table">
  <thead><tr><th>JWT</th><th>Subject</th><th>Issued by</th><th>Capabilities</th><th>State</th><th>Validity</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#
        )
    }
}

fn token_detail_main(token: &TokenRecord, lineage: &[TokenRecord], now: u64) -> String {
    let status = token.status(now);
    let audience = token.audience.join(", ");
    let capabilities = token
        .capabilities
        .iter()
        .map(|capability| {
            format!(
                r#"<li><code class="capability">{}</code></li>"#,
                escape_html(capability)
            )
        })
        .collect::<Vec<_>>()
        .join("");
    let act = token
        .act
        .as_ref()
        .map(|act| {
            format!(
                "{} (token {})",
                escape_html(&act.sub),
                escape_html(act.jti.as_deref().unwrap_or("—"))
            )
        })
        .unwrap_or_else(|| r#"<span class="muted">None</span>"#.to_string());
    let trace = token
        .trace_id
        .as_deref()
        .map(escape_html)
        .unwrap_or_else(|| r#"<span class="muted">None</span>"#.to_string());
    let revoked = token
        .revoked_at
        .map(|time| format!("{} ({})", relative_time(now, time), time))
        .unwrap_or_else(|| r#"<span class="muted">Not revoked</span>"#.to_string());
    let parent = token
        .parent_jti
        .as_deref()
        .map(|jti| {
            format!(
                r#"<a class="mono-link" href="/tokens/{jti}">{}</a>"#,
                escape_html(&short_jti(jti)),
                jti = escape_html(jti)
            )
        })
        .unwrap_or_else(|| r#"<span class="muted">None (root)</span>"#.to_string());
    let root = format!(
        r#"<a class="mono-link" href="/tokens/{root_jti}">{}</a>"#,
        escape_html(&short_jti(&token.root_jti)),
        root_jti = escape_html(&token.root_jti)
    );
    let selected = token
        .revoked_at
        .map(|time| format!("revoked {}", relative_time(now, time)))
        .unwrap_or_else(|| match status {
            TokenStatus::Active => format!("expires {}", relative_future(now, token.expires_at)),
            TokenStatus::Expired => format!("expired {}", relative_time(now, token.expires_at)),
            TokenStatus::Revoked => "revoked".to_string(),
        });
    let issued = format!(
        "{} ({})",
        relative_time(now, token.issued_at),
        token.issued_at
    );
    let mut lineage_rows = String::new();
    for entry in lineage {
        let entry_status = entry.status(now);
        let selected_class = if entry.jti == token.jti {
            " lineage-selected"
        } else {
            ""
        };
        let indent = entry.depth.min(8);
        let marker = if entry.depth == 0 {
            "●".to_string()
        } else {
            "↳".to_string()
        };
        lineage_rows.push_str(&format!(
            r#"<tr class="lineage-row{selected_class}">
  <td><span class="tree-marker indent-{indent}">{marker}</span><a class="mono-link" href="/tokens/{jti}" title="{jti}">{short}</a></td>
  <td>{subject}</td>
  <td><code>{issued_by}</code></td>
  <td class="num">{depth}</td>
  <td>{state}</td>
</tr>"#,
            jti = escape_html(&entry.jti),
            short = escape_html(&short_jti(&entry.jti)),
            subject = escape_html(&entry.subject),
            issued_by = escape_html(&entry.issued_by),
            depth = entry.depth,
            state = state_badge(entry_status),
        ));
    }
    format!(
        r#"<div class="breadcrumb"><a href="/tokens">Tokens</a><span>/</span><span>{short}</span></div>
<section class="panel token-summary">
  <div class="panel-head"><div><h2>JWT <code>{short}</code></h2><p class="muted">{subject} · {issued_by}</p></div><span class="state {state_class}">{state_label}</span></div>
  <div class="field-grid">
    <div><span class="field-label">Subject</span><span>{subject}</span></div>
    <div><span class="field-label">Issued by</span><span><code>{issued_by}</code></span></div>
    <div><span class="field-label">Audience</span><span>{audience}</span></div>
    <div><span class="field-label">Depth</span><span>{depth}</span></div>
    <div><span class="field-label">Status</span><span>{selected}</span></div>
    <div><span class="field-label">Issued</span><span>{issued}</span></div>
    <div><span class="field-label">Expires</span><span>{expires} ({expires_at})</span></div>
    <div><span class="field-label">Revoked</span><span>{revoked}</span></div>
    <div><span class="field-label">Parent</span><span>{parent}</span></div>
    <div><span class="field-label">Root</span><span>{root}</span></div>
    <div><span class="field-label">Trace ID</span><span>{trace}</span></div>
    <div><span class="field-label">Actor</span><span>{act}</span></div>
  </div>
  <div class="sub-section"><h3>Capabilities</h3><ul class="cap-list">{capabilities}</ul></div>
</section>
<section class="panel">
  <div class="panel-head"><div><h2>Lineage</h2><p class="muted">{lineage_count} token{plural} rooted at {root_short}</p></div></div>
  <div class="table-wrap"><table class="data-table">
    <thead><tr><th>JWT</th><th>Subject</th><th>Issued by</th><th class="num">Depth</th><th>State</th></tr></thead>
    <tbody>{lineage_rows}</tbody>
  </table></div>
</section>"#,
        short = escape_html(&short_jti(&token.jti)),
        subject = escape_html(&token.subject),
        issued_by = escape_html(&token.issued_by),
        state_class = state_class(status),
        state_label = state_label(status),
        audience = escape_html(&audience),
        depth = token.depth,
        selected = escape_html(&selected),
        issued = issued,
        expires = relative_future(now, token.expires_at),
        expires_at = token.expires_at,
        lineage_count = lineage.len(),
        plural = if lineage.len() == 1 { "" } else { "s" },
        root_short = escape_html(&short_jti(&token.root_jti)),
    )
}

fn revocations_table(tokens: &[TokenRecord], now: u64) -> String {
    if tokens.is_empty() {
        return empty_state("No JWTs have been revoked.");
    }
    let mut rows = String::new();
    for token in tokens {
        let revoked_at = token.revoked_at.unwrap_or(0);
        rows.push_str(&format!(
            r#"<tr>
  <td><a class="mono-link" href="/tokens/{jti}" title="{jti}">{short}</a></td>
  <td><a class="mono-link" href="/tokens/{root}" title="{root}">{root_short}</a></td>
  <td>{subject}</td>
  <td><code>{issued_by}</code></td>
  <td class="time-cell">{revoked}</td>
</tr>"#,
            jti = escape_html(&token.jti),
            short = escape_html(&short_jti(&token.jti)),
            root = escape_html(&token.root_jti),
            root_short = escape_html(&short_jti(&token.root_jti)),
            subject = escape_html(&token.subject),
            issued_by = escape_html(&token.issued_by),
            revoked = relative_time(now, revoked_at),
        ));
    }
    format!(
        r#"<div class="table-wrap"><table class="data-table">
  <thead><tr><th>JWT</th><th>Root</th><th>Subject</th><th>Issued by</th><th>Revoked</th></tr></thead>
  <tbody>{rows}</tbody>
</table></div>"#
    )
}

fn pagination(base: &str, status: Option<&str>, page: u64, total: u64, page_size: u64) -> String {
    let pages = total.div_ceil(page_size).max(1);
    if pages <= 1 {
        return String::new();
    }
    let link = |target: u64| {
        let mut query = form_urlencoded::Serializer::new(String::new());
        if let Some(status) = status {
            query.append_pair("status", status);
        }
        if target > 1 {
            query.append_pair("page", &target.to_string());
        }
        let query = query.finish();
        if query.is_empty() {
            base.to_string()
        } else {
            format!("{base}?{query}")
        }
    };
    let mut html = String::from(r#"<div class="pagination">"#);
    if page > 1 {
        html.push_str(&format!(
            r#"<a class="btn btn-sm" href="{}">Previous</a>"#,
            escape_html(&link(page - 1))
        ));
    }
    html.push_str(&format!(
        r#"<span class="page-count">Page {page} of {pages}</span>"#
    ));
    if page < pages {
        html.push_str(&format!(
            r#"<a class="btn btn-sm" href="{}">Next</a>"#,
            escape_html(&link(page + 1))
        ));
    }
    html.push_str("</div>");
    html
}

fn about_rail(ui: &UiConfig, issuer: &str, session: &SessionRecord, now: u64) -> String {
    let groups = if session.groups.is_empty() {
        r#"<span class="muted">None</span>"#.to_string()
    } else {
        session
            .groups
            .iter()
            .map(|group| format!(r#"<span class="badge">{}</span>"#, escape_html(group)))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let email = session
        .email
        .as_deref()
        .map(|email| format!(r#"<div class="rail-email">{}</div>"#, escape_html(email)))
        .unwrap_or_default();
    format!(
        r#"<section class="rail-section">
  <h2>About Whittle</h2>
  <p>A capability token issuance and attenuation service. This page shows configured schemas and persisted JWT lineage; it does not issue tokens.</p>
  <dl class="meta-list">
    <dt>Token issuer</dt><dd><code>{issuer}</code></dd>
    <dt>Public UI</dt><dd><code>{public_origin}</code></dd>
    <dt>OIDC provider</dt><dd><a href="{oidc_issuer}">{oidc_issuer}</a></dd>
  </dl>
</section>
<section class="rail-section">
  <h2>Signed in</h2>
  <div class="rail-identity"><span class="avatar avatar-lg">{initial}</span><div><strong>{display_name}</strong>{email}</div></div>
  <dl class="meta-list">
    <dt>Groups</dt><dd>{groups}</dd>
    <dt>Session expires</dt><dd>{session_expiry}</dd>
  </dl>
</section>
<section class="rail-section">
  <h2>Endpoints</h2>
  <ul class="rail-links">
    <li><a href="/jwks">Public JWKS</a></li>
    <li><a href="/.well-known/openid-configuration">Whittle OIDC discovery</a></li>
    <li><a href="/healthz">Health</a></li>
  </ul>
</section>"#,
        issuer = escape_html(issuer),
        public_origin = escape_html(&ui.oidc.public_origin()),
        oidc_issuer = escape_html(ui.oidc.issuer()),
        initial = initial(&session.display_name),
        display_name = escape_html(&session.display_name),
        groups = groups,
        session_expiry = relative_future(now, session.expires_at),
    )
}

#[allow(clippy::too_many_arguments)]
fn render_page(
    session: &SessionRecord,
    heading: &str,
    crumb: &str,
    nav: &Nav,
    main: String,
    rail: String,
    _now: u64,
) -> Response {
    let tabs = tabs(nav);
    let version = env!("CARGO_PKG_VERSION");
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{heading_plain} · Whittle</title>
  <link rel="stylesheet" href="/ui/site.css">
</head>
<body>
<header class="topbar">
  <div class="topbar-left">
    <a class="brand" href="/"><span class="brand-mark">w</span><span class="brand-name">whittle</span></a>
    <span class="version">v{version}</span>
    <span class="crumbs">whittle <span class="slash">/</span> {crumb}</span>
  </div>
  <div class="topbar-right">
    <span class="avatar">{initial}</span>
    <span class="user-text"><span class="user-name">{display_name}</span><span class="user-email">{user_email}</span></span>
    <form method="post" action="/logout"><button class="btn btn-sm" type="submit">Sign out</button></form>
  </div>
</header>
<div class="container">
  <div class="page-head"><h1>{heading}</h1><span class="pill">OIDC</span></div>
  {tabs}
  <div class="content">
    <main class="main">{main}</main>
    <aside class="rail">{rail}</aside>
  </div>
</div>
</body>
</html>"#,
        heading_plain = escape_html(heading),
        heading = escape_html(heading),
        crumb = escape_html(crumb),
        initial = initial(&session.display_name),
        display_name = escape_html(&session.display_name),
        user_email = escape_html(session.email.as_deref().unwrap_or("")),
    );
    html_response(StatusCode::OK, html)
}

fn tabs(nav: &Nav) -> String {
    let items = [
        ("overview", "/", "Overview", None),
        (
            "services",
            "/services",
            "Services",
            Some(nav.services.to_string()),
        ),
        (
            "capabilities",
            "/capabilities",
            "Capabilities",
            Some(nav.capabilities.to_string()),
        ),
        (
            "tokens",
            "/tokens",
            "Tokens",
            Some(nav.tokens.total.to_string()),
        ),
        (
            "revocations",
            "/revocations",
            "Revocations",
            Some(nav.tokens.revoked.to_string()),
        ),
    ];
    let mut html = String::from(r#"<nav class="tabs" aria-label="Whittle">"#);
    for (key, href, label, count) in items {
        let class = if nav.active == key {
            "tab active"
        } else {
            "tab"
        };
        let icon = tab_icon(key);
        let counter = count
            .map(|count| format!(r#"<span class="counter">{count}</span>"#))
            .unwrap_or_default();
        html.push_str(&format!(
            r#"<a class="{class}" href="{href}">{icon}<span>{label}</span>{counter}</a>"#
        ));
    }
    html.push_str("</nav>");
    html
}

fn tab_icon(key: &str) -> &'static str {
    match key {
        "overview" => {
            r#"<svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><rect x="2" y="2" width="4" height="4" rx="1"/><rect x="10" y="2" width="4" height="4" rx="1"/><rect x="2" y="10" width="4" height="4" rx="1"/><rect x="10" y="10" width="4" height="4" rx="1"/></svg>"#
        }
        "services" => {
            r#"<svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M2.5 4.5 8 2l5.5 2.5v7L8 14l-5.5-2.5z"/><path d="M2.5 4.5 8 7l5.5-2.5M8 7v7"/></svg>"#
        }
        "capabilities" => {
            r#"<svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><circle cx="5" cy="8" r="2.5"/><path d="M7.5 8H14M11 8v2M13 8v1.5"/></svg>"#
        }
        "tokens" => {
            r#"<svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><path d="M2.5 2.5h6l5 5-5.5 5.5-5.5-5.5z"/><circle cx="5.5" cy="5.5" r="1"/></svg>"#
        }
        _ => {
            r#"<svg class="icon" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="5"/><path d="M4.5 4.5l7 7"/></svg>"#
        }
    }
}

fn state_badge(status: TokenStatus) -> String {
    format!(
        r#"<span class="state {class}">{label}</span>"#,
        class = state_class(status),
        label = state_label(status)
    )
}

fn state_class(status: TokenStatus) -> &'static str {
    match status {
        TokenStatus::Active => "state-active",
        TokenStatus::Expired => "state-expired",
        TokenStatus::Revoked => "state-revoked",
    }
}

fn state_label(status: TokenStatus) -> &'static str {
    match status {
        TokenStatus::Active => "Active",
        TokenStatus::Expired => "Expired",
        TokenStatus::Revoked => "Revoked",
    }
}

fn chips(values: &[String]) -> String {
    if values.is_empty() {
        return r#"<span class="muted">None</span>"#.to_string();
    }
    values
        .iter()
        .map(|value| format!(r#"<span class="chip">{}</span>"#, escape_html(value)))
        .collect::<Vec<_>>()
        .join("")
}

fn capability_namespace(capability: &str) -> &str {
    capability.split(':').next().unwrap_or("")
}

fn short_jti(jti: &str) -> String {
    if jti.len() <= 14 {
        jti.to_string()
    } else {
        format!("{}…", &jti[..14])
    }
}

fn initial(name: &str) -> String {
    name.chars()
        .find(|character| !character.is_whitespace())
        .map(|character| character.to_uppercase().collect::<String>())
        .unwrap_or_else(|| "?".to_string())
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

fn relative_time(now: u64, timestamp: u64) -> String {
    if timestamp == 0 {
        return "at epoch".to_string();
    }
    if timestamp > now {
        relative_future(now, timestamp)
    } else {
        let age = now.saturating_sub(timestamp);
        if age == 0 {
            "just now".to_string()
        } else {
            format!("{} ago", duration(age))
        }
    }
}

fn relative_future(now: u64, timestamp: u64) -> String {
    if timestamp <= now {
        format!("{} ago", duration(now.saturating_sub(timestamp)))
    } else {
        format!("in {}", duration(timestamp.saturating_sub(now)))
    }
}

fn duration(seconds: u64) -> String {
    if seconds < 60 {
        format!("{seconds} second{}", if seconds == 1 { "" } else { "s" })
    } else if seconds < 3600 {
        let minutes = seconds / 60;
        format!("{minutes} minute{}", if minutes == 1 { "" } else { "s" })
    } else if seconds < 86_400 {
        let hours = seconds / 3600;
        format!("{hours} hour{}", if hours == 1 { "" } else { "s" })
    } else {
        let days = seconds / 86_400;
        format!("{days} day{}", if days == 1 { "" } else { "s" })
    }
}

fn empty_state(message: &str) -> String {
    format!(r#"<div class="empty">{}</div>"#, escape_html(message))
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn not_configured() -> Response {
    message_response(
        StatusCode::NOT_FOUND,
        "Not found",
        "Page not available",
        "The Whittle web interface is not configured on this server.",
    )
}

fn not_found(title: &str, message: &str) -> Response {
    message_response(StatusCode::NOT_FOUND, title, title, message)
}

fn store_error(error: crate::store::StoreError) -> Response {
    tracing::warn!(%error, "UI data query failed");
    message_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Error",
        "Overview unavailable",
        "Whittle could not read the persisted state.",
    )
}

pub(super) fn message_response(
    status: StatusCode,
    title: &str,
    heading: &str,
    message: &str,
) -> Response {
    let version = env!("CARGO_PKG_VERSION");
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} · Whittle</title>
  <link rel="stylesheet" href="/ui/site.css">
</head>
<body>
<header class="topbar">
  <div class="topbar-left"><a class="brand" href="/"><span class="brand-mark">w</span><span class="brand-name">whittle</span></a><span class="version">v{version}</span></div>
</header>
<main class="message-page">
  <div class="message-card">
    <span class="pill">OIDC</span>
    <h1>{heading}</h1>
    <p>{message}</p>
    <a class="btn" href="/">Return to overview</a>
  </div>
</main>
</body>
</html>"#,
        title = escape_html(title),
        heading = escape_html(heading),
        message = escape_html(message),
    );
    html_response(status, html)
}

fn html_response(status: StatusCode, html: String) -> Response {
    let mut response = (status, axum::response::Html(html)).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    response
}
