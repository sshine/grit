use super::*;

#[derive(Debug, Deserialize)]
pub(super) struct LoginQuery {
    return_to: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

pub(super) async fn require_session(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    if state.ui.is_none() {
        return message_response(
            StatusCode::NOT_FOUND,
            "Not found",
            "Page not available",
            "The Whittle web interface is not configured on this server.",
        );
    }
    let session = match current_session(&state, request.headers()).await {
        Ok(session) => session,
        Err(error) => {
            tracing::warn!(%error, "failed to load browser session");
            return message_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Error",
                "Session unavailable",
                "The browser session could not be loaded.",
            );
        }
    };
    let Some(session) = session else {
        let target = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        let query = form_urlencoded::Serializer::new(String::new())
            .append_pair("return_to", target)
            .finish();
        return Redirect::to(&format!("/login?{query}")).into_response();
    };
    request
        .extensions_mut()
        .insert(UiSession { record: session });
    next.run(request).await
}

pub(super) async fn site_css() -> Response {
    let mut response = SITE_CSS.into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

pub(super) async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LoginQuery>,
) -> Response {
    let Some(ui) = state.ui.as_ref() else {
        return message_response(
            StatusCode::NOT_FOUND,
            "Not found",
            "Page not available",
            "The Whittle web interface is not configured on this server.",
        );
    };
    match current_session(&state, &headers).await {
        Ok(Some(_)) => return Redirect::to("/").into_response(),
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(%error, "failed to check existing browser session");
        }
    }

    let now = util::unix_now();
    let Ok(state_value) = util::generate_secret() else {
        return message_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            "Sign-in unavailable",
            "Whittle could not create a login transaction.",
        );
    };
    let Ok(nonce) = util::generate_secret() else {
        return message_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            "Sign-in unavailable",
            "Whittle could not create a login transaction.",
        );
    };
    let Ok(code_verifier) = util::generate_secret() else {
        return message_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            "Sign-in unavailable",
            "Whittle could not create a login transaction.",
        );
    };
    let stored = LoginState {
        state: state_value.clone(),
        nonce,
        code_verifier: code_verifier.clone(),
        return_to: sanitize_return_to(query.return_to.as_deref()),
        expires_at: now.saturating_add(LOGIN_STATE_TTL_SECONDS),
    };
    if let Err(error) = state.core.store().insert_login_state(&stored, now) {
        tracing::warn!(%error, "failed to store OIDC login transaction");
        return message_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            "Sign-in unavailable",
            "Whittle could not store the login transaction.",
        );
    }
    let challenge = pkce_challenge(&code_verifier);
    let authorization_url = match ui
        .oidc
        .authorization_url(&stored.state, &stored.nonce, &challenge)
        .await
    {
        Ok(url) => url,
        Err(error) => {
            tracing::warn!(%error, "failed to start OIDC login");
            return message_response(
                StatusCode::BAD_GATEWAY,
                "Sign-in failed",
                "ZITADEL is unavailable",
                "Whittle could not fetch the OIDC provider configuration.",
            );
        }
    };
    let mut response = Redirect::to(&authorization_url).into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(STATE_COOKIE, &state_value, "/auth", LOGIN_STATE_TTL_SECONDS),
    );
    response
}

pub(super) async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let Some(ui) = state.ui.as_ref() else {
        return message_response(
            StatusCode::NOT_FOUND,
            "Not found",
            "Page not available",
            "The Whittle web interface is not configured on this server.",
        );
    };
    if let Some(error) = query.error {
        let description = query
            .error_description
            .unwrap_or_else(|| "The OIDC provider rejected the sign-in request.".to_string());
        let mut response = message_response(
            StatusCode::BAD_REQUEST,
            "Sign-in failed",
            "Sign-in failed",
            &format!("{error}: {description}"),
        );
        clear_state_cookie(&mut response);
        return response;
    }
    let (Some(code), Some(returned_state)) = (query.code, query.state) else {
        return message_response(
            StatusCode::BAD_REQUEST,
            "Sign-in failed",
            "Incomplete callback",
            "The OIDC callback did not include an authorization code and state.",
        );
    };
    let cookie_state = cookie_value(&headers, STATE_COOKIE);
    let state_matches = cookie_state
        .as_deref()
        .is_some_and(|value| util::constant_time_eq(value.as_bytes(), returned_state.as_bytes()));
    if !state_matches {
        return message_response(
            StatusCode::BAD_REQUEST,
            "Sign-in failed",
            "Login state mismatch",
            "The login transaction does not belong to this browser session.",
        );
    }
    let now = util::unix_now();
    let stored = match state.core.store().take_login_state(&returned_state) {
        Ok(Some(stored)) => stored,
        Ok(None) => {
            let mut response = message_response(
                StatusCode::BAD_REQUEST,
                "Sign-in failed",
                "Login expired",
                "This login transaction is unknown or was already used.",
            );
            clear_state_cookie(&mut response);
            return response;
        }
        Err(error) => {
            tracing::warn!(%error, "failed to consume OIDC login transaction");
            return message_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Error",
                "Sign-in failed",
                "The login transaction could not be loaded.",
            );
        }
    };
    if stored.expires_at <= now {
        let mut response = message_response(
            StatusCode::BAD_REQUEST,
            "Sign-in failed",
            "Login expired",
            "This login transaction has expired. Please start again.",
        );
        clear_state_cookie(&mut response);
        return response;
    }

    let identity = match ui
        .oidc
        .exchange_code(&code, &stored.code_verifier, &stored.nonce)
        .await
    {
        Ok(identity) => identity,
        Err(error) => {
            tracing::warn!(%error, "OIDC code exchange failed");
            let mut response = message_response(
                StatusCode::BAD_REQUEST,
                "Sign-in failed",
                "Sign-in failed",
                "ZITADEL could not complete the sign-in.",
            );
            clear_state_cookie(&mut response);
            return response;
        }
    };
    if !ui.oidc.allows_groups(&identity.groups) {
        let required = if ui.oidc.allowed_groups().is_empty() {
            "the configured project role".to_string()
        } else {
            ui.oidc.allowed_groups().join(", ")
        };
        let mut response = message_response(
            StatusCode::FORBIDDEN,
            "Access denied",
            "Access denied",
            &format!(
                "{} signed in successfully, but this account is not in the required ZITADEL group ({required}).",
                identity.display_name
            ),
        );
        clear_state_cookie(&mut response);
        return response;
    }

    let Ok(session_id) = util::generate_secret() else {
        return message_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            "Sign-in failed",
            "Whittle could not create a browser session.",
        );
    };
    let session = SessionRecord {
        subject: identity.subject,
        display_name: identity.display_name,
        email: identity.email,
        groups: identity.groups,
        created_at: now,
        expires_at: now.saturating_add(SESSION_TTL_SECONDS),
    };
    if let Err(error) =
        state
            .core
            .store()
            .insert_session(&util::hash_secret(&session_id), &session, now)
    {
        tracing::warn!(%error, "failed to store browser session");
        return message_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            "Sign-in failed",
            "Whittle could not store the browser session.",
        );
    }

    let mut response = Redirect::to(&stored.return_to).into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(SESSION_COOKIE, &session_id, "/", SESSION_TTL_SECONDS),
    );
    clear_state_cookie(&mut response);
    response
}

pub(super) async fn logout(
    State(state): State<AppState>,
    _session: Extension<UiSession>,
    headers: HeaderMap,
) -> Response {
    if let Some(session_id) = cookie_value(&headers, SESSION_COOKIE)
        && let Err(error) = state
            .core
            .store()
            .delete_session(&util::hash_secret(&session_id))
    {
        tracing::warn!(%error, "failed to delete browser session");
    }
    let mut response = Redirect::to("/login").into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(SESSION_COOKIE, "", "/", 0),
    );
    response
}

async fn current_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<SessionRecord>, crate::store::StoreError> {
    if state.ui.is_none() {
        return Ok(None);
    }
    let Some(session_id) = cookie_value(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    state
        .core
        .store()
        .find_session(&util::hash_secret(&session_id), util::unix_now())
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let Some((key, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if key == name {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn cookie_header(name: &str, value: &str, path: &str, max_age: u64) -> HeaderValue {
    let text =
        format!("{name}={value}; Path={path}; Max-Age={max_age}; HttpOnly; Secure; SameSite=Lax");
    HeaderValue::from_str(&text).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn clear_state_cookie(response: &mut Response) {
    response.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(STATE_COOKIE, "", "/auth", 0),
    );
}

fn sanitize_return_to(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return "/".to_string();
    };
    if raw.starts_with('/')
        && !raw.starts_with("//")
        && !raw.contains('\\')
        && raw.bytes().all(|byte| byte.is_ascii_graphic())
    {
        raw.to_string()
    } else {
        "/".to_string()
    }
}
