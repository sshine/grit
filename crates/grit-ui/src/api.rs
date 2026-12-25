use serde::{Deserialize, Serialize};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, Request, RequestCredentials, RequestInit, Response};

#[derive(Debug, Clone, Deserialize)]
pub struct ConfigResponse {
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub head: String,
    #[serde(default)]
    pub can_edit: bool,
    #[serde(default)]
    pub files: Vec<ConfigFile>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConfigFile {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub editable: bool,
}

#[derive(Debug, Serialize)]
pub struct SaveRequest<'a> {
    pub base_commit: &'a str,
    pub message: &'a str,
    pub files: Vec<SaveFile<'a>>,
}

#[derive(Debug, Serialize)]
pub struct SaveFile<'a> {
    pub path: &'a str,
    pub content: &'a str,
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub message: String,
}

impl ApiError {
    fn network(message: impl Into<String>) -> Self {
        Self {
            message: format!("Network error: {}", message.into()),
        }
    }

    fn from_http(status: u16, status_text: &str, body: &str) -> Self {
        #[derive(Deserialize)]
        struct ErrorEnvelope {
            error: Option<String>,
        }

        let server_message = serde_json::from_str::<ErrorEnvelope>(body)
            .ok()
            .and_then(|envelope| envelope.error)
            .map(|message| message.trim().to_string())
            .filter(|message| !message.is_empty())
            .or_else(|| {
                let trimmed = body.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    let mut snippet: String = trimmed.chars().take(240).collect();
                    if trimmed.chars().count() > 240 {
                        snippet.push('…');
                    }
                    Some(snippet)
                }
            });

        let message = match status {
            401 => match server_message {
                Some(detail) => format!("Sign-in required (401): {detail}"),
                None => "Sign-in required (401). Your session may have expired; sign in and reload this page.".to_string(),
            },
            403 => match server_message {
                Some(detail) => format!("Permission denied (403): {detail}"),
                None => "Permission denied (403). You do not have access to this configuration repository.".to_string(),
            },
            404 => match server_message {
                Some(detail) => format!("Configuration or repository not found (404): {detail}"),
                None => "Configuration or repository not found (404).".to_string(),
            },
            _ => {
                let mut message = format!("Request failed (HTTP {status}");
                if !status_text.is_empty() {
                    message.push(' ');
                    message.push_str(status_text);
                }
                message.push(')');
                if let Some(detail) = server_message {
                    message.push_str(": ");
                    message.push_str(&detail);
                }
                message
            }
        };

        Self { message }
    }
}

fn encode_path_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(encoded, "%{byte:02X}");
            }
        }
    }
    encoded
}

fn config_url(org: &str, repo: &str) -> String {
    let path = format!(
        "/api/v1/orgs/{}/repos/{}/config",
        encode_path_segment(org),
        encode_path_segment(repo)
    );
    match web_sys::window()
        .and_then(|window| window.location().origin().ok())
        .filter(|origin| !origin.is_empty() && origin != "null")
    {
        Some(origin) => format!("{origin}{path}"),
        None => path,
    }
}

async fn send(method: &str, url: &str, body: Option<String>) -> Result<ConfigResponse, ApiError> {
    let window =
        web_sys::window().ok_or_else(|| ApiError::network("browser window is unavailable"))?;

    let headers = Headers::new().map_err(|err| ApiError::network(describe_js_error(&err)))?;
    let options = RequestInit::new();
    options.set_method(method);
    options.set_credentials(RequestCredentials::SameOrigin);
    if let Some(body) = body {
        headers
            .set("Content-Type", "application/json")
            .map_err(|err| ApiError::network(describe_js_error(&err)))?;
        headers
            .set("Accept", "application/json")
            .map_err(|err| ApiError::network(describe_js_error(&err)))?;
        options.set_body(&JsValue::from_str(&body));
    } else {
        headers
            .set("Accept", "application/json")
            .map_err(|err| ApiError::network(describe_js_error(&err)))?;
    }
    options.set_headers_headers(&headers);

    let request = Request::new_with_str_and_init(url, &options)
        .map_err(|err| ApiError::network(describe_js_error(&err)))?;

    let response_value = JsFuture::from(window.fetch_with_request(&request))
        .await
        .map_err(|err| ApiError::network(describe_js_error(&err)))?;
    let response: Response = response_value
        .dyn_into()
        .map_err(|_| ApiError::network("unexpected fetch response"))?;

    let text_value = JsFuture::from(
        response
            .text()
            .map_err(|err| ApiError::network(describe_js_error(&err)))?,
    )
    .await
    .map_err(|err| ApiError::network(describe_js_error(&err)))?;
    let text = text_value.as_string().unwrap_or_default();

    if !response.ok() {
        return Err(ApiError::from_http(
            response.status(),
            &response.status_text(),
            &text,
        ));
    }

    serde_json::from_str::<ConfigResponse>(&text).map_err(|err| ApiError {
        message: format!("Invalid configuration response from server: {err}"),
    })
}

fn describe_js_error(error: &JsValue) -> String {
    error
        .as_string()
        .or_else(|| {
            js_sys::Reflect::get(error, &JsValue::from_str("message"))
                .ok()
                .and_then(|value| value.as_string())
        })
        .unwrap_or_else(|| format!("{error:?}"))
}

pub async fn fetch_config(org: &str, repo: &str) -> Result<ConfigResponse, ApiError> {
    send("GET", &config_url(org, repo), None).await
}

pub async fn save_config(
    org: &str,
    repo: &str,
    request: &SaveRequest<'_>,
) -> Result<ConfigResponse, ApiError> {
    let body = serde_json::to_string(request).map_err(|err| ApiError {
        message: format!("Could not encode configuration changes: {err}"),
    })?;
    send("PUT", &config_url(org, repo), Some(body)).await
}
