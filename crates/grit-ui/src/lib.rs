use std::cell::Cell;
use std::rc::Rc;

use leptos::prelude::*;
use leptos::task::spawn_local;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{BeforeUnloadEvent, HtmlElement};

mod api;

const STYLES: &str = include_str!("styles.css");
const SAVE_MESSAGE: &str = "Update grit configuration";

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileState {
    path: String,
    original: String,
    current: String,
    editable: bool,
}

impl FileState {
    fn is_dirty(&self) -> bool {
        self.original != self.current
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ConfigData {
    org: String,
    repo: String,
    head: String,
    can_edit: bool,
    files: Vec<FileState>,
}

impl ConfigData {
    fn from_response(
        response: api::ConfigResponse,
        fallback_org: &str,
        fallback_repo: &str,
    ) -> Self {
        let org = if response.org.trim().is_empty() {
            fallback_org.to_string()
        } else {
            response.org
        };
        let repo = if response.repo.trim().is_empty() {
            fallback_repo.to_string()
        } else {
            response.repo
        };
        let files = response
            .files
            .into_iter()
            .map(|file| FileState {
                path: file.path,
                original: file.content.clone(),
                current: file.content,
                editable: file.editable,
            })
            .collect();
        Self {
            org,
            repo,
            head: response.head,
            can_edit: response.can_edit,
            files,
        }
    }

    fn dirty_count(&self) -> usize {
        self.files.iter().filter(|file| file.is_dirty()).count()
    }

    fn is_dirty(&self) -> bool {
        self.files.iter().any(FileState::is_dirty)
    }
}

#[component]
fn App(org: String, repo: String, initial_file: String) -> impl IntoView {
    let data = RwSignal::new(None::<ConfigData>);
    let loading = RwSignal::new(true);
    let load_error = RwSignal::new(None::<String>);
    let loaded = RwSignal::new(false);
    let retry_tick = RwSignal::new(0u32);
    let selected_path = RwSignal::new(None::<String>);
    let saving = RwSignal::new(false);
    let save_error = RwSignal::new(None::<String>);
    let revision = RwSignal::new(0u32);

    // Fetch the initial configuration (or retry after an error).
    let fetch_org = org.clone();
    let fetch_repo = repo.clone();
    let fetch_initial_file = initial_file.clone();
    Effect::new(move |_| {
        let initial_file = fetch_initial_file.clone();
        let _ = retry_tick.get();
        loading.set(true);
        load_error.set(None);
        loaded.set(false);

        let org = fetch_org.clone();
        let repo = fetch_repo.clone();
        spawn_local(async move {
            match api::fetch_config(&org, &repo).await {
                Ok(response) => {
                    let config = ConfigData::from_response(response, &org, &repo);
                    let selected = config
                        .files
                        .iter()
                        .find(|file| file.path == initial_file)
                        .or_else(|| config.files.first())
                        .map(|file| file.path.clone());
                    data.set(Some(config));
                    selected_path.set(selected);
                    save_error.set(None);
                    saving.set(false);
                    revision.update(|value| *value += 1);
                    loaded.set(true);
                    loading.set(false);
                }
                Err(error) => {
                    data.set(None);
                    selected_path.set(None);
                    load_error.set(Some(error.message));
                    loaded.set(false);
                    loading.set(false);
                }
            }
        });
    });

    // Warn on page unload while edits are unapplied.
    let dirty_flag = Rc::new(Cell::new(false));
    {
        let dirty_flag = Rc::clone(&dirty_flag);
        Effect::new(move |_| {
            let dirty = data.with(|option| option.as_ref().is_some_and(ConfigData::is_dirty));
            dirty_flag.set(dirty);
        });
    }
    install_beforeunload(dirty_flag);

    view! {
        <div class="grit-app">
            <style>{STYLES}</style>
            {move || {
                if loading.get() {
                    view! { <div class="grit-state">"Loading configuration…"</div> }.into_any()
                } else if let Some(message) = load_error.get() {
                    view! {
                        <div class="grit-state grit-error" role="alert">
                            <p class="grit-state-message">{message}</p>
                            <button
                                type="button"
                                class="grit-button"
                                on:click=move |_| retry_tick.update(|value| *value += 1)
                            >
                                "Retry"
                            </button>
                        </div>
                    }
                    .into_any()
                } else if loaded.get() {
                    view! {
                        <EditorBody
                            data=data
                            selected_path=selected_path
                            saving=saving
                            save_error=save_error
                            revision=revision
                        />
                    }
                    .into_any()
                } else {
                    view! { <div class="grit-state">"Loading configuration…"</div> }.into_any()
                }
            }}
        </div>
    }
}

fn install_beforeunload(dirty_flag: Rc<Cell<bool>>) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let callback = Closure::<dyn FnMut(BeforeUnloadEvent)>::new(move |event: BeforeUnloadEvent| {
        if dirty_flag.get() {
            event.set_return_value("You have unapplied configuration changes.");
        }
    });
    let listener: &js_sys::Function = callback.as_js_value().unchecked_ref();
    if window
        .add_event_listener_with_callback("beforeunload", listener)
        .is_ok()
    {
        // The app is mounted for the lifetime of the page; keep the listener alive.
        callback.forget();
    }
}

#[component]
fn EditorBody(
    data: RwSignal<Option<ConfigData>>,
    selected_path: RwSignal<Option<String>>,
    saving: RwSignal<bool>,
    save_error: RwSignal<Option<String>>,
    revision: RwSignal<u32>,
) -> impl IntoView {
    let file_paths = Memo::new(move |_| {
        data.with(|option| {
            option
                .as_ref()
                .map(|config| {
                    config
                        .files
                        .iter()
                        .map(|file| file.path.clone())
                        .collect::<Vec<String>>()
                })
                .unwrap_or_default()
        })
    });
    let dirty_count =
        Memo::new(move |_| data.with(|option| option.as_ref().map_or(0, ConfigData::dirty_count)));
    let can_edit = Memo::new(move |_| {
        data.with(|option| option.as_ref().is_some_and(|config| config.can_edit))
    });
    let status_text = Memo::new(move |_| match dirty_count.get() {
        0 => "No unapplied changes".to_string(),
        1 => "1 unapplied change".to_string(),
        count => format!("{count} unapplied changes"),
    });
    let save_disabled =
        Memo::new(move |_| dirty_count.get() == 0 || !can_edit.get() || saving.get());

    let on_save = move |_| {
        if saving.get_untracked() {
            return;
        }
        let Some(config) = data.get_untracked() else {
            return;
        };
        if !config.can_edit {
            return;
        }
        let changed: Vec<(String, String)> = config
            .files
            .iter()
            .filter(|file| file.editable && file.is_dirty())
            .map(|file| (file.path.clone(), file.current.clone()))
            .collect();
        if changed.is_empty() {
            return;
        }

        let org = config.org.clone();
        let repo = config.repo.clone();
        let base_commit = config.head.clone();
        saving.set(true);
        save_error.set(None);

        spawn_local(async move {
            let files = changed
                .iter()
                .map(|(path, content)| api::SaveFile {
                    path: path.as_str(),
                    content: content.as_str(),
                })
                .collect();
            let request = api::SaveRequest {
                base_commit: &base_commit,
                message: SAVE_MESSAGE,
                files,
            };
            match api::save_config(&org, &repo, &request).await {
                Ok(response) => {
                    let updated = ConfigData::from_response(response, &org, &repo);
                    let selected = selected_path.get_untracked();
                    let next_selected = selected
                        .filter(|path| updated.files.iter().any(|file| &file.path == path))
                        .or_else(|| updated.files.first().map(|file| file.path.clone()));
                    data.set(Some(updated));
                    selected_path.set(next_selected);
                    revision.update(|value| *value += 1);
                    save_error.set(None);
                }
                Err(error) => {
                    save_error.set(Some(error.message));
                }
            }
            saving.set(false);
        });
    };

    view! {
        <div class="grit-workspace">
            {move || {
                (!can_edit.get()).then(|| {
                    view! {
                        <div class="grit-banner" role="status">
                            "Read-only: you do not have permission to edit this repository's configuration. Files are visible, but editing and saving are disabled."
                        </div>
                    }
                })
            }}
            <div class="grit-main">
                <aside class="grit-sidebar" aria-label="Configuration files">
                    <div class="grit-sidebar-title">"Files"</div>
                    {move || {
                        if file_paths.with(|paths| paths.is_empty()) {
                            view! { <div class="grit-empty-list">"No configuration files."</div> }
                                .into_any()
                        } else {
                            view! {
                                <div class="grit-files">
                                    <For each=move || file_paths.get() key=|path| path.clone() let:path>
                                        {file_row(path, data, selected_path)}
                                    </For>
                                </div>
                            }
                            .into_any()
                        }
                    }}
                </aside>
                <section class="grit-editor-pane" aria-label="Configuration editor">
                    {move || render_editor(data, selected_path, revision, file_paths)}
                </section>
            </div>
            <footer class="grit-footer">
                <div class="grit-footer-info">
                    {move || {
                        save_error.get().map(|message| {
                            view! {
                                <div class="grit-save-error" role="alert">
                                    {format!("Save failed: {message}")}
                                </div>
                            }
                        })
                    }}
                    <span class=move || {
                        if dirty_count.get() > 0 {
                            "grit-count grit-count-dirty"
                        } else {
                            "grit-count"
                        }
                    }>
                        {move || status_text.get()}
                    </span>
                </div>
                <div class="grit-footer-actions">
                    <button
                        type="button"
                        class="grit-save"
                        disabled=move || save_disabled.get()
                        on:click=on_save
                    >
                        {move || if saving.get() { "Saving..." } else { "Save" }}
                    </button>
                </div>
            </footer>
        </div>
    }
}

fn file_row(
    path: String,
    data: RwSignal<Option<ConfigData>>,
    selected_path: RwSignal<Option<String>>,
) -> impl IntoView {
    let click_path = path.clone();
    let selected_class_path = path.clone();
    let selected_aria_path = path.clone();
    let selected_dirty_path = path.clone();
    let flags_path = path.clone();
    let display_path = path;

    view! {
        <button
            type="button"
            class=move || {
                let mut classes = String::from("grit-file");
                if selected_path.get().as_deref() == Some(selected_class_path.as_str()) {
                    classes.push_str(" grit-file-selected");
                }
                let dirty = data.with(|option| {
                    option.as_ref().is_some_and(|config| {
                        config
                            .files
                            .iter()
                            .any(|file| file.path == selected_dirty_path && file.is_dirty())
                    })
                });
                if dirty {
                    classes.push_str(" grit-file-dirty");
                }
                classes
            }
            aria-current=move || {
                (selected_path.get().as_deref() == Some(selected_aria_path.as_str()))
                    .then_some("true")
            }
            on:click=move |_| selected_path.set(Some(click_path.clone()))
        >
            <span class="grit-file-path">{display_path}</span>
            <span class="grit-file-flags">
                {move || {
                    let (dirty, readonly) = data.with(|option| {
                        option
                            .as_ref()
                            .and_then(|config| {
                                config.files.iter().find(|file| file.path == flags_path).map(
                                    |file| (file.is_dirty(), !(file.editable && config.can_edit)),
                                )
                            })
                            .unwrap_or((false, false))
                    });
                    let dirty_badge = dirty.then(|| {
                        view! { <span class="grit-badge grit-badge-dirty">"modified"</span> }
                    });
                    let readonly_badge = readonly.then(|| {
                        view! { <span class="grit-badge">"read-only"</span> }
                    });
                    view! {
                        {dirty_badge}
                        {readonly_badge}
                    }
                }}
            </span>
        </button>
    }
}

fn render_editor(
    data: RwSignal<Option<ConfigData>>,
    selected_path: RwSignal<Option<String>>,
    revision: RwSignal<u32>,
    file_paths: Memo<Vec<String>>,
) -> AnyView {
    let _ = revision.get();
    let Some(path) = selected_path.get() else {
        let no_files = file_paths.with(|paths| paths.is_empty());
        let message = if no_files {
            "This configuration repository has no files."
        } else {
            "Select a file to view its contents."
        };
        return view! { <div class="grit-empty-editor">{message}</div> }.into_any();
    };

    let snapshot = data.with_untracked(|option| {
        option.as_ref().and_then(|config| {
            let can_edit = config.can_edit;
            config
                .files
                .iter()
                .find(|file| file.path == path)
                .cloned()
                .map(|file| (file, can_edit))
        })
    });
    let Some((file, can_edit)) = snapshot else {
        return view! { <div class="grit-empty-editor">"Select a file to view its contents."</div> }
            .into_any();
    };

    let file_editable = file.editable && can_edit;
    let textarea_class = if file_editable {
        "grit-textarea"
    } else {
        "grit-textarea grit-textarea-readonly"
    };
    let notice = if can_edit && !file.editable {
        Some("This file is read-only and cannot be edited.")
    } else {
        None
    };

    let input_path = file.path.clone();
    let on_input = move |event: web_sys::Event| {
        let value = event_target_value(&event);
        let path = input_path.clone();
        data.update(|option| {
            if let Some(config) = option.as_mut() {
                if config.can_edit {
                    if let Some(file) = config
                        .files
                        .iter_mut()
                        .find(|file| file.path == path && file.editable)
                    {
                        file.current = value;
                    }
                }
            }
        });
    };

    view! {
        <div class="grit-editor-header">
            <div class="grit-editor-path">{file.path.clone()}</div>
            {move || {
                let head = data.with(|option| {
                    option
                        .as_ref()
                        .map(|config| config.head.clone())
                        .unwrap_or_default()
                });
                if head.is_empty() {
                    None
                } else {
                    let short: String = head.chars().take(12).collect();
                    Some(
                        view! { <span class="grit-head" title=head>{format!("base {short}")}</span> },
                    )
                }
            }}
        </div>
        {notice.map(|message| view! { <div class="grit-notice" role="status">{message}</div> })}
        <textarea
            class=textarea_class
            prop:value=file.current.clone()
            readonly=!file_editable
            spellcheck="false"
            wrap="off"
            aria-label=file.path.clone()
            on:input=on_input
        ></textarea>
    }
    .into_any()
}

#[wasm_bindgen::prelude::wasm_bindgen(start)]
pub fn main() -> Result<(), JsValue> {
    let window = web_sys::window().ok_or_else(|| JsValue::from_str("window unavailable"))?;
    let document = window
        .document()
        .ok_or_else(|| JsValue::from_str("document unavailable"))?;
    let Some(element) = document
        .query_selector("#grit-config-app")
        .map_err(|error| JsValue::from_str(&format!("{error:?}")))?
    else {
        web_sys::console::error_1(&JsValue::from_str(
            "grit-ui: #grit-config-app was not found in the document",
        ));
        return Ok(());
    };
    let app_root: HtmlElement = match element.dyn_into() {
        Ok(element) => element,
        Err(_) => {
            web_sys::console::error_1(&JsValue::from_str(
                "grit-ui: #grit-config-app is not an HTML element",
            ));
            return Ok(());
        }
    };

    let org = app_root
        .get_attribute("data-org")
        .unwrap_or_default()
        .trim()
        .to_string();
    let repo = app_root
        .get_attribute("data-repo")
        .unwrap_or_default()
        .trim()
        .to_string();
    let initial_file = app_root
        .get_attribute("data-initial-file")
        .unwrap_or_default()
        .trim()
        .to_string();
    if org.is_empty() || repo.is_empty() {
        app_root.set_class_name("grit-app");
        app_root.set_inner_html(
            "<div class=\"grit-state grit-error\" role=\"alert\">Missing data-org or data-repo on #grit-config-app.</div>",
        );
        return Ok(());
    }

    mount_to(
        app_root,
        move || {
            view! {
                <App
                    org=org.clone()
                    repo=repo.clone()
                    initial_file=initial_file.clone()
                />
            }
        },
    )
    .forget();
    Ok(())
}
