//! Typed wizard controls and compile-time configuration schema parity.
//!
//! Every editable TOML field is projected onto a [`WizardControl`]. The
//! [`impl_wizard_projection!`] macro destructures its struct exhaustively (no
//! `..`) and type-checks every listed field against its control, so adding,
//! removing or renaming a TOML field is a compile error until the wizard
//! projection accounts for it. Listing a field that does not exist is also a
//! compile error, as is pairing a field with a control for the wrong type.
//!
//! Fields that cannot yet be edited in the wizard must say so explicitly with
//! [`WizardPending`] (temporary parity debt; renders a visible notice and a
//! link to the code view) or [`CodeOnly`] (intentionally code-only; renders a
//! distinct notice). Both preserve the current value when applied. Never use a
//! catch-all or `..` to silence a missing projection.
//!
//! Field names passed to controls are qualified by the projection prefix:
//! `field_name("", "title") == "title"` and
//! `field_name("site", "title") == "site.title"`. [`Nested`] (aliased as
//! [`Section`]) uses its own field name as the prefix for its child
//! projection, so a root `site` section renders inputs named `site.title`.
//!
//! Ordered list controls (right-hand sidebar components and repository tabs)
//! client hook contract (implemented in `site.js`):
//! - `[data-ordered-list]` is the list container; each component is a
//!   `[data-ordered-row]` `<li>`.
//! - `[data-move-up]` and `[data-move-down]` are `type="button"` controls that
//!   move their `[data-ordered-row]` one position within the list.
//! - DOM row order is authoritative: each row carries a hidden
//!   `{name}__order` input and a `{name}` checkbox; moving rows reorders the
//!   hidden inputs and unchecking a row hides that component.
//!
//! `OrgFile` and `RepoFile` are intentionally not projected here because
//! their `bindings` field needs the binding editor UI context. The parent
//! wizard should invoke [`impl_wizard_projection!`] for those wrappers with a
//! custom `WizardControl<Vec<BindingSpec>>` for `bindings` (the `org` and
//! `repo` fields can use [`Section`] over [`OrgSettings`] / [`RepoSection`]).

use std::marker::PhantomData;
use std::str::FromStr;

use crate::config_files::{
    ActionPolicyMode, ActionPolicySettings, ActivitySettings, CiSettings, DisplaySettings,
    FastForwardOverride, FastForwardPolicy, GitopsSettings, OrgSettings, RepoDefaults,
    RepoDefaultsFile, RepoSection, RepoSidebarComponent, RepoTab, RootConfigFile, SiteSettings,
};

/// Suggestions offered by the allowlist/override inputs. These are the
/// curated built-ins; operators can still type any instance namespace/action.
pub const ACTION_POLICY_SUGGESTIONS: &[&str] = &[
    "actions",
    "actions/*",
    "actions/checkout",
    "actions/cache",
    "actions/nix-cache",
    "grit/*",
];

/// A typed wizard control for one configuration field type.
pub trait WizardControl<T> {
    /// Render the control using `name` as the stable HTML field/id name.
    fn render(&self, name: &str, value: &T, disabled: bool, code_base_url: &str) -> String;

    /// Apply submitted form pairs to `current`.
    ///
    /// If the field is absent from `form`, controls preserve `current`.
    fn apply(&self, form: &[(String, String)], name: &str, current: &T) -> Result<T, String>;
}

/// A configuration struct whose fields are explicitly projected into the
/// settings wizard.
pub trait WizardProjection {
    /// Configuration file represented by this projection.
    const TOML_FILE: &'static str;
    /// TOML field names at this projection level, in struct declaration order.
    const TOML_FIELDS: &'static [&'static str];

    /// Render every field, prefixing input names with `prefix`.
    fn render_fields(&self, prefix: &str, disabled: bool, code_base_url: &str) -> String;

    /// Apply submitted form pairs to every field, prefixing names with
    /// `prefix`. All-or-nothing: on error `self` is left unchanged.
    fn apply_fields(&mut self, form: &[(String, String)], prefix: &str) -> Result<(), String>;
}

/// Qualify a field name with a projection prefix.
pub fn field_name(prefix: &str, field: &str) -> String {
    if prefix.is_empty() {
        field.to_string()
    } else {
        format!("{prefix}.{field}")
    }
}

fn escape_html(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for character in input.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&#39;"),
            other => output.push(other),
        }
    }
    output
}

fn disabled_attr(disabled: bool) -> &'static str {
    if disabled { " disabled" } else { "" }
}

fn help_html(help: &str) -> String {
    if help.is_empty() {
        String::new()
    } else {
        format!(r#"<span class="field-hint">{}</span>"#, escape_html(help))
    }
}

fn form_field(class: &str, attrs: &str, inner: &str, help: &str) -> String {
    let class_attr = if class.is_empty() {
        "form-field".to_string()
    } else {
        format!("form-field {class}")
    };
    format!(
        r#"<div class="{class_attr}"{attrs}>{inner}{help}</div>"#,
        class_attr = escape_html(&class_attr),
        attrs = attrs,
        inner = inner,
        help = help_html(help),
    )
}

fn parse_bool(name: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "on" | "1" | "yes" => Ok(true),
        "false" | "off" | "0" | "no" => Ok(false),
        _ => Err(format!(
            "invalid boolean for `{name}`: `{raw}` (expected true or false)"
        )),
    }
}

fn last_form_value<'a>(form: &'a [(String, String)], name: &str) -> Option<&'a str> {
    form.iter()
        .rev()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// A checkbox with a hidden `false` fallback followed by the checked `true`
/// value. When unchecked only `false` is submitted; when checked the last
/// submitted value is `true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkbox {
    label: String,
    help: String,
}

impl Checkbox {
    pub fn new(label: impl Into<String>, help: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
        }
    }

    fn render_bool(&self, name: &str, value: bool, disabled: bool) -> String {
        let name_attr = escape_html(name);
        let label = escape_html(&self.label);
        let disabled = disabled_attr(disabled);
        let checked = if value { " checked" } else { "" };
        let inner = format!(
            r#"<label class="checkbox-field" for="{name_attr}"><input type="hidden" name="{name_attr}" value="false"{disabled}><input id="{name_attr}" type="checkbox" name="{name_attr}" value="true"{checked}{disabled}><span>{label}</span></label>"#
        );
        form_field("", "", &inner, &self.help)
    }
}

impl WizardControl<bool> for Checkbox {
    fn render(&self, name: &str, value: &bool, disabled: bool, _code_base_url: &str) -> String {
        self.render_bool(name, *value, disabled)
    }

    fn apply(&self, form: &[(String, String)], name: &str, current: &bool) -> Result<bool, String> {
        match last_form_value(form, name) {
            Some(raw) => parse_bool(name, raw),
            None => Ok(*current),
        }
    }
}

impl WizardControl<Option<bool>> for Checkbox {
    fn render(
        &self,
        name: &str,
        value: &Option<bool>,
        disabled: bool,
        _code_base_url: &str,
    ) -> String {
        self.render_bool(name, value.unwrap_or(false), disabled)
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &Option<bool>,
    ) -> Result<Option<bool>, String> {
        match last_form_value(form, name) {
            Some(raw) => parse_bool(name, raw).map(Some),
            None => Ok(*current),
        }
    }
}

/// A single-line text input for string fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextInput {
    label: String,
    help: String,
    placeholder: String,
}

impl TextInput {
    pub fn new(
        label: impl Into<String>,
        help: impl Into<String>,
        placeholder: impl Into<String>,
    ) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
            placeholder: placeholder.into(),
        }
    }

    fn render_text(&self, name: &str, value: &str, disabled: bool) -> String {
        let name_attr = escape_html(name);
        let label = escape_html(&self.label);
        let value = escape_html(value);
        let placeholder = escape_html(&self.placeholder);
        let disabled = disabled_attr(disabled);
        let inner = format!(
            r#"<label class="field-label" for="{name_attr}">{label}</label><input class="form-control" id="{name_attr}" name="{name_attr}" type="text" value="{value}" placeholder="{placeholder}"{disabled}>"#
        );
        form_field("", "", &inner, &self.help)
    }
}

impl WizardControl<String> for TextInput {
    fn render(&self, name: &str, value: &String, disabled: bool, _code_base_url: &str) -> String {
        self.render_text(name, value, disabled)
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &String,
    ) -> Result<String, String> {
        match last_form_value(form, name) {
            Some(value) => Ok(value.to_string()),
            None => Ok(current.clone()),
        }
    }
}

impl WizardControl<Option<String>> for TextInput {
    fn render(
        &self,
        name: &str,
        value: &Option<String>,
        disabled: bool,
        _code_base_url: &str,
    ) -> String {
        self.render_text(name, value.as_deref().unwrap_or(""), disabled)
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &Option<String>,
    ) -> Result<Option<String>, String> {
        match last_form_value(form, name) {
            Some("") => Ok(None),
            Some(value) => Ok(Some(value.to_string())),
            None => Ok(current.clone()),
        }
    }
}

/// A multi-line textarea for string fields. Newlines are preserved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextArea {
    label: String,
    help: String,
    placeholder: String,
}

impl TextArea {
    pub fn new(
        label: impl Into<String>,
        help: impl Into<String>,
        placeholder: impl Into<String>,
    ) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
            placeholder: placeholder.into(),
        }
    }
}

impl WizardControl<String> for TextArea {
    fn render(&self, name: &str, value: &String, disabled: bool, _code_base_url: &str) -> String {
        let name_attr = escape_html(name);
        let label = escape_html(&self.label);
        let value = escape_html(value);
        let placeholder = escape_html(&self.placeholder);
        let disabled = disabled_attr(disabled);
        let inner = format!(
            r#"<label class="field-label" for="{name_attr}">{label}</label><textarea class="form-control" id="{name_attr}" name="{name_attr}" placeholder="{placeholder}"{disabled}>{value}</textarea>"#
        );
        form_field("", "", &inner, &self.help)
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &String,
    ) -> Result<String, String> {
        match last_form_value(form, name) {
            Some(value) => Ok(value.to_string()),
            None => Ok(current.clone()),
        }
    }
}

/// One option in a [`Select`] control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectOption {
    pub value: &'static str,
    pub label: &'static str,
}

/// Visibility choices for repository defaults and repository settings.
pub const VISIBILITY_OPTIONS: &[SelectOption] = &[
    SelectOption {
        value: "public",
        label: "Public",
    },
    SelectOption {
        value: "internal",
        label: "Internal",
    },
    SelectOption {
        value: "private",
        label: "Private",
    },
];

/// A fixed-option `<select>` control for string fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Select {
    label: String,
    help: String,
    options: &'static [SelectOption],
}

impl Select {
    pub fn new(
        label: impl Into<String>,
        help: impl Into<String>,
        options: &'static [SelectOption],
    ) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
            options,
        }
    }

    fn render_select(&self, name: &str, value: &str, disabled: bool) -> String {
        let name_attr = escape_html(name);
        let label = escape_html(&self.label);
        let disabled = disabled_attr(disabled);
        let options = self
            .options
            .iter()
            .map(|option| {
                let selected = if option.value == value {
                    " selected"
                } else {
                    ""
                };
                format!(
                    r#"<option value="{}"{selected}>{}</option>"#,
                    escape_html(option.value),
                    escape_html(option.label),
                )
            })
            .collect::<String>();
        let inner = format!(
            r#"<label class="field-label" for="{name_attr}">{label}</label><select class="form-control" id="{name_attr}" name="{name_attr}"{disabled}>{options}</select>"#
        );
        form_field("", "", &inner, &self.help)
    }

    fn validate(&self, name: &str, raw: &str) -> Result<(), String> {
        if self.options.iter().any(|option| option.value == raw) {
            Ok(())
        } else {
            let allowed = self
                .options
                .iter()
                .map(|option| option.value)
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "invalid value `{raw}` for `{name}`; allowed values: {allowed}"
            ))
        }
    }
}

impl WizardControl<String> for Select {
    fn render(&self, name: &str, value: &String, disabled: bool, _code_base_url: &str) -> String {
        self.render_select(name, value, disabled)
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &String,
    ) -> Result<String, String> {
        match last_form_value(form, name) {
            Some(value) => {
                self.validate(name, value)?;
                Ok(value.to_string())
            }
            None => Ok(current.clone()),
        }
    }
}

impl WizardControl<Option<String>> for Select {
    fn render(
        &self,
        name: &str,
        value: &Option<String>,
        disabled: bool,
        _code_base_url: &str,
    ) -> String {
        self.render_select(name, value.as_deref().unwrap_or(""), disabled)
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &Option<String>,
    ) -> Result<Option<String>, String> {
        match last_form_value(form, name) {
            Some(value) => {
                self.validate(name, value)?;
                Ok(Some(value.to_string()))
            }
            None => Ok(current.clone()),
        }
    }
}

/// A radio group for the Grit Actions policy mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionPolicyModeControl {
    label: String,
    help: String,
}

impl ActionPolicyModeControl {
    pub fn new(label: impl Into<String>, help: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
        }
    }

    fn option_copy(mode: ActionPolicyMode) -> (&'static str, &'static str) {
        match mode {
            ActionPolicyMode::Builtins => (
                "Built-ins only",
                "Only the curated actions shipped with Grit.",
            ),
            ActionPolicyMode::All => (
                "All instance actions",
                "Also allow custom actions from repositories on this Grit instance.",
            ),
            ActionPolicyMode::Allowlist => (
                "Allowlist",
                "Only allow namespaces and actions listed below.",
            ),
        }
    }
}

impl WizardControl<ActionPolicyMode> for ActionPolicyModeControl {
    fn render(
        &self,
        name: &str,
        value: &ActionPolicyMode,
        disabled: bool,
        _code_base_url: &str,
    ) -> String {
        let name_attr = escape_html(name);
        let label = escape_html(&self.label);
        let disabled = disabled_attr(disabled);
        let options = ActionPolicyMode::ALL
            .iter()
            .map(|mode| {
                let (title, description) = Self::option_copy(*mode);
                let id = escape_html(&format!("{name}-{}", mode.as_str()));
                let checked = if mode == value { " checked" } else { "" };
                format!(
                    r#"<label class="policy-choice" for="{id}"><input id="{id}" type="radio" name="{name_attr}" value="{value}"{checked}{disabled}><span class="policy-choice-copy"><strong>{title}</strong><small>{description}</small></span></label>"#,
                    value = escape_html(mode.as_str()),
                    title = escape_html(title),
                    description = escape_html(description),
                )
            })
            .collect::<String>();
        let inner = format!(
            r#"<div class="field-label">{label}</div><div class="policy-choices" role="radiogroup" aria-label="{label}">{options}</div>"#
        );
        form_field(
            "policy-mode-field",
            &format!(r#" data-field="{}""#, escape_html(name)),
            &inner,
            &self.help,
        )
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &ActionPolicyMode,
    ) -> Result<ActionPolicyMode, String> {
        match last_form_value(form, name) {
            Some(raw) => {
                ActionPolicyMode::from_str(raw).map_err(|error| format!("`{name}`: {error}"))
            }
            None => Ok(*current),
        }
    }
}

/// A `<select>` for the fast-forward policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FastForwardPolicyControl {
    label: String,
    help: String,
}

impl FastForwardPolicyControl {
    pub fn new(label: impl Into<String>, help: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
        }
    }

    fn option_label(policy: FastForwardPolicy) -> &'static str {
        match policy {
            FastForwardPolicy::Strict => "Strict — keep pinned versions",
            FastForwardPolicy::Advisory => "Advisory — fast-forward allowed actions",
        }
    }
}

impl WizardControl<FastForwardPolicy> for FastForwardPolicyControl {
    fn render(
        &self,
        name: &str,
        value: &FastForwardPolicy,
        disabled: bool,
        _code_base_url: &str,
    ) -> String {
        let name_attr = escape_html(name);
        let label = escape_html(&self.label);
        let disabled = disabled_attr(disabled);
        let options = FastForwardPolicy::ALL
            .iter()
            .map(|policy| {
                let selected = if policy == value { " selected" } else { "" };
                format!(
                    r#"<option value="{}"{selected}>{}</option>"#,
                    escape_html(policy.as_str()),
                    escape_html(Self::option_label(*policy)),
                )
            })
            .collect::<String>();
        let inner = format!(
            r#"<label class="field-label" for="{name_attr}">{label}</label><select class="form-control" id="{name_attr}" name="{name_attr}"{disabled}>{options}</select>"#
        );
        form_field("", "", &inner, &self.help)
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &FastForwardPolicy,
    ) -> Result<FastForwardPolicy, String> {
        match last_form_value(form, name) {
            Some(raw) => FastForwardPolicy::from_str(raw.trim())
                .map_err(|error| format!("`{name}`: {error}")),
            None => Ok(*current),
        }
    }
}

/// An editable list of strings (namespaces/actions) with autocomplete-like
/// `<datalist>` suggestions and add/remove rows enhanced by `site.js`.
///
/// `[data-string-list]` is the container, `[data-add-string-row]` clones the
/// row template, and `[data-remove-string-row]` removes its row. Each row
/// submits the repeated `{name}` input; `{name}__present` lets an empty list
/// clear the previous value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StringList {
    label: String,
    help: String,
    placeholder: String,
    suggestions: &'static [&'static str],
}

impl StringList {
    pub fn new(
        label: impl Into<String>,
        help: impl Into<String>,
        suggestions: &'static [&'static str],
    ) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
            placeholder: "org, org/*, org/repo or org/repo/path".to_string(),
            suggestions,
        }
    }

    fn datalist_id(name: &str) -> String {
        format!("{name}-suggestions")
    }

    fn datalist_html(&self, name: &str) -> String {
        let id = escape_html(&Self::datalist_id(name));
        let options = self
            .suggestions
            .iter()
            .map(|suggestion| format!(r#"<option value="{}"></option>"#, escape_html(suggestion)))
            .collect::<String>();
        format!(r#"<datalist id="{id}">{options}</datalist>"#)
    }

    fn row_html(&self, name: &str, value: &str, index: &str, disabled: bool) -> String {
        let name_attr = escape_html(name);
        let id = escape_html(&format!("{name}-{index}"));
        let value = escape_html(value);
        let list_id = escape_html(&Self::datalist_id(name));
        let placeholder = escape_html(&self.placeholder);
        let disabled_attr = disabled_attr(disabled);
        let action_label = escape_html(&self.label);
        let remove_button = if disabled {
            String::new()
        } else {
            format!(
                r#"<button type="button" class="btn btn-sm string-list-remove" data-remove-string-row aria-label="Remove {action_label} entry">Remove</button>"#
            )
        };
        format!(
            r#"<li class="string-list-row" data-string-list-row><input class="form-control" id="{id}" type="text" name="{name_attr}" value="{value}" placeholder="{placeholder}" list="{list_id}" aria-label="{action_label}"{disabled_attr}>{remove_button}</li>"#
        )
    }
}

impl WizardControl<Vec<String>> for StringList {
    fn render(
        &self,
        name: &str,
        value: &Vec<String>,
        disabled: bool,
        _code_base_url: &str,
    ) -> String {
        let label = escape_html(&self.label);
        let datalist = self.datalist_html(name);
        if disabled {
            let rows = value
                .iter()
                .map(|entry| {
                    format!(
                        r#"<li class="string-list-row string-list-readonly"><input class="form-control" type="text" value="{}" list="{}" aria-label="{}" disabled></li>"#,
                        escape_html(entry),
                        escape_html(&Self::datalist_id(name)),
                        escape_html(&self.label),
                    )
                })
                .collect::<String>();
            let empty = if value.is_empty() {
                r#"<li class="field-hint">No entries.</li>"#.to_string()
            } else {
                String::new()
            };
            let inner = format!(
                r#"<div class="field-label">{label}</div>{datalist}<ul class="string-list string-list-readonly" data-string-list>{rows}{empty}</ul>"#
            );
            return form_field(
                "string-list-field",
                &format!(r#" data-field="{}""#, escape_html(name)),
                &inner,
                &self.help,
            );
        }
        let rows = if value.is_empty() {
            self.row_html(name, "", "0", false)
        } else {
            value
                .iter()
                .enumerate()
                .map(|(index, entry)| self.row_html(name, entry, &index.to_string(), false))
                .collect::<String>()
        };
        let template = self.row_html(name, "", "__INDEX__", false);
        let name_attr = escape_html(name);
        let inner = format!(
            r#"<div class="field-label">{label}</div>{datalist}<ul class="string-list" data-string-list>{rows}</ul><template data-string-list-template>{template}</template><input type="hidden" name="{name_attr}__present" value="1"><div class="string-list-actions"><button type="button" class="btn btn-sm" data-add-string-row>Add entry</button></div>"#
        );
        form_field(
            "string-list-field",
            &format!(r#" data-field="{}""#, escape_html(name)),
            &inner,
            &self.help,
        )
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &Vec<String>,
    ) -> Result<Vec<String>, String> {
        let present_key = format!("{name}__present");
        let present = form
            .iter()
            .any(|(key, _)| key == &present_key || key == name);
        if !present {
            return Ok(current.clone());
        }
        let values = form
            .iter()
            .filter(|(key, _)| key == name)
            .filter_map(|(_, value)| {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            })
            .collect();
        Ok(values)
    }
}

/// An editable list of per-action fast-forward overrides.
///
/// Rows submit `{name}__action` and `{name}__policy`; `{name}__present`
/// distinguishes an explicitly empty list from a field absent from the form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FastForwardOverrideList {
    label: String,
    help: String,
    suggestions: &'static [&'static str],
}

impl FastForwardOverrideList {
    pub fn new(
        label: impl Into<String>,
        help: impl Into<String>,
        suggestions: &'static [&'static str],
    ) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
            suggestions,
        }
    }

    fn datalist_html(&self, name: &str) -> String {
        let id = escape_html(&format!("{name}-suggestions"));
        let options = self
            .suggestions
            .iter()
            .map(|suggestion| format!(r#"<option value="{}"></option>"#, escape_html(suggestion)))
            .collect::<String>();
        format!(r#"<datalist id="{id}">{options}</datalist>"#)
    }

    fn select_html(name: &str, value: FastForwardPolicy, disabled: bool) -> String {
        let name_attr = escape_html(&format!("{name}__policy"));
        let disabled = disabled_attr(disabled);
        let options = FastForwardPolicy::ALL
            .iter()
            .map(|policy| {
                let selected = if policy == &value { " selected" } else { "" };
                let label = match policy {
                    FastForwardPolicy::Strict => "Strict",
                    FastForwardPolicy::Advisory => "Advisory",
                };
                format!(
                    r#"<option value="{}"{selected}>{}</option>"#,
                    escape_html(policy.as_str()),
                    label
                )
            })
            .collect::<String>();
        format!(
            r#"<select class="form-control" name="{name_attr}" aria-label="Fast-forward policy"{disabled}>{options}</select>"#
        )
    }

    fn row_html(
        &self,
        name: &str,
        action: &str,
        policy: FastForwardPolicy,
        disabled: bool,
    ) -> String {
        let action_name = escape_html(&format!("{name}__action"));
        let list_id = escape_html(&format!("{name}-suggestions"));
        let disabled_attr = disabled_attr(disabled);
        let remove = if disabled {
            String::new()
        } else {
            r#"<button type="button" class="btn btn-sm fast-forward-remove" data-remove-fast-forward-row>Remove</button>"#.to_string()
        };
        format!(
            r#"<li class="fast-forward-row" data-fast-forward-row><input class="form-control" type="text" name="{action_name}" value="{}" list="{list_id}" placeholder="actions/checkout or org/*" aria-label="Action or namespace"{disabled_attr}>{} {remove}</li>"#,
            escape_html(action),
            Self::select_html(name, policy, disabled),
        )
    }
}

impl WizardControl<Vec<FastForwardOverride>> for FastForwardOverrideList {
    fn render(
        &self,
        name: &str,
        value: &Vec<FastForwardOverride>,
        disabled: bool,
        _code_base_url: &str,
    ) -> String {
        let label = escape_html(&self.label);
        let datalist = self.datalist_html(name);
        if disabled {
            let rows = if value.is_empty() {
                r#"<li class="field-hint">No per-action overrides.</li>"#.to_string()
            } else {
                value
                    .iter()
                    .map(|entry| self.row_html(name, &entry.action, entry.policy, true))
                    .collect::<String>()
            };
            let inner = format!(
                r#"<div class="field-label">{label}</div>{datalist}<ul class="fast-forward-list fast-forward-readonly" data-fast-forward-list>{rows}</ul>"#
            );
            return form_field(
                "fast-forward-field",
                &format!(r#" data-field="{}""#, escape_html(name)),
                &inner,
                &self.help,
            );
        }
        let rows = value
            .iter()
            .map(|entry| self.row_html(name, &entry.action, entry.policy, false))
            .collect::<String>();
        let template = self.row_html(name, "", FastForwardPolicy::Strict, false);
        let name_attr = escape_html(name);
        let inner = format!(
            r#"<div class="field-label">{label}</div>{datalist}<ul class="fast-forward-list" data-fast-forward-list>{rows}</ul><template data-fast-forward-template>{template}</template><input type="hidden" name="{name_attr}__present" value="1"><div class="string-list-actions"><button type="button" class="btn btn-sm" data-add-fast-forward-row>Add override</button></div>"#
        );
        form_field(
            "fast-forward-field",
            &format!(r#" data-field="{}""#, escape_html(name)),
            &inner,
            &self.help,
        )
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &Vec<FastForwardOverride>,
    ) -> Result<Vec<FastForwardOverride>, String> {
        let present_key = format!("{name}__present");
        let action_key = format!("{name}__action");
        let policy_key = format!("{name}__policy");
        let present = form
            .iter()
            .any(|(key, _)| key == &present_key || key == &action_key || key == &policy_key);
        if !present {
            return Ok(current.clone());
        }
        let actions = form
            .iter()
            .filter(|(key, _)| key == &action_key)
            .map(|(_, value)| value.trim().to_string())
            .collect::<Vec<_>>();
        let policies = form
            .iter()
            .filter(|(key, _)| key == &policy_key)
            .map(|(_, value)| value.trim().to_string())
            .collect::<Vec<_>>();
        let mut result = Vec::new();
        for (index, action) in actions.iter().enumerate() {
            if action.is_empty() {
                continue;
            }
            let raw_policy = policies.get(index).map(String::as_str).unwrap_or("strict");
            let policy = FastForwardPolicy::from_str(raw_policy)
                .map_err(|error| format!("`{name}`: {error}"))?;
            result.push(FastForwardOverride {
                action: action.clone(),
                policy,
            });
        }
        Ok(result)
    }
}

/// A nested settings section whose `Option<M>` value is created when any
/// child field is submitted, and preserved as `None` otherwise.
pub struct OptionalSection<M> {
    heading: String,
    _marker: PhantomData<fn() -> M>,
}

impl<M> OptionalSection<M> {
    pub fn new(heading: impl Into<String>) -> Self {
        Self {
            heading: heading.into(),
            _marker: PhantomData,
        }
    }
}

impl<M> WizardControl<Option<M>> for OptionalSection<M>
where
    M: WizardProjection + Clone + Default,
{
    fn render(&self, name: &str, value: &Option<M>, disabled: bool, code_base_url: &str) -> String {
        let value = value.clone().unwrap_or_default();
        let fields = value.render_fields(name, disabled, code_base_url);
        if self.heading.is_empty() {
            fields
        } else {
            format!(
                r##"<section class="creation-card settings-card" data-optional-section="{}"><h2 id="{}"><a class="heading-anchor" href="#{}" aria-label="Link to this heading">#</a>{}</h2>{}</section>"##,
                escape_html(name),
                section_anchor_id(&self.heading),
                section_anchor_id(&self.heading),
                escape_html(&self.heading),
                fields,
            )
        }
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &Option<M>,
    ) -> Result<Option<M>, String> {
        let dotted = format!("{name}.");
        let double = format!("{name}__");
        let present = form
            .iter()
            .any(|(key, _)| key == name || key.starts_with(&dotted) || key.starts_with(&double));
        if !present {
            return Ok(current.clone());
        }
        let mut updated = current.clone().unwrap_or_default();
        updated.apply_fields(form, name)?;
        Ok(Some(updated))
    }
}

/// One component row in an [`OrderedList`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrderedListOption {
    pub value: &'static str,
    pub label: &'static str,
}

impl OrderedListOption {
    pub const fn for_component(component: RepoSidebarComponent) -> Self {
        Self {
            value: component.as_str(),
            label: component.label(),
        }
    }

    pub const fn for_tab(tab: RepoTab) -> Self {
        Self {
            value: tab.as_str(),
            label: tab.label(),
        }
    }
}

/// Known right-hand sidebar components in canonical order.
pub const REPO_SIDEBAR_OPTIONS: &[OrderedListOption] = &[
    OrderedListOption::for_component(RepoSidebarComponent::About),
    OrderedListOption::for_component(RepoSidebarComponent::Clone),
    OrderedListOption::for_component(RepoSidebarComponent::Contributors),
    OrderedListOption::for_component(RepoSidebarComponent::Releases),
    OrderedListOption::for_component(RepoSidebarComponent::Languages),
    OrderedListOption::for_component(RepoSidebarComponent::Activity),
    OrderedListOption::for_component(RepoSidebarComponent::CommandLine),
];

/// Known repository navigation tabs in canonical order.
pub const REPO_TABS_OPTIONS: &[OrderedListOption] = &[
    OrderedListOption::for_tab(RepoTab::Code),
    OrderedListOption::for_tab(RepoTab::Commits),
    OrderedListOption::for_tab(RepoTab::Branches),
    OrderedListOption::for_tab(RepoTab::Tags),
    OrderedListOption::for_tab(RepoTab::Actions),
    OrderedListOption::for_tab(RepoTab::Releases),
    OrderedListOption::for_tab(RepoTab::Settings),
];

/// A component that can appear in a checkable [`OrderedList`] control.
pub trait OrderedListComponent: Copy + PartialEq + Eq + 'static {
    fn all() -> &'static [Self];
    fn as_str(self) -> &'static str;
    fn label(self) -> &'static str;
    fn parse(raw: &str) -> Result<Self, String>;
}

impl OrderedListComponent for RepoSidebarComponent {
    fn all() -> &'static [Self] {
        &Self::ALL
    }

    fn as_str(self) -> &'static str {
        RepoSidebarComponent::as_str(self)
    }

    fn label(self) -> &'static str {
        RepoSidebarComponent::label(self)
    }

    fn parse(raw: &str) -> Result<Self, String> {
        raw.parse()
    }
}

impl OrderedListComponent for RepoTab {
    fn all() -> &'static [Self] {
        &Self::ALL
    }

    fn as_str(self) -> &'static str {
        RepoTab::as_str(self)
    }

    fn label(self) -> &'static str {
        RepoTab::label(self)
    }

    fn parse(raw: &str) -> Result<Self, String> {
        raw.parse()
    }
}

/// An ordered, checkable list for a vector of configurable components.
///
/// Every known component gets a row with a hidden `{name}__order` input, a
/// `{name}` checkbox, and `type="button"` `[data-move-up]`/`[data-move-down]`
/// buttons. Rows for currently enabled components render first in their
/// configured order; unchecked components follow in canonical order.
///
/// Client hook contract (for `site.js`): move `[data-ordered-row]` elements
/// within their `[data-ordered-list]` when a `[data-move-up]` or
/// `[data-move-down]` button is clicked. DOM order is authoritative because
/// the hidden `{name}__order` inputs and checkboxes submit in DOM order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderedList<T> {
    label: String,
    help: String,
    options: &'static [OrderedListOption],
    _marker: PhantomData<fn() -> T>,
}

impl<T: OrderedListComponent> OrderedList<T> {
    pub fn new(
        label: impl Into<String>,
        help: impl Into<String>,
        options: &'static [OrderedListOption],
    ) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
            options,
            _marker: PhantomData,
        }
    }

    fn component_label(&self, component: T) -> &'static str {
        self.options
            .iter()
            .find(|option| option.value == component.as_str())
            .map(|option| option.label)
            .unwrap_or_else(|| component.label())
    }
}

impl<T: OrderedListComponent> WizardControl<Vec<T>> for OrderedList<T> {
    fn render(&self, name: &str, value: &Vec<T>, disabled: bool, _code_base_url: &str) -> String {
        let name_attr = escape_html(name);
        let label = escape_html(&self.label);
        if disabled {
            let rows = value
                .iter()
                .map(|component| {
                    format!(
                        r#"<li class="ordered-list-row" data-ordered-row data-component="{value}"><span class="ordered-list-label">{label}</span></li>"#,
                        value = escape_html(component.as_str()),
                        label = escape_html(self.component_label(*component)),
                    )
                })
                .collect::<String>();
            let inner = format!(
                r#"<div class="field-label">{label}</div><ol class="ordered-list ordered-list-readonly" data-ordered-list data-ordered-readonly>{rows}</ol>"#
            );
            return form_field("ordered-list-field", "", &inner, &self.help);
        }

        let mut rows: Vec<(&'static str, &'static str, bool)> = Vec::new();
        for component in value {
            if rows.iter().any(|(id, _, _)| *id == component.as_str()) {
                continue;
            }
            rows.push((component.as_str(), self.component_label(*component), true));
        }
        for option in self.options {
            if rows.iter().any(|(id, _, _)| *id == option.value) {
                continue;
            }
            rows.push((option.value, option.label, false));
        }

        let rows = rows
            .into_iter()
            .map(|(value, label, checked)| {
                let value_attr = escape_html(value);
                let label_html = escape_html(label);
                let id = escape_html(&format!("{name}-{value}"));
                let checked = if checked { " checked" } else { "" };
                format!(
                    r#"<li class="ordered-list-row" data-ordered-row data-component="{value_attr}"><input type="hidden" name="{name_attr}__order" value="{value_attr}"><label class="checkbox-field" for="{id}"><input id="{id}" type="checkbox" name="{name_attr}" value="{value_attr}"{checked}><span>{label_html}</span></label><span class="ordered-list-actions"><button type="button" class="btn btn-sm ordered-list-move" data-move-up aria-label="Move {label_html} up">Up</button><button type="button" class="btn btn-sm ordered-list-move" data-move-down aria-label="Move {label_html} down">Down</button></span></li>"#
                )
            })
            .collect::<String>();
        let inner = format!(
            r#"<div class="field-label">{label}</div><ol class="ordered-list" data-ordered-list data-ordered-list-name="{name_attr}">{rows}</ol>"#
        );
        form_field("ordered-list-field", "", &inner, &self.help)
    }

    fn apply(
        &self,
        form: &[(String, String)],
        name: &str,
        current: &Vec<T>,
    ) -> Result<Vec<T>, String> {
        let order_key = format!("{name}__order");
        let mut present = false;
        let mut order = Vec::new();
        let mut enabled = Vec::new();
        for (key, raw) in form {
            if key == &order_key {
                present = true;
                let component = T::parse(raw).map_err(|error| format!("{name}: {error}"))?;
                if !order.contains(&component) {
                    order.push(component);
                }
            } else if key == name {
                present = true;
                let component = T::parse(raw).map_err(|error| format!("{name}: {error}"))?;
                if !enabled.contains(&component) {
                    enabled.push(component);
                }
            }
        }
        if !present {
            return Ok(current.clone());
        }

        let mut result = Vec::new();
        for component in order {
            if enabled.contains(&component) && !result.contains(&component) {
                result.push(component);
            }
        }
        for component in T::all() {
            if enabled.contains(component) && !result.contains(component) {
                result.push(*component);
            }
        }
        Ok(result)
    }
}

fn encode_query_value(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(byte as char);
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn code_link(code_base_url: &str, file: &str) -> String {
    let has_file = code_base_url
        .split_once('?')
        .is_some_and(|(_, query)| query.split('&').any(|pair| pair.starts_with("file=")));
    if has_file {
        return escape_html(code_base_url);
    }
    let separator = if code_base_url.contains('?') {
        "&"
    } else {
        "?"
    };
    escape_html(&format!(
        "{code_base_url}{separator}file={}",
        encode_query_value(file)
    ))
}

#[allow(clippy::too_many_arguments)]
fn render_notice(
    name: &str,
    label: &str,
    help: &str,
    file: &str,
    toml_path: &str,
    code_base_url: &str,
    class: &str,
    data_attr: &str,
    prefix: &str,
) -> String {
    let href = code_link(code_base_url, file);
    let attrs = format!(r#" data-field="{}" {data_attr}"#, escape_html(name),);
    let inner = format!(
        r#"<div class="field-label">{label}</div><p class="wizard-notice">{prefix}: {toml_path}</p><a class="wizard-code-link" href="{href}">Edit as code</a>"#,
        label = escape_html(label),
        prefix = escape_html(prefix),
        toml_path = escape_html(toml_path),
    );
    form_field(class, &attrs, &inner, help)
}

/// Temporary wizard parity debt: explicitly marks a field that can only be
/// edited as code for now. Preserves the current value on apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WizardPending {
    label: String,
    help: String,
    file: String,
    toml_path: String,
}

impl WizardPending {
    pub fn new(
        label: impl Into<String>,
        help: impl Into<String>,
        file: impl Into<String>,
        toml_path: impl Into<String>,
    ) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
            file: file.into(),
            toml_path: toml_path.into(),
        }
    }
}

impl<T: Clone> WizardControl<T> for WizardPending {
    fn render(&self, name: &str, _value: &T, _disabled: bool, code_base_url: &str) -> String {
        render_notice(
            name,
            &self.label,
            &self.help,
            &self.file,
            &self.toml_path,
            code_base_url,
            "wizard-pending",
            "data-wizard-pending",
            "Not yet editable in this form — edit as code",
        )
    }

    fn apply(&self, _form: &[(String, String)], _name: &str, current: &T) -> Result<T, String> {
        Ok(current.clone())
    }
}

/// Permanent code-only field: intentionally not editable in the wizard.
/// Preserves the current value on apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeOnly {
    label: String,
    help: String,
    file: String,
    toml_path: String,
}

impl CodeOnly {
    pub fn new(
        label: impl Into<String>,
        help: impl Into<String>,
        file: impl Into<String>,
        toml_path: impl Into<String>,
    ) -> Self {
        Self {
            label: label.into(),
            help: help.into(),
            file: file.into(),
            toml_path: toml_path.into(),
        }
    }
}

impl<T: Clone> WizardControl<T> for CodeOnly {
    fn render(&self, name: &str, _value: &T, _disabled: bool, code_base_url: &str) -> String {
        render_notice(
            name,
            &self.label,
            &self.help,
            &self.file,
            &self.toml_path,
            code_base_url,
            "wizard-code-only",
            "data-wizard-code-only",
            "Code-only setting — edit as code",
        )
    }

    fn apply(&self, _form: &[(String, String)], _name: &str, current: &T) -> Result<T, String> {
        Ok(current.clone())
    }
}

/// Turn a section heading into a stable URL fragment for settings anchor links.
fn section_anchor_id(heading: &str) -> String {
    let mut id = String::with_capacity(heading.len());
    let mut previous_dash = false;
    for character in heading.chars() {
        if character.is_ascii_alphanumeric() {
            id.push(character.to_ascii_lowercase());
            previous_dash = false;
        } else if !id.is_empty()
            && !previous_dash
            && (character.is_whitespace() || character == '-')
        {
            id.push('-');
            previous_dash = true;
        }
    }
    id.trim_end_matches('-').to_string()
}

/// A nested settings section. Renders its heading and child fields, using the
/// nested field's name as the prefix for child field names.
pub struct Nested<M> {
    heading: String,
    _marker: PhantomData<fn() -> M>,
}

impl<M> Nested<M> {
    pub fn new(heading: impl Into<String>) -> Self {
        Self {
            heading: heading.into(),
            _marker: PhantomData,
        }
    }
}

/// Alias for [`Nested`], named for the rendered `<section>` wrapper.
pub type Section<M> = Nested<M>;

impl<M> WizardControl<M> for Nested<M>
where
    M: WizardProjection + Clone,
{
    fn render(&self, name: &str, value: &M, disabled: bool, code_base_url: &str) -> String {
        let fields = value.render_fields(name, disabled, code_base_url);
        if self.heading.is_empty() {
            fields
        } else {
            format!(
                r##"<section class="creation-card settings-card"><h2 id="{}"><a class="heading-anchor" href="#{}" aria-label="Link to this heading">#</a>{}</h2>{}</section>"##,
                section_anchor_id(&self.heading),
                section_anchor_id(&self.heading),
                escape_html(&self.heading),
                fields
            )
        }
    }

    fn apply(&self, form: &[(String, String)], name: &str, current: &M) -> Result<M, String> {
        let mut updated = current.clone();
        updated.apply_fields(form, name)?;
        Ok(updated)
    }
}

/// Implement [`WizardProjection`] for a configuration struct with an explicit
/// control for every field.
///
/// The macro destructures `Self` without `..` in both `render_fields` and
/// `apply_fields`, so any added, removed, or renamed struct field fails to
/// compile until this invocation is updated. Unknown listed fields and control
/// type mismatches also fail to compile. Apply is all-or-nothing.
///
/// ```ignore
/// impl_wizard_projection! {
///     DisplaySettings, "config.toml", {
///         hide_underscore_repos => Checkbox::new("Hide underscore-prefixed repositories", ""),
///         hide_unauthorized_pages => Checkbox::new("Hide unauthorized pages behind 404", ""),
///         repo_sidebar => OrderedList::new("Right-hand bar components", "", REPO_SIDEBAR_OPTIONS),
///     }
/// }
/// ```
#[macro_export]
macro_rules! impl_wizard_projection {
    (
        $ty:path, $file:expr, {
            $($field:ident => $control:expr),+ $(,)?
        }
    ) => {
        impl $crate::settings_schema::WizardProjection for $ty {
            const TOML_FILE: &'static str = $file;
            const TOML_FIELDS: &'static [&'static str] = &[$(stringify!($field)),+];

            fn render_fields(
                &self,
                prefix: &str,
                disabled: bool,
                code_base_url: &str,
            ) -> String {
                let Self { $($field),+ } = self;
                let mut output = String::new();
                $(
                    let field_name = $crate::settings_schema::field_name(
                        prefix,
                        stringify!($field),
                    );
                    let control = $control;
                    output.push_str(&$crate::settings_schema::WizardControl::render(
                        &control,
                        &field_name,
                        $field,
                        disabled,
                        code_base_url,
                    ));
                )+
                output
            }

            fn apply_fields(
                &mut self,
                form: &[(String, String)],
                prefix: &str,
            ) -> Result<(), String> {
                let Self { $($field),+ } = self;
                let updated = ($(
                    {
                        let field_name = $crate::settings_schema::field_name(
                            prefix,
                            stringify!($field),
                        );
                        let control = $control;
                        $crate::settings_schema::WizardControl::apply(
                            &control,
                            form,
                            &field_name,
                            &*$field,
                        )?
                    },
                )+);
                ($(*$field,)+) = updated;
                Ok(())
            }
        }
    };
}

impl_wizard_projection! {
    SiteSettings, "config.toml", {
        title => TextInput::new(
            "Site title",
            "Shown in the header and browser title.",
            "grit",
        ),
        subtitle => TextInput::new(
            "Site subtitle",
            "Shown beneath the site title and on the home page.",
            "git forge",
        ),
        description => TextArea::new(
            "Site description",
            "Shown on the sign-in page and in instance metadata.",
            "",
        ),
    }
}

impl_wizard_projection! {
    GitopsSettings, "config.toml", {
        allow_mutations => Checkbox::new(
            "Allow configuration changes via API / CLI / web",
            "When disabled, only git pushes to _config can change configuration.",
        ),
    }
}

impl_wizard_projection! {
    DisplaySettings, "config.toml", {
        hide_underscore_repos => Checkbox::new(
            "Hide underscore-prefixed repositories",
            "Hide internal repositories such as _config from normal listings.",
        ),
        hide_unauthorized_pages => Checkbox::new(
            "Hide unauthorized pages behind 404",
            "Return not found instead of an access-denied page for private resources.",
        ),
        repo_sidebar => OrderedList::new(
            "Right-hand bar components",
            "Choose which components appear in the repository sidebar and in what order.",
            REPO_SIDEBAR_OPTIONS,
        ),
        repo_tabs => OrderedList::new(
            "Repository navigation tabs",
            "Choose which repository tabs appear and in what order. Omitting a tab hides it.",
            REPO_TABS_OPTIONS,
        ),
    }
}

impl_wizard_projection! {
    ActionPolicySettings, "config.toml", {
        mode => ActionPolicyModeControl::new(
            "Policy mode",
            "Choose which Grit action references workflows may use. The default is built-ins only.",
        ),
        allow => StringList::new(
            "Allowed namespaces and actions",
            "Used when policy mode is Allowlist. Enter a namespace such as `acme` or `acme/*`, a repository such as `acme/actions`, or an action such as `acme/actions/deploy`. Do not include `@version`.",
            ACTION_POLICY_SUGGESTIONS,
        ),
        fast_forward => FastForwardPolicyControl::new(
            "Fast-forward policy",
            "Strict keeps the exact pinned version and hash. Advisory lets allowed actions resolve the latest compatible version and records the new hash.",
        ),
        fast_forward_override => FastForwardOverrideList::new(
            "Per-action fast-forward overrides",
            "Override the fast-forward policy for a specific action or namespace, for example keep a deploy action Strict while actions/* are Advisory.",
            ACTION_POLICY_SUGGESTIONS,
        ),
    }
}

impl_wizard_projection! {
    CiSettings, "config.toml", {
        workflows => CodeOnly::new(
            "Workflows",
            "Default workflow directory selection: grit, github, forgejo or either.",
            "config.toml",
            "ci.workflows",
        ),
    }
}

impl_wizard_projection! {
    ActivitySettings, "config.toml", {
        retain_force_pushed => Checkbox::new(
            "Retain force-pushed activity",
            "Keep commit activity from commits discarded by force pushes or branch deletions. When disabled, force pushes recompute the repository graph from the branches that currently exist.",
        ),
    }
}

impl_wizard_projection! {
    RootConfigFile, "config.toml", {
        schema_version => CodeOnly::new(
            "Schema version",
            "Managed by configuration migrations; not set from the wizard.",
            "config.toml",
            "schema_version",
        ),
        gitops => Section::<GitopsSettings>::new("GitOps"),
        display => Section::<DisplaySettings>::new("Display"),
        site => Section::<SiteSettings>::new("Site"),
        ci => CodeOnly::new(
            "CI",
            "Instance-wide CI defaults, including the workflow directory preference.",
            "config.toml",
            "ci",
        ),
        activity => Section::<ActivitySettings>::new("Activity"),
        actions => Section::<ActionPolicySettings>::new("Grit Actions"),
        runner => CodeOnly::new(
            "Runner definitions",
            "Runner definitions for workflows, stored as [[runner]] entries in config.toml.",
            "config.toml",
            "runner",
        ),
    }
}

impl_wizard_projection! {
    OrgSettings, "org.toml", {
        description => TextArea::new(
            "Organisation description",
            "Shown on the organisation profile and repository lists.",
            "",
        ),
    }
}

impl_wizard_projection! {
    RepoDefaults, "defaults.toml", {
        visibility => Select::new(
            "Default repository visibility",
            "Visibility assigned to newly created repositories without an explicit setting.",
            VISIBILITY_OPTIONS,
        ),
        default_branch => TextInput::new(
            "Default repository branch",
            "Default branch name, saved under refs/heads/.",
            "main",
        ),
        archived => Checkbox::new(
            "Archived by default",
            "New repositories start read-only unless explicitly unarchived.",
        ),
        immutable_releases => Checkbox::new(
            "Default release immutability",
            "When enabled, published releases and their tags become immutable; drafts remain mutable.",
        ),
        workflows => CodeOnly::new(
            "Workflow directories",
            "Org-wide workflow directory preference: grit, github, forgejo or either.",
            "defaults.toml",
            "repo.workflows",
        ),
        actions => OptionalSection::<ActionPolicySettings>::new("Grit Actions policy"),
    }
}

impl_wizard_projection! {
    RepoDefaultsFile, "defaults.toml", {
        repo => Section::<RepoDefaults>::new("Repository defaults"),
    }
}

impl_wizard_projection! {
    RepoSection, "repos/<name>.toml", {
        description => TextArea::new(
            "Repository description",
            "Shown on the repository overview and in search results.",
            "",
        ),
        storage_key => CodeOnly::new(
            "Storage key",
            "Stable Enroute storage key; preserved across repository renames and cross-organisation transfers.",
            "repos/<name>.toml",
            "repo.storage_key",
        ),
        extends => CodeOnly::new(
            "Inherits from",
            "Base repository in the same organisation whose settings and bindings are inherited.",
            "repos/<name>.toml",
            "repo.extends",
        ),
        config_from => CodeOnly::new(
            "Configuration source",
            "Live configuration source repository; when set this repository cannot declare its own settings, bindings or rules.",
            "repos/<name>.toml",
            "repo.config_from",
        ),
        visibility => Select::new(
            "Repository visibility",
            "Who can read this repository.",
            VISIBILITY_OPTIONS,
        ),
        default_branch => TextInput::new(
            "Default branch",
            "Branch name, saved under refs/heads/.",
            "main",
        ),
        archived => Checkbox::new(
            "Archived",
            "Archived repositories are read-only.",
        ),
        immutable_releases => Checkbox::new(
            "Immutable releases",
            "When enabled, published releases and their tags become immutable; drafts remain mutable.",
        ),
        workflows => CodeOnly::new(
            "Workflow directories",
            "Workflow directory preference for this repository: grit, github, forgejo or either.",
            "repos/<name>.toml",
            "repo.workflows",
        ),
        actions => OptionalSection::<ActionPolicySettings>::new("Grit Actions policy"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_files::{CURRENT_SCHEMA_VERSION, default_repo_sidebar, default_repo_tabs};

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    fn position(haystack: &str, needle: &str) -> usize {
        haystack
            .find(needle)
            .unwrap_or_else(|| panic!("missing `{needle}` in:\n{haystack}"))
    }

    #[test]
    fn toml_fields_match_struct_fields_for_every_projection() {
        assert_eq!(SiteSettings::TOML_FILE, "config.toml");
        assert_eq!(
            SiteSettings::TOML_FIELDS,
            ["title", "subtitle", "description"]
        );
        assert_eq!(GitopsSettings::TOML_FIELDS, ["allow_mutations"]);
        assert_eq!(
            DisplaySettings::TOML_FIELDS,
            [
                "hide_underscore_repos",
                "hide_unauthorized_pages",
                "repo_sidebar",
                "repo_tabs"
            ]
        );
        assert_eq!(
            ActionPolicySettings::TOML_FIELDS,
            ["mode", "allow", "fast_forward", "fast_forward_override"]
        );
        assert_eq!(
            RootConfigFile::TOML_FIELDS,
            [
                "schema_version",
                "gitops",
                "display",
                "site",
                "ci",
                "activity",
                "actions",
                "runner"
            ]
        );
        assert_eq!(ActivitySettings::TOML_FIELDS, ["retain_force_pushed"]);
        assert_eq!(OrgSettings::TOML_FIELDS, ["description"]);
        assert_eq!(RepoDefaults::TOML_FILE, "defaults.toml");
        assert_eq!(
            RepoDefaults::TOML_FIELDS,
            [
                "visibility",
                "default_branch",
                "archived",
                "immutable_releases",
                "workflows",
                "actions"
            ]
        );
        assert_eq!(RepoDefaultsFile::TOML_FIELDS, ["repo"]);
        assert_eq!(
            RepoSection::TOML_FIELDS,
            [
                "description",
                "storage_key",
                "extends",
                "config_from",
                "visibility",
                "default_branch",
                "archived",
                "immutable_releases",
                "workflows",
                "actions"
            ]
        );
    }

    #[test]
    fn root_render_includes_sections_fields_and_sidebar_rows() {
        let config = RootConfigFile::default();
        let html = config.render_fields("", true, "/r/_root/_config/code");
        // disabled=true still renders all sections and fields; ordered list is read-only.
        assert!(html.contains("wizard-code-only"));
        assert!(html.contains("schema_version"));
        assert!(html.contains("config.toml"));
        assert!(html.contains(r#"<h2 id="gitops">"#));
        assert!(html.contains(r#"<h2 id="display">"#));
        assert!(html.contains(r#"<h2 id="site">"#));
        assert!(html.contains(">GitOps</h2>"));
        assert!(html.contains(">Display</h2>"));
        assert!(html.contains(">Site</h2>"));
        assert!(html.contains(r##"class="heading-anchor" href="#gitops""##));
        assert!(html.contains(r#"data-field="runner""#));
        assert!(html.contains("Code-only setting — edit as code"));
        assert!(html.contains("runner"));
        assert!(html.contains(r#"name="gitops.allow_mutations""#));
        assert!(html.contains(r#"name="site.title""#));
        assert!(html.contains(r#"name="site.subtitle""#));
        assert!(html.contains(r#"name="site.description""#));

        let editable = config.render_fields("", false, "/r/_root/_config/code");
        assert!(editable.contains("data-ordered-list"));
        assert!(editable.contains(r#"data-ordered-list-name="display.repo_sidebar""#));
        assert!(editable.contains(r#"name="display.repo_sidebar__order" value="about""#));
        assert!(editable.contains(r#"name="display.repo_sidebar" value="about" checked"#));
        assert!(editable.contains(r#"data-ordered-list-name="display.repo_tabs""#));
        assert!(editable.contains(r#"name="display.repo_tabs__order" value="code""#));
        assert!(editable.contains(r#"name="display.repo_tabs" value="code" checked"#));
        assert!(editable.contains("data-move-up"));
        assert!(editable.contains("data-move-down"));
        assert!(editable.contains(r#"type="button""#));

        let labels = [
            "About",
            "Clone this repository",
            "Contributors",
            "Releases",
            "Languages",
            "Command line",
        ];
        let positions: Vec<usize> = labels
            .iter()
            .map(|label| position(&editable, &format!("<span>{label}</span>")))
            .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));

        let tab_labels = [
            "Code", "Commits", "Branches", "Tags", "Actions", "Releases", "Settings",
        ];
        let tab_positions: Vec<usize> = tab_labels
            .iter()
            .map(|label| {
                let name = label.to_ascii_lowercase();
                position(
                    &editable,
                    &format!(
                        r#"<input id="display.repo_tabs-{name}" type="checkbox" name="display.repo_tabs" value="{name}" checked><span>{label}</span>"#
                    ),
                )
            })
            .collect();
        assert!(tab_positions.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn ordered_list_apply_orders_hides_appends_and_rejects_unknown() {
        let control = OrderedList::new("Sidebar", "", REPO_SIDEBAR_OPTIONS);
        let default = default_repo_sidebar();

        // Enabled subset in order from hidden order inputs.
        let form = pairs(&[
            ("sidebar__order", "command_line"),
            ("sidebar", "command_line"),
            ("sidebar__order", "about"),
            ("sidebar", "about"),
            ("sidebar__order", "contributors"),
            ("sidebar__order", "releases"),
            ("sidebar__order", "languages"),
        ]);
        assert_eq!(
            control.apply(&form, "sidebar", &default).unwrap(),
            vec![
                RepoSidebarComponent::CommandLine,
                RepoSidebarComponent::About
            ]
        );

        // Unchecking hides components, preserving checked order.
        let form = pairs(&[
            ("sidebar__order", "releases"),
            ("sidebar", "releases"),
            ("sidebar__order", "about"),
            ("sidebar", "about"),
            ("sidebar__order", "command_line"),
            ("sidebar__order", "contributors"),
            ("sidebar__order", "languages"),
        ]);
        assert_eq!(
            control.apply(&form, "sidebar", &default).unwrap(),
            vec![RepoSidebarComponent::Releases, RepoSidebarComponent::About]
        );

        // Enabled values missing from the order append in canonical order.
        let form = pairs(&[("sidebar", "command_line"), ("sidebar", "about")]);
        assert_eq!(
            control.apply(&form, "sidebar", &default).unwrap(),
            vec![
                RepoSidebarComponent::About,
                RepoSidebarComponent::CommandLine
            ]
        );

        // All unchecked => empty list, even though order inputs were submitted.
        let form = pairs(&[("sidebar__order", "about"), ("sidebar__order", "releases")]);
        assert!(
            control
                .apply(&form, "sidebar", &default)
                .unwrap()
                .is_empty()
        );

        // No entries for this field preserve current (e.g. non-managed form).
        let custom = vec![RepoSidebarComponent::Languages, RepoSidebarComponent::About];
        assert_eq!(
            control
                .apply(&pairs(&[("other", "value")]), "sidebar", &custom)
                .unwrap(),
            custom
        );
        assert_eq!(control.apply(&[], "sidebar", &custom).unwrap(), custom);

        // Unknown names in either channel are rejected clearly.
        for form in [
            pairs(&[("sidebar__order", "weather"), ("sidebar", "about")]),
            pairs(&[("sidebar__order", "about"), ("sidebar", "weather")]),
        ] {
            let error = control.apply(&form, "sidebar", &default).unwrap_err();
            assert!(error.contains("weather"), "{error}");
            assert!(error.contains("allowed values"), "{error}");
            assert!(error.contains("about"), "{error}");
            assert!(error.contains("command_line"), "{error}");
        }
    }

    #[test]
    fn root_apply_updates_sidebar_roundtrip_and_preserves_other_fields() {
        let mut config = RootConfigFile {
            site: SiteSettings {
                title: "Kept".to_string(),
                ..SiteSettings::default()
            },
            display: DisplaySettings {
                hide_underscore_repos: true,
                hide_unauthorized_pages: true,
                repo_sidebar: default_repo_sidebar(),
                repo_tabs: default_repo_tabs(),
            },
            ..RootConfigFile::default()
        };

        let form = pairs(&[
            ("display.repo_sidebar__order", "command_line"),
            ("display.repo_sidebar", "command_line"),
            ("display.repo_sidebar__order", "about"),
            ("display.repo_sidebar", "about"),
            ("display.repo_sidebar__order", "contributors"),
            ("display.repo_sidebar__order", "releases"),
            ("display.repo_sidebar__order", "languages"),
        ]);
        config.apply_fields(&form, "").unwrap();
        assert_eq!(
            config.display.repo_sidebar,
            vec![
                RepoSidebarComponent::CommandLine,
                RepoSidebarComponent::About
            ]
        );
        assert_eq!(config.site.title, "Kept");

        let rendered = config.render_fields("", false, "/code");
        let command_line = position(&rendered, r#"data-component="command_line""#);
        let about = position(&rendered, r#"data-component="about""#);
        let contributors = position(&rendered, r#"data-component="contributors""#);
        assert!(command_line < about);
        assert!(about < contributors);
    }

    #[test]
    fn ordered_list_readonly_renders_visible_components_without_inputs() {
        let control = OrderedList::new("Sidebar", "help", REPO_SIDEBAR_OPTIONS);
        let value = vec![RepoSidebarComponent::Languages, RepoSidebarComponent::About];
        let html = control.render("display.repo_sidebar", &value, true, "/code");
        assert!(html.contains("ordered-list-readonly"));
        assert!(!html.contains("<input"));
        assert!(!html.contains("data-move-up"));
        let languages = position(&html, ">Languages<");
        let about = position(&html, ">About<");
        assert!(languages < about);
        assert!(!html.contains(">Releases<"));
    }

    #[test]
    fn checkbox_hidden_false_then_true_and_preserves_when_absent() {
        let control = Checkbox::new("Allow <changes> & more", "Use \"carefully\"");
        let html = control.render("gitops.allow_mutations", &true, false, "/code");
        assert!(html.contains(r#"id="gitops.allow_mutations""#));
        assert!(html.contains(r#"for="gitops.allow_mutations""#));
        assert!(
            html.contains(r#"<input type="hidden" name="gitops.allow_mutations" value="false">"#)
        );
        assert!(html.contains(
            r#"<input id="gitops.allow_mutations" type="checkbox" name="gitops.allow_mutations" value="true" checked>"#
        ));
        assert!(html.contains("Allow &lt;changes&gt; &amp; more"));
        assert!(html.contains("Use &quot;carefully&quot;"));

        let disabled = control.render("flag", &false, true, "/code");
        assert!(!disabled.contains(" checked"));
        assert!(disabled.contains("disabled"));

        assert!(
            control
                .apply(
                    &pairs(&[("flag", "false"), ("flag", "true")]),
                    "flag",
                    &false
                )
                .unwrap()
        );
        assert!(
            !control
                .apply(&pairs(&[("flag", "false")]), "flag", &true)
                .unwrap()
        );
        assert!(
            !control
                .apply(
                    &pairs(&[("flag", "true"), ("flag", "false")]),
                    "flag",
                    &true
                )
                .unwrap()
        );
        assert!(
            control
                .apply(&pairs(&[("other", "1")]), "flag", &true)
                .unwrap()
        );
        assert!(
            control
                .apply(&pairs(&[("flag", "maybe")]), "flag", &false)
                .is_err()
        );

        assert_eq!(
            control
                .apply(&pairs(&[("flag", "false")]), "flag", &None)
                .unwrap(),
            Some(false)
        );
        assert_eq!(control.apply(&[], "flag", &None).unwrap(), None);
    }

    #[test]
    fn text_input_textarea_and_select_roundtrip_and_escape() {
        let input = TextInput::new("Title <x>", "hint & more", "place\"holder");
        let html = input.render("site.title", &"A & B \"C\"".to_string(), false, "/code");
        assert!(html.contains(r#"id="site.title""#));
        assert!(html.contains(r#"value="A &amp; B &quot;C&quot;""#));
        assert!(html.contains(r#"placeholder="place&quot;holder""#));
        assert!(html.contains("Title &lt;x&gt;"));
        assert_eq!(
            input
                .apply(
                    &pairs(&[("site.title", "New")]),
                    "site.title",
                    &"Old".to_string()
                )
                .unwrap(),
            "New"
        );
        assert_eq!(
            input.apply(&[], "site.title", &"Old".to_string()).unwrap(),
            "Old"
        );

        let area = TextArea::new("Description", "", "write here");
        let multiline = "line one\nline <two>\n\nline four".to_string();
        let html = area.render("desc", &multiline, false, "/code");
        assert!(html.contains("<textarea"));
        assert!(html.contains("line one\nline &lt;two&gt;\n\nline four"));
        assert_eq!(
            area.apply(&pairs(&[("desc", "a\nb")]), "desc", &String::from("old"))
                .unwrap(),
            "a\nb"
        );
        assert_eq!(
            area.apply(&[], "desc", &String::from("old")).unwrap(),
            "old"
        );

        let select = Select::new("Visibility", "help", VISIBILITY_OPTIONS);
        let html = select.render("visibility", &"internal".to_string(), false, "/code");
        assert!(html.contains(r#"<option value="internal" selected>Internal</option>"#));
        assert!(html.contains(r#"<option value="public">Public</option>"#));
        assert_eq!(
            select
                .apply(
                    &pairs(&[("visibility", "private")]),
                    "visibility",
                    &"public".to_string()
                )
                .unwrap(),
            "private"
        );
        let error = select
            .apply(
                &pairs(&[("visibility", "secret")]),
                "visibility",
                &"public".to_string(),
            )
            .unwrap_err();
        assert!(error.contains("secret"), "{error}");
        assert!(error.contains("allowed values"), "{error}");
        assert!(error.contains("public"), "{error}");
        assert!(error.contains("internal"), "{error}");
        assert!(error.contains("private"), "{error}");
        assert_eq!(
            select
                .apply(&[], "visibility", &"public".to_string())
                .unwrap(),
            "public"
        );

        // Option-valued fields preserve None when absent and clear on empty text.
        let option_input = TextInput::new("Branch", "", "main");
        assert_eq!(
            option_input
                .render("branch", &None, false, "/code")
                .matches(r#"value="""#)
                .count(),
            1
        );
        assert_eq!(
            option_input
                .apply(
                    &pairs(&[("branch", "")]),
                    "branch",
                    &Some("main".to_string())
                )
                .unwrap(),
            None
        );
        assert_eq!(option_input.apply(&[], "branch", &None).unwrap(), None);
        assert_eq!(
            select
                .apply(&pairs(&[("v", "public")]), "v", &None)
                .unwrap(),
            Some("public".to_string())
        );
        assert_eq!(select.apply(&[], "v", &None).unwrap(), None);
    }

    #[test]
    fn pending_and_code_only_render_notices_links_and_preserve_values() {
        let pending = WizardPending::new(
            "Storage key",
            "Set by reconciliation",
            "repos/demo.toml",
            "repo.storage_key",
        );
        let html = pending.render(
            "repo.storage_key",
            &Some("repo-acme-demo".to_string()),
            false,
            "/r/acme/_config/code",
        );
        assert!(html.contains("wizard-pending"));
        assert!(html.contains("Not yet editable in this form — edit as code"));
        assert!(html.contains("repo.storage_key"));
        assert!(html.contains("Set by reconciliation"));
        assert!(html.contains(r#"href="/r/acme/_config/code?file=repos%2Fdemo.toml""#));
        assert!(html.contains(">Edit as code</a>"));
        assert_eq!(
            pending
                .apply(
                    &pairs(&[("repo.storage_key", "ignored")]),
                    "repo.storage_key",
                    &Some("repo-acme-demo".to_string()),
                )
                .unwrap(),
            Some("repo-acme-demo".to_string())
        );

        let code_only = CodeOnly::new(
            "Schema version",
            "Managed by migrations",
            "config.toml",
            "schema_version",
        );
        let html = code_only.render("schema_version", &CURRENT_SCHEMA_VERSION, false, "/code");
        assert!(html.contains("wizard-code-only"));
        assert!(html.contains("Code-only setting — edit as code"));
        assert!(html.contains("schema_version"));
        assert!(html.contains(r#"href="/code?file=config.toml""#));
        assert_eq!(
            code_only
                .apply(&pairs(&[("schema_version", "99")]), "schema_version", &2u32)
                .unwrap(),
            2
        );

        // A base URL with a query gets an ampersand separator rather than a
        // second question mark.
        let html = code_only.render(
            "schema_version",
            &CURRENT_SCHEMA_VERSION,
            true,
            "/r/acme/_config/settings/code?focus=editor",
        );
        assert!(
            html.contains(
                r#"href="/r/acme/_config/settings/code?focus=editor&amp;file=config.toml""#
            )
        );
    }

    #[test]
    fn nested_sections_use_dotted_field_names_and_apply_only_posted_fields() {
        let mut config = RootConfigFile::default();
        let html = config.render_fields("", false, "/code");
        assert!(html.contains(r#"name="gitops.allow_mutations""#));
        assert!(html.contains(r#"name="display.hide_underscore_repos""#));
        assert!(html.contains(r#"name="site.title""#));

        config
            .apply_fields(
                &pairs(&[
                    ("gitops.allow_mutations", "false"),
                    ("display.hide_underscore_repos", "false"),
                    ("site.title", "Changed"),
                ]),
                "",
            )
            .unwrap();
        assert!(!config.gitops.allow_mutations);
        assert!(!config.display.hide_underscore_repos);
        assert!(config.display.hide_unauthorized_pages);
        assert_eq!(config.site.title, "Changed");
        assert_eq!(
            config.site.subtitle,
            crate::config_files::DEFAULT_SITE_SUBTITLE
        );

        // A nested apply error leaves the whole parent unchanged.
        let before = config.clone();
        let error = config
            .apply_fields(
                &pairs(&[
                    ("site.title", "Should not stick"),
                    ("display.repo_sidebar", "bogus"),
                ]),
                "",
            )
            .unwrap_err();
        assert!(error.contains("bogus"), "{error}");
        assert_eq!(config, before);

        // Explicit prefixes qualify names at any level.
        let site = SiteSettings::default();
        let prefixed = site.render_fields("template.site", false, "/code");
        assert!(prefixed.contains(r#"name="template.site.title""#));
        assert!(prefixed.contains(r#"id="template.site.description""#));
    }

    #[test]
    fn repo_defaults_and_repo_section_projections_render_and_apply() {
        let mut defaults = RepoDefaults::default();
        let html = defaults.render_fields("", false, "/code");
        assert!(html.contains(r#"name="visibility""#));
        assert!(html.contains(r#"name="default_branch""#));
        assert!(html.contains(r#"name="archived""#));
        assert!(html.contains(r#"name="immutable_releases""#));
        assert!(html.contains(r#"<option value="public">Public</option>"#));

        defaults
            .apply_fields(
                &pairs(&[
                    ("visibility", "private"),
                    ("default_branch", "develop"),
                    ("archived", "true"),
                    ("immutable_releases", "true"),
                ]),
                "",
            )
            .unwrap();
        assert_eq!(defaults.visibility.as_deref(), Some("private"));
        assert_eq!(defaults.default_branch.as_deref(), Some("develop"));
        assert_eq!(defaults.archived, Some(true));
        assert_eq!(defaults.immutable_releases, Some(true));

        // Absent option fields stay None; empty default branch clears.
        let mut blank = RepoDefaults::default();
        blank
            .apply_fields(&pairs(&[("default_branch", "")]), "")
            .unwrap();
        assert_eq!(blank.default_branch, None);
        assert_eq!(blank.visibility, None);

        let defaults_file_html = RepoDefaultsFile::default().render_fields("", false, "/code");
        assert!(defaults_file_html.contains(r#"<h2 id="repository-defaults">"#));
        assert!(defaults_file_html.contains(">Repository defaults</h2>"));
        assert!(defaults_file_html.contains(r#"name="repo.visibility""#));

        let mut repo = RepoSection {
            description: "old".to_string(),
            storage_key: Some("repo-acme-widget".to_string()),
            extends: Some("base".to_string()),
            config_from: Some("source".to_string()),
            visibility: Some("internal".to_string()),
            default_branch: Some("main".to_string()),
            archived: Some(false),
            immutable_releases: None,
            workflows: None,
            actions: None,
        };
        let html = repo.render_fields("", false, "/code");
        assert!(html.contains("wizard-code-only"));
        for field in ["storage_key", "extends", "config_from"] {
            assert!(html.contains(&format!("repo.{field}")), "{html}");
        }
        assert!(html.contains(r#"name="description""#));
        assert!(html.contains(r#"name="visibility""#));
        assert!(html.contains(r#"name="default_branch""#));
        assert!(html.contains(r#"name="archived""#));
        assert!(html.contains(r#"name="immutable_releases""#));

        repo.apply_fields(
            &pairs(&[
                ("description", "new description"),
                ("visibility", "public"),
                ("default_branch", "release"),
                ("archived", "true"),
                ("immutable_releases", "true"),
                ("storage_key", "ignored"),
            ]),
            "",
        )
        .unwrap();
        assert_eq!(repo.description, "new description");
        assert_eq!(repo.visibility.as_deref(), Some("public"));
        assert_eq!(repo.default_branch.as_deref(), Some("release"));
        assert_eq!(repo.archived, Some(true));
        assert_eq!(repo.immutable_releases, Some(true));
        assert_eq!(repo.storage_key.as_deref(), Some("repo-acme-widget"));
        assert_eq!(repo.extends.as_deref(), Some("base"));
        assert_eq!(repo.config_from.as_deref(), Some("source"));
    }

    #[test]
    fn org_settings_projection_uses_textarea_and_preserves_description() {
        let mut org = OrgSettings {
            description: "old".to_string(),
        };
        let html = org.render_fields("org", false, "/code");
        assert!(html.contains(r#"name="org.description""#));
        assert!(html.contains("<textarea"));
        assert!(html.contains(">old</textarea>"));
        org.apply_fields(&pairs(&[("org.description", "new\nlines")]), "org")
            .unwrap();
        assert_eq!(org.description, "new\nlines");
        let unchanged = org.clone();
        org.apply_fields(&pairs(&[("other", "x")]), "org").unwrap();
        assert_eq!(org, unchanged);
    }

    #[test]
    fn action_policy_projection_renders_and_applies_all_controls() {
        let mut policy = ActionPolicySettings {
            mode: ActionPolicyMode::Allowlist,
            allow: vec!["acme/*".to_string(), "actions/checkout".to_string()],
            fast_forward: FastForwardPolicy::Advisory,
            fast_forward_override: vec![FastForwardOverride {
                action: "acme/actions/deploy".to_string(),
                policy: FastForwardPolicy::Strict,
            }],
        };
        let html = policy.render_fields("actions", false, "/code");
        for mode in ["builtins", "all", "allowlist"] {
            assert!(
                html.contains(&format!(r#"name="actions.mode" value="{mode}""#)),
                "{html}"
            );
        }
        assert!(html.contains(r#"name="actions.mode" value="allowlist" checked"#));
        assert!(html.contains("Built-ins only"));
        assert!(html.contains("All instance actions"));
        assert!(html.contains("Allowlist"));
        assert!(html.contains(r#"name="actions.allow""#));
        assert!(html.contains("acme/*"));
        assert!(html.contains("actions/checkout"));
        assert!(html.contains(r#"list="actions.allow-suggestions""#));
        assert!(html.contains(r#"<datalist id="actions.allow-suggestions">"#));
        assert!(html.contains(r#"<option value="actions/checkout"></option>"#));
        assert!(html.contains("data-add-string-row"));
        assert!(html.contains("data-remove-string-row"));
        assert!(html.contains(r#"name="actions.allow__present" value="1""#));
        assert!(html.contains(r#"name="actions.fast_forward""#));
        assert!(html.contains(r#"<option value="advisory" selected>"#));
        assert!(html.contains(r#"name="actions.fast_forward_override__action""#));
        assert!(html.contains("acme/actions/deploy"));
        assert!(html.contains(r#"name="actions.fast_forward_override__policy""#));
        assert!(html.contains("data-add-fast-forward-row"));
        assert!(html.contains("data-remove-fast-forward-row"));

        let form = pairs(&[
            ("actions.mode", "allowlist"),
            ("actions.allow__present", "1"),
            ("actions.allow", "acme/*"),
            ("actions.allow", " "),
            ("actions.allow", "actions/checkout"),
            ("actions.fast_forward", "advisory"),
            ("actions.fast_forward_override__present", "1"),
            (
                "actions.fast_forward_override__action",
                "acme/actions/deploy",
            ),
            ("actions.fast_forward_override__policy", "strict"),
        ]);
        policy.apply_fields(&form, "actions").unwrap();
        assert_eq!(policy.mode, ActionPolicyMode::Allowlist);
        assert_eq!(policy.allow, vec!["acme/*", "actions/checkout"]);
        assert_eq!(policy.fast_forward, FastForwardPolicy::Advisory);
        assert_eq!(
            policy.fast_forward_override,
            vec![FastForwardOverride {
                action: "acme/actions/deploy".to_string(),
                policy: FastForwardPolicy::Strict,
            }]
        );

        // Present marker with no rows clears the allowlist and overrides.
        policy
            .apply_fields(
                &pairs(&[
                    ("actions.allow__present", "1"),
                    ("actions.fast_forward_override__present", "1"),
                ]),
                "actions",
            )
            .unwrap();
        assert!(policy.allow.is_empty());
        assert!(policy.fast_forward_override.is_empty());

        // Absent fields preserve current values.
        policy
            .apply_fields(&pairs(&[("other", "x")]), "actions")
            .unwrap();
        assert_eq!(policy.mode, ActionPolicyMode::Allowlist);

        let error = policy
            .apply_fields(&pairs(&[("actions.mode", "nonsense")]), "actions")
            .unwrap_err();
        assert!(error.contains("nonsense"), "{error}");
        assert!(error.contains("builtins"), "{error}");
        let error = policy
            .apply_fields(
                &pairs(&[
                    ("actions.fast_forward_override__present", "1"),
                    ("actions.fast_forward_override__action", "actions/checkout"),
                    ("actions.fast_forward_override__policy", "sometimes"),
                ]),
                "actions",
            )
            .unwrap_err();
        assert!(error.contains("sometimes"), "{error}");
    }

    #[test]
    fn action_policy_readonly_and_optional_sections_preserve_inheritance() {
        let policy = ActionPolicySettings {
            mode: ActionPolicyMode::Allowlist,
            allow: vec!["acme/*".to_string()],
            fast_forward: FastForwardPolicy::Advisory,
            fast_forward_override: vec![FastForwardOverride {
                action: "actions/checkout".to_string(),
                policy: FastForwardPolicy::Strict,
            }],
        };
        let readonly = policy.render_fields("actions", true, "/code");
        assert!(readonly.contains("disabled"));
        assert!(!readonly.contains("data-add-string-row"));
        assert!(!readonly.contains("data-remove-string-row"));
        assert!(!readonly.contains("data-add-fast-forward-row"));
        assert!(!readonly.contains("data-remove-fast-forward-row"));
        assert!(readonly.contains("acme/*"));
        assert!(readonly.contains("actions/checkout"));
        assert!(readonly.contains(r#"value="allowlist" checked disabled"#));

        // Root projection includes the Grit Actions section and controls.
        let root_html = RootConfigFile::default().render_fields("", false, "/code");
        assert!(root_html.contains(r#"<h2 id="grit-actions">"#));
        assert!(root_html.contains(">Grit Actions</h2>"));
        assert!(root_html.contains(r#"name="actions.mode""#));
        assert!(root_html.contains(r#"name="actions.allow""#));
        assert!(root_html.contains("data-add-string-row"));

        // OptionalSection preserves None when no child fields are submitted.
        let section = OptionalSection::<ActionPolicySettings>::new("Grit Actions");
        assert_eq!(
            section
                .apply(&pairs(&[("other", "x")]), "repo.actions", &None)
                .unwrap(),
            None
        );
        let html = section.render("repo.actions", &None, false, "/code");
        assert!(html.contains(r#"<h2 id="grit-actions">"#));
        assert!(html.contains(">Grit Actions</h2>"));
        assert!(html.contains(r#"name="repo.actions.mode""#));
        let applied = section
            .apply(
                &pairs(&[
                    ("repo.actions.mode", "all"),
                    ("repo.actions.allow__present", "1"),
                    ("repo.actions.fast_forward", "advisory"),
                    ("repo.actions.fast_forward_override__present", "1"),
                ]),
                "repo.actions",
                &None,
            )
            .unwrap()
            .expect("overrides created");
        assert_eq!(applied.mode, ActionPolicyMode::All);
        assert_eq!(applied.fast_forward, FastForwardPolicy::Advisory);
    }
}
