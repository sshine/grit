//! Parsing of the runner output file written through `GITHUB_OUTPUT` and
//! `GRIT_OUTPUT`.
//!
//! Steps communicate outputs to later steps through a key/value file,
//! optionally using the heredoc form for multiline values.

use std::collections::BTreeMap;
use std::path::Path;

/// Parse a key/value file written through `GITHUB_OUTPUT`/`GRIT_OUTPUT`.
///
/// Both `key=value` lines and `key<<DELIMITER` heredoc blocks are supported.
/// Blank lines and malformed lines without a separator are ignored.
pub fn parse_key_value_file(path: &Path) -> BTreeMap<String, String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    parse_key_value_text(&text)
}

/// Parse key/value text in the runner output file format.
pub fn parse_key_value_text(text: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index].trim_end_matches('\r');
        index += 1;
        if line.is_empty() {
            continue;
        }
        if let Some((key, delimiter)) = line.split_once("<<") {
            let key = key.trim();
            if key.is_empty() {
                continue;
            }
            let delimiter = delimiter.trim();
            let mut value = String::new();
            while index < lines.len() {
                let next = lines[index].trim_end_matches('\r');
                index += 1;
                if next == delimiter {
                    break;
                }
                if !value.is_empty() {
                    value.push('\n');
                }
                value.push_str(next);
            }
            values.insert(key.to_string(), value);
        } else if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            if !key.is_empty() {
                values.insert(key.to_string(), value.to_string());
            }
        }
    }
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_output_file_formats_including_heredocs() {
        let values = parse_key_value_text(
            "message=hello\nmultiline<<EOF\nline one\nline two\nEOF\nignored\n",
        );
        assert_eq!(values.get("message").map(String::as_str), Some("hello"));
        assert_eq!(
            values.get("multiline").map(String::as_str),
            Some("line one\nline two")
        );
    }
}
