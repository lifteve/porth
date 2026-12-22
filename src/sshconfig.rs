//! Import literal OpenSSH Host aliases without executing or resolving config.

use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use crate::record;

pub(crate) fn import(args: &[OsString]) -> Result<i32, String> {
    let (source, args) = match args {
        [flag, path, rest @ ..] if flag == "--config" => (Some(PathBuf::from(path)), rest),
        _ => (None, args),
    };
    let (alias, name) = match args {
        [alias] => (alias, None),
        [alias, flag, name] if flag == "--name" => (alias, Some(name)),
        _ => return Err(crate::usage()),
    };
    let alias = alias
        .to_str()
        .filter(|alias| literal_alias(alias))
        .ok_or("expected a literal SSH Host alias using letters, numbers, ., _ or -")?;
    let name = match name {
        Some(name) => crate::normalize_cli_name(name.to_str().ok_or("name must be UTF-8")?)?,
        None => alias.to_owned(),
    };
    if name.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("use a nonnumeric --name to avoid a connection ID collision".into());
    }
    let source = match source {
        Some(source) => source,
        None => PathBuf::from(env::var_os("HOME").ok_or("HOME is not set; use --config")?)
            .join(".ssh/config"),
    };
    if !source.is_file() {
        return Err(format!("{} is not an SSH config file", source.display()));
    }
    let file = File::open(&source)
        .map_err(|error| format!("cannot open {}: {error}", source.display()))?;
    if !contains_alias(BufReader::new(file), alias)
        .map_err(|error| format!("cannot read {}: {error}", source.display()))?
    {
        return Err(format!(
            "no literal Host {alias} in {}; use --config for aliases in included files",
            source.display()
        ));
    }

    let directory = record::connection_dir()?;
    let saved = record::find_by_name(&directory, &name)?;
    let argv = [OsString::from(alias)];
    if let [existing] = saved.as_slice()
        && existing.ssh_argv() == argv
    {
        println!("already saved\t{}\t{name}", existing.id);
        return Ok(0);
    }
    if !saved.is_empty() {
        return Err("that name is already in use; choose another with --name".into());
    }
    let id = record::save_args_named(Some(&name), &argv)?;
    println!("imported\t{id}\t{name}");
    Ok(0)
}

fn literal_alias(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn contains_alias(reader: impl BufRead, alias: &str) -> std::io::Result<bool> {
    for line in reader.lines() {
        let line = line?;
        let line = line.trim_start();
        let Some(end) = line.find(|ch: char| ch.is_ascii_whitespace() || ch == '=') else {
            continue;
        };
        if !line[..end].eq_ignore_ascii_case("Host") {
            continue;
        }
        let patterns = line[end..].trim_start();
        let patterns = patterns.strip_prefix('=').unwrap_or(patterns);
        if host_patterns_contain(patterns, alias) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn host_patterns_contain(mut patterns: &str, alias: &str) -> bool {
    let mut found = false;
    loop {
        patterns = patterns.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
        if patterns.is_empty() || patterns.starts_with('#') {
            return found;
        }

        // Treat quoted fields as a whole, never interpreting a partial field
        // as a Host alias. Skip declarations with unsupported escaped syntax.
        let (pattern, rest) = if let Some(quoted) = patterns.strip_prefix('"') {
            let Some((pattern, rest)) = quoted.split_once('"') else {
                return false;
            };
            if !rest.is_empty() && !rest.starts_with(|ch: char| ch.is_ascii_whitespace()) {
                return false;
            }
            (pattern, rest)
        } else {
            let end = patterns
                .find(|ch: char| ch.is_ascii_whitespace())
                .unwrap_or(patterns.len());
            let (pattern, rest) = patterns.split_at(end);
            if pattern.contains('"') {
                return false;
            }
            (pattern, rest)
        };
        if pattern.contains('\\') {
            return false;
        }
        found |= pattern.eq_ignore_ascii_case(alias);
        patterns = rest;
    }
}
