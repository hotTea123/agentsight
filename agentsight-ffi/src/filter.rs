//! Match the original syscall spelling. Do not resolve paths in the collector's namespace.
use super::{AGENTSIGHT_EVENT_FILE_READ, AGENTSIGHT_EVENT_FILE_RENAME, AGENTSIGHT_EVENT_PROCESS_EXEC};
use serde_json::Value;

pub(super) type Filters = [Vec<Rule>; AGENTSIGHT_EVENT_FILE_READ as usize];

pub(super) enum Rule {
    Exact(String),
    Directory(String),
    Glob(Vec<String>),
}

impl Rule {
    pub(super) fn parse(path: String) -> Result<Self, &'static str> {
        if path.is_empty() || path.contains('\0') {
            return Err("expected a non-empty path without NUL");
        }
        if !path.contains('*') {
            return Ok(if path.ends_with('/') {
                Self::Directory(path)
            } else {
                Self::Exact(path)
            });
        }
        let mut parts = Vec::new();
        for part in path.strip_suffix('/').unwrap_or(&path).split('/') {
            if part.contains("**") && part != "**" {
                return Err("** must be a complete path component");
            }
            parts.push(part.to_owned());
        }
        if path.ends_with('/') {
            parts.push("**".to_owned());
        }
        Ok(Self::Glob(parts))
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(name) => path == name,
            Self::Directory(dir) => path.starts_with(dir) || Some(path) == dir.strip_suffix('/'),
            Self::Glob(parts) => glob_matches(parts, path),
        }
    }
}

// Each '*' consumes only the gap between literals in one component.
fn component_matches(pattern: &str, text: &str) -> bool {
    let Some((head, tail)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let Some(mut rest) = text.strip_prefix(head) else {
        return false;
    };
    let mut pieces = tail.split('*');
    let suffix = pieces.next_back().unwrap_or_default();
    let Some(middle) = rest.strip_suffix(suffix) else {
        return false;
    };
    rest = middle;
    for piece in pieces {
        let Some((_, remaining)) = rest.split_once(piece) else {
            return false;
        };
        rest = remaining;
    }
    true
}

// Retry only the most recent '**'. No recursion, even for a long config rule.
fn glob_matches(mut pattern: &[String], path: &str) -> bool {
    let mut parts = path.split('/');
    let mut retry = None;
    loop {
        if let [star, tail @ ..] = pattern {
            if star == "**" {
                pattern = tail;
                retry = Some((tail, parts.clone()));
                continue;
            }
        }
        match (pattern, parts.next()) {
            ([], None) => return true,
            // A root separator or doubled slash is not a directory for '*'.
            ([head, tail @ ..], Some(part))
                if (!part.is_empty() || head.is_empty()) && component_matches(head, part) =>
            {
                pattern = tail;
            }
            _ => {
                let Some((tail, saved)) = &mut retry else {
                    return false;
                };
                if saved.next().is_none() {
                    return false;
                }
                parts = saved.clone();
                pattern = tail;
            }
        }
    }
}

pub(super) fn excluded(filters: &Filters, event_type: u32, record: &Value) -> bool {
    let rules = &filters[(event_type - 1) as usize];
    if rules.is_empty() {
        return false;
    }
    let matches = |field: &str, truncated: &str| {
        if record.get(truncated).is_some_and(|flag| flag != false) {
            return false;
        }
        record[field].as_str().is_some_and(|path| {
            !path.is_empty() && !path.contains('\0') && rules.iter().any(|rule| rule.matches(path))
        })
    };
    match event_type {
        AGENTSIGHT_EVENT_FILE_RENAME => {
            matches("source_path", "source_path_truncated")
                && matches("destination_path", "destination_path_truncated")
        }
        AGENTSIGHT_EVENT_PROCESS_EXEC => matches("filename", "filename_truncated"),
        _ => matches("filepath", "filepath_truncated"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_paths_and_wildcard_boundaries() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            ("/etc/localtime", &["/etc/localtime"], &["/etc/localtime2", "/etc/LOCALTIME"]),
            ("/data/cache/", &["/data/cache", "/data/cache/", "/data/cache/a/b"],
                &["/data/cache2", "cache/a", "./cache/a"]),
            ("/", &["/", "/data/log"], &["data/log"]),
            ("*.pyc", &["a.pyc", ".pyc"], &["/a.pyc", "dir/a.pyc", "a.pyc.old"]),
            ("/data/*.log", &["/data/a.log"], &["/data/a/b.log", "/data/.log.tmp"]),
            ("/data/**/*.log", &["/data/a.log", "/data/a/b/c.log"], &["data/a.log", "/datax/a.log"]),
            ("**/*.pyc", &["a.pyc", "/a.pyc", "./a/b.pyc", "/目录/一.pyc"], &["a.py"]),
            ("**/__pycache__/**", &["__pycache__/x", "/lib/__pycache__/x/y"], &["/lib/other__pycache__/x"]),
            ("/data/*/cache/", &["/data/a/cache", "/data/b/cache/item"],
                &["/data/a/cachex", "/data/a/b/cache", "/data//cache"]),
            ("**/*/secret", &["dir/secret", "/dir/secret"], &["secret", "/secret"]),
            ("**/a/**/b", &["a/b", "x/a/b", "/x/a/x/a/b", "/a/b/c/b"], &["a/b/c", "a/bb"]),
            ("a*b*c*d", &["abcd", "a_b_c_d"], &["acbd", "a/bcd"]),
            ("abc*bc", &["abcbc"], &["abc"]),
            ("**", &["abc", "/a/b/c", "./a"], &[]),
        ];
        for &(rule, hits, misses) in cases {
            let parsed = Rule::parse(rule.to_owned()).unwrap();
            for path in hits {
                assert!(parsed.matches(path), "{rule} missed {path}");
            }
            for path in misses {
                assert!(!parsed.matches(path), "{rule} matched {path}");
            }
        }
    }
}
