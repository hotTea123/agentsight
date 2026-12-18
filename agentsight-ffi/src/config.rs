use super::{
    AGENTSIGHT_SELECT_DIR_CREATE, AGENTSIGHT_SELECT_DIR_DELETE, AGENTSIGHT_SELECT_FILE_DELETE,
    AGENTSIGHT_SELECT_FILE_OPEN, AGENTSIGHT_SELECT_FILE_READ, AGENTSIGHT_SELECT_FILE_RENAME,
    AGENTSIGHT_SELECT_FILE_TRUNCATE, AGENTSIGHT_SELECT_FILE_WRITE, AGENTSIGHT_SELECT_PROCESS_EXEC,
    error,
    filter::{Filters, Rule},
};
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, Visitor};
use serde_json::Value;
use std::{
    ffi::{CStr, CString, c_char},
    fmt,
    sync::Arc,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

pub(crate) const CONFIG_FILE_LIMIT: usize = 64 * 1024;

#[derive(Clone)]
pub(crate) struct Config {
    pub(crate) capacity: usize,
    pub(crate) bytes: usize,
    pub(crate) procfs_root: CString,
    pub(crate) interval_ms: u32,
    pub(crate) event_mask: u64,
    pub(crate) filters: Arc<Filters>,
}

#[derive(Default)]
struct RawConfig {
    events: Option<Events>,
    queue_capacity: Option<Value>,
    max_queue_bytes: Option<Value>,
    discovery_interval_ms: Option<Value>,
    procfs_root: Option<Value>,
}

struct RawConfigVisitor;

impl<'de> Visitor<'de> for RawConfigVisitor {
    type Value = RawConfig;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON object containing only the five AgentSight configuration fields")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        const FIELDS: &[&str] = &[
            "events",
            "queue_capacity",
            "max_queue_bytes",
            "discovery_interval_ms",
            "procfs_root",
        ];
        let mut raw = RawConfig::default();
        while let Some(key) = map.next_key::<String>()? {
            let slot = match key.as_str() {
                "events" => {
                    if raw.events.is_some() {
                        return Err(M::Error::duplicate_field("events"));
                    }
                    raw.events = Some(map.next_value()?);
                    continue;
                }
                "queue_capacity" => &mut raw.queue_capacity,
                "max_queue_bytes" => &mut raw.max_queue_bytes,
                "discovery_interval_ms" => &mut raw.discovery_interval_ms,
                "procfs_root" => &mut raw.procfs_root,
                _ => return Err(M::Error::unknown_field(&key, FIELDS)),
            };
            if slot.is_some() {
                return Err(M::Error::custom(format!(
                    "duplicate JSON object key `{key}`"
                )));
            }
            *slot = Some(map.next_value()?);
        }
        Ok(raw)
    }
}

impl<'de> Deserialize<'de> for RawConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(RawConfigVisitor)
    }
}

// Read event keys directly. Deserializing the object into Value first would
// silently discard duplicate keys and potentially change the filtering policy.
#[derive(Default)]
struct Events {
    mask: u64,
    filters: Filters,
}

struct EventsVisitor;

impl<'de> Visitor<'de> for EventsVisitor {
    type Value = Events;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a non-empty `events` object mapping event names to path arrays")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Events, M::Error> {
        let mut events = Events::default();
        while let Some(name) = map.next_key::<String>()? {
            let bit = match name.as_str() {
                "AGENTSIGHT_SELECT_FILE_OPEN" => AGENTSIGHT_SELECT_FILE_OPEN,
                "AGENTSIGHT_SELECT_FILE_WRITE" => AGENTSIGHT_SELECT_FILE_WRITE,
                "AGENTSIGHT_SELECT_FILE_RENAME" => AGENTSIGHT_SELECT_FILE_RENAME,
                "AGENTSIGHT_SELECT_PROCESS_EXEC" => AGENTSIGHT_SELECT_PROCESS_EXEC,
                "AGENTSIGHT_SELECT_FILE_DELETE" => AGENTSIGHT_SELECT_FILE_DELETE,
                "AGENTSIGHT_SELECT_DIR_CREATE" => AGENTSIGHT_SELECT_DIR_CREATE,
                "AGENTSIGHT_SELECT_DIR_DELETE" => AGENTSIGHT_SELECT_DIR_DELETE,
                "AGENTSIGHT_SELECT_FILE_TRUNCATE" => AGENTSIGHT_SELECT_FILE_TRUNCATE,
                "AGENTSIGHT_SELECT_FILE_READ" => AGENTSIGHT_SELECT_FILE_READ,
                _ => return Err(M::Error::custom(format!("unknown event `{name}`"))),
            };
            if events.mask & bit != 0 {
                return Err(M::Error::custom(format!("duplicate event `{name}`")));
            }
            events.mask |= bit;
            let Value::Array(paths) = map.next_value::<Value>()? else {
                return Err(M::Error::custom(format!("events.{name} must be an array")));
            };
            let rules = &mut events.filters[bit.trailing_zeros() as usize];
            for (i, path) in paths.into_iter().enumerate() {
                let Value::String(path) = path else {
                    return Err(M::Error::custom(format!("events.{name}[{i}] must be a string")));
                };
                rules.push(Rule::parse(path).map_err(|reason| {
                    M::Error::custom(format!("events.{name}[{i}]: {reason}"))
                })?);
            }
        }
        if events.mask == 0 {
            return Err(M::Error::custom("field `events` must not be empty"));
        }
        Ok(events)
    }
}

impl<'de> Deserialize<'de> for Events {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(EventsVisitor)
    }
}

fn parse_config(bytes: &[u8]) -> Result<Config, (i32, String)> {
    let raw: RawConfig = serde_json::from_slice(bytes)
        .map_err(|e| error(libc::EINVAL, format!("invalid JSON configuration: {e}")))?;

    let events = raw.events.ok_or_else(|| {
        error(libc::EINVAL, "field `events` is required and must be a non-empty object")
    })?;

    let integer = |value: Option<Value>, field: &str| -> Result<Option<u64>, (i32, String)> {
        value
            .map(|value| {
                value.as_u64().ok_or_else(|| {
                    error(
                        libc::EINVAL,
                        format!("field `{field}` must be a non-negative integer within u64 range"),
                    )
                })
            })
            .transpose()
    };
    let capacity = integer(raw.queue_capacity, "queue_capacity")?.unwrap_or(0);
    let capacity = if capacity == 0 { 1024 } else { capacity };
    if capacity > 65536 {
        return Err(error(
            libc::EINVAL,
            "field `queue_capacity` outside supported range 0..65536 (0 selects 1024)",
        ));
    }
    let bytes = integer(raw.max_queue_bytes, "max_queue_bytes")?.unwrap_or(0);
    let bytes = if bytes == 0 { 16 * 1024 * 1024 } else { bytes };
    if !(1024..=1024 * 1024 * 1024).contains(&bytes) {
        return Err(error(
            libc::EINVAL,
            "field `max_queue_bytes` outside supported range 1024..1073741824 (0 selects 16777216)",
        ));
    }
    let interval = integer(raw.discovery_interval_ms, "discovery_interval_ms")?.unwrap_or(0);
    let interval = if interval == 0 { 1000 } else { interval };
    if !(100..=60000).contains(&interval) {
        return Err(error(
            libc::EINVAL,
            "field `discovery_interval_ms` outside supported range 100..60000 (0 selects 1000)",
        ));
    }

    let procfs_root = match raw.procfs_root {
        None => CString::new("/proc").unwrap(),
        Some(Value::String(value)) if value.is_empty() => CString::new("/proc").unwrap(),
        Some(Value::String(value)) => {
            if !value.starts_with('/') || value.len() >= 4096 {
                return Err(error(
                    libc::EINVAL,
                    "field `procfs_root` must be empty or an absolute path shorter than 4096 bytes",
                ));
            }
            CString::new(value).map_err(|_| {
                error(
                    libc::EINVAL,
                    "field `procfs_root` must not contain an embedded NUL",
                )
            })?
        }
        Some(_) => {
            return Err(error(
                libc::EINVAL,
                "field `procfs_root` must be a string; explicit null is rejected",
            ));
        }
    };

    Ok(Config {
        capacity: capacity as usize,
        bytes: bytes as usize,
        procfs_root,
        interval_ms: interval as u32,
        event_mask: events.mask,
        filters: Arc::new(events.filters),
    })
}

fn read_config(path: &CStr) -> Result<Vec<u8>, (i32, String)> {
    let description = path.to_string_lossy();
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(error(
            e.raw_os_error().unwrap_or(libc::EIO),
            format!("cannot open configuration file `{description}`: {e}"),
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(error(
            e.raw_os_error().unwrap_or(libc::EIO),
            format!("cannot stat configuration file `{description}`: {e}"),
        ));
    }
    if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(error(
            libc::EINVAL,
            format!("configuration file `{description}` is not a regular file"),
        ));
    }
    if stat.st_size < 0 || stat.st_size as u64 > CONFIG_FILE_LIMIT as u64 {
        return Err(error(
            libc::EFBIG,
            format!("configuration file `{description}` exceeds the 64 KiB limit"),
        ));
    }
    let mut bytes = Vec::with_capacity((stat.st_size as usize).min(CONFIG_FILE_LIMIT));
    let mut buffer = [0u8; 8192];
    loop {
        let remaining = CONFIG_FILE_LIMIT + 1 - bytes.len();
        let count = unsafe {
            libc::read(
                fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                remaining.min(buffer.len()),
            )
        };
        if count > 0 {
            bytes.extend_from_slice(&buffer[..count as usize]);
            if bytes.len() > CONFIG_FILE_LIMIT {
                return Err(error(
                    libc::EFBIG,
                    format!("configuration file `{description}` exceeds the 64 KiB limit"),
                ));
            }
        } else if count == 0 {
            break;
        } else {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(error(
                e.raw_os_error().unwrap_or(libc::EIO),
                format!("cannot read configuration file `{description}`: {e}"),
            ));
        }
    }
    Ok(bytes)
}

pub(crate) unsafe fn config_from_path(path: *const c_char) -> Result<Config, (i32, String)> {
    if path.is_null() {
        return Err(error(libc::EINVAL, "configuration path is NULL"));
    }
    let path = unsafe { CStr::from_ptr(path) };
    if path.is_empty() || path.to_bytes().first() != Some(&b'/') || path.to_bytes().len() >= 4096 {
        return Err(error(
            libc::EINVAL,
            "configuration path must be a non-empty absolute path shorter than 4096 bytes",
        ));
    }
    let bytes = read_config(path)?;
    parse_config(&bytes).map_err(|(code, message)| {
        (
            code,
            format!("configuration file `{}`: {message}", path.to_string_lossy()),
        )
    })
}
