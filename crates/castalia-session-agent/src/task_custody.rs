//! Read-only task metadata on a socket owned by this native custody process.
use serde_json::Value;
use std::{
    fs::Permissions,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::{Result, now};

#[derive(Clone, Default)]
pub(crate) struct TaskCustody {
    binding: Arc<Mutex<Option<Binding>>>,
}

struct Binding {
    handle: String,
    digest: String,
    description: Value,
}

impl TaskCustody {
    pub(crate) fn listen(path: &Path) -> Result<Self> {
        let listener = UnixListener::bind(path).map_err(|_| "task_custody_socket_unavailable")?;
        std::fs::set_permissions(path, Permissions::from_mode(0o600))
            .map_err(|_| "task_custody_socket_unavailable")?;
        let custody = Self::default();
        let server = custody.clone();
        std::thread::Builder::new()
            .name("castalia-task-custody".into())
            .spawn(move || {
                for client in listener.incoming() {
                    let Ok(client) = client else { break };
                    let _ = server.describe(client);
                }
            })
            .map_err(|_| "task_custody_socket_unavailable")?;
        Ok(custody)
    }

    pub(crate) fn bind(&self, handle: String, digest: String, description: Value) -> Result<()> {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid_task_digest");
        }
        let mut binding = self
            .binding
            .lock()
            .map_err(|_| "task_custody_unavailable")?;
        if binding.is_some() {
            return Err("task_custody_already_bound");
        }
        *binding = Some(Binding {
            handle,
            digest,
            description,
        });
        Ok(())
    }

    pub(crate) fn close(&self, handle: &str) {
        if let Ok(mut binding) = self.binding.lock() {
            binding.take_if(|value| value.handle == handle);
        }
    }

    fn describe(&self, mut client: UnixStream) -> Result<()> {
        let timeout = Some(Duration::from_secs(1));
        client
            .set_read_timeout(timeout)
            .map_err(|_| "task_custody_unavailable")?;
        client
            .set_write_timeout(timeout)
            .map_err(|_| "task_custody_unavailable")?;
        let mut frame = Vec::with_capacity(65);
        BufReader::new((&client).take(65))
            .read_until(b'\n', &mut frame)
            .map_err(|_| "invalid_task_digest")?;
        let requested = frame.strip_suffix(b"\n").ok_or("invalid_task_digest")?;
        let description = {
            let binding = self
                .binding
                .lock()
                .map_err(|_| "task_custody_unavailable")?;
            let value = binding.as_ref().ok_or("task_custody_unavailable")?;
            let current = now()?;
            if value.digest.as_bytes() != requested
                || !value.description["created_at"]
                    .as_u64()
                    .is_some_and(|at| at <= current)
                || !value.description["maximum_expires_at"]
                    .as_u64()
                    .is_some_and(|at| current < at)
            {
                return Err("task_custody_unavailable");
            }
            value.description.clone()
        };
        let raw = secs_grant_contract::canonical(&description)?;
        client
            .write_all(&raw)
            .and_then(|_| client.write_all(b"\n"))
            .map_err(|_| "task_custody_unavailable")
    }
}
