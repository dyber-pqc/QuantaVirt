// ===========================================================================
// What the page keeps open in the app between commands
// File: tools/quantavirt-gui/src-tauri/src/sessions.rs
// Copyright (c) 2024 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0
// ===========================================================================

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use tauri::ipc::{InvokeBody, Request};

/// Request header that names the session raw bytes are for.
const ID_HEADER: &str = "session-id";

/// Open consoles or uploads, by the id the page has for each. Dropping a `T`
/// must end it.
pub struct Sessions<T>(Mutex<Inner<T>>);

struct Inner<T> {
    last_id: u32,
    page: u32,
    open: HashMap<u32, T>,
}

/// The page that was shown when something was asked for.
#[derive(Clone, Copy)]
pub struct Page(u32);

impl<T> Default for Sessions<T> {
    fn default() -> Self {
        Self(Mutex::new(Inner {
            last_id: 0,
            page: 0,
            open: HashMap::new(),
        }))
    }
}

impl<T> Sessions<T> {
    fn inner(&self) -> MutexGuard<'_, Inner<T>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn page(&self) -> Page {
        Page(self.inner().page)
    }

    /// Add what was asked for while `page` was shown. `None` if that page is
    /// gone by now: nobody would ever close the session.
    pub fn add(&self, page: Page, session: T) -> Option<u32> {
        let mut inner = self.inner();
        if inner.page != page.0 {
            return None;
        }
        inner.last_id += 1;
        let id = inner.last_id;
        inner.open.insert(id, session);
        Some(id)
    }

    pub fn remove(&self, id: u32) -> Option<T> {
        self.inner().open.remove(&id)
    }

    /// Something of an open session, e.g. a clone of its sender.
    pub fn with<R>(&self, id: u32, get: impl FnOnce(&T) -> R) -> Option<R> {
        self.inner().open.get(&id).map(get)
    }

    /// End every session, when the page that has them goes away.
    pub fn new_page(&self) {
        let mut inner = self.inner();
        inner.page += 1;
        inner.open.clear();
    }
}

/// The session id and the bytes of a command that the page sends raw bytes to.
pub fn raw_bytes(request: &Request<'_>) -> Result<(u32, Vec<u8>), String> {
    let id = request
        .headers()
        .get(ID_HEADER)
        .and_then(|v| v.to_str().ok()?.parse().ok())
        .ok_or("no session id")?;
    match request.body() {
        InvokeBody::Raw(data) => Ok((id, data.clone())),
        _ => Err("raw bytes expected".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_new_page_ends_the_sessions_of_the_old_one() {
        let sessions = Sessions::default();
        let (page, session) = (sessions.page(), Arc::new(()));
        let id = sessions.add(page, session.clone()).unwrap();
        assert_eq!(sessions.with(id, Arc::strong_count), Some(2));
        sessions.new_page();
        assert_eq!(Arc::strong_count(&session), 1);
        // One that was still being opened then.
        assert_eq!(sessions.add(page, session.clone()), None);
        assert!(sessions.add(sessions.page(), session) > Some(id));
    }
}
