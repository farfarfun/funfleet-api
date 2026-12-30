//! Coalesce refreshes per space. Identity changes and system jobs can affect
//! more than one space, so their default scope remains all subscribers.
use std::{collections::HashMap, sync::Mutex};
use tokio::sync::watch;

#[derive(Default)]
pub(super) struct Changes(Mutex<Registry>);

#[derive(Default)]
struct Registry {
    revision: u64,
    spaces: HashMap<String, watch::Sender<u64>>,
}

impl Changes {
    pub(super) fn subscribe(&self, space: &str) -> watch::Receiver<u64> {
        let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let revision = registry.revision;
        registry.spaces.retain(|_, tx| tx.receiver_count() > 0);
        registry
            .spaces
            .entry(space.to_owned())
            .or_insert_with(|| watch::channel(revision).0)
            .subscribe()
    }

    pub(super) fn notify(&self, space: Option<&str>) {
        let mut registry = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let next = registry.revision.wrapping_add(1);
        registry.revision = next;
        if let Some(space) = space {
            if let Some(tx) = registry.spaces.get(space) {
                tx.send_replace(next);
            }
        } else {
            registry.spaces.retain(|_, tx| tx.send(next).is_ok());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_in_the_right_space_and_keeps_global_revocations() {
        let changes = Changes::default();
        let mut a = changes.subscribe("one");
        let other_device = changes.subscribe("one");
        let mut b = changes.subscribe("two");
        changes.notify(Some("one"));
        changes.notify(Some("one"));
        assert_eq!(*a.borrow_and_update(), 2);
        assert!(other_device.has_changed().unwrap());
        assert!(!b.has_changed().unwrap());
        changes.notify(None);
        changes.notify(Some("one"));
        assert_eq!(*b.borrow_and_update(), 3);
        assert_eq!(*a.borrow_and_update(), 4);
        drop(b);
        changes.notify(None);
        assert_eq!(*changes.subscribe("two").borrow(), 5);
    }
}
