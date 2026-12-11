//! Live view caching and per-socket log and operation subscriptions.

use std::{
    future::Future,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use serde_json::{Value, json};
use tokio::{
    sync::{Mutex as AsyncMutex, mpsc},
    time::Instant,
};
use uuid::Uuid;

use crate::{
    commands::{View, release_operation},
    gateway::{Gateway, Problem},
};

const SNAPSHOT_REUSE: Duration = Duration::from_millis(900);
const MAX_CACHED_SNAPSHOT_BYTES: usize = 512 * 1024;

/// Each workspace shares refreshes for identical views among its active sockets.
#[derive(Default)]
pub struct LiveSnapshots {
    views: Mutex<Vec<Weak<LiveView>>>,
}

impl LiveSnapshots {
    pub fn subscribe(&self, view: View, mobile: bool) -> Arc<LiveView> {
        let mut views = self.views.lock().expect("live snapshot registry");
        views.retain(|entry| entry.strong_count() != 0);
        if let Some(shared) = views
            .iter()
            .filter_map(Weak::upgrade)
            .find(|entry| entry.view == view && entry.mobile == mobile)
        {
            return shared;
        }
        let shared = Arc::new(LiveView {
            view,
            mobile,
            last: AsyncMutex::new(None),
        });
        views.push(Arc::downgrade(&shared));
        shared
    }
}

pub struct LiveView {
    pub view: View,
    pub mobile: bool,
    last: AsyncMutex<Option<(Instant, Arc<str>)>>,
}

impl LiveView {
    pub async fn refresh<E>(
        &self,
        build: impl Future<Output = Result<Value, E>>,
    ) -> Result<Arc<str>, E> {
        let mut last = self.last.lock().await;
        if let Some((at, value)) = last.as_ref()
            && at.elapsed() < SNAPSHOT_REUSE
        {
            return Ok(value.clone());
        }
        // Release an expired frame before the database read, including when it fails.
        *last = None;
        let started = Instant::now();
        let frame: Arc<str> = build.await?.to_string().into();
        if frame.len() <= MAX_CACHED_SNAPSHOT_BYTES {
            *last = Some((started, frame.clone()));
        }
        Ok(frame)
    }
}

pub struct SocketSubscriptions {
    gateway: Arc<Gateway>,
    socket: Uuid,
    events: mpsc::Sender<Value>,
    logs: Vec<LogSubscription>,
    operations: Vec<Uuid>,
}

struct LogSubscription {
    agent: Uuid,
    stream: Uuid,
    requested: Uuid,
}

impl LogSubscription {
    fn matches(&self, id: Uuid) -> bool {
        self.stream == id || self.requested == id
    }
}

impl SocketSubscriptions {
    pub fn new(gateway: Arc<Gateway>, socket: Uuid, events: mpsc::Sender<Value>) -> Self {
        Self {
            gateway,
            socket,
            events,
            logs: Vec::new(),
            operations: Vec::new(),
        }
    }

    pub async fn open_log<E: From<Problem>>(
        &mut self,
        agent: Uuid,
        container: &str,
        requested: Uuid,
        authorize: impl Future<Output = Result<(), E>>,
    ) -> Result<Value, E> {
        if self.logs.len() >= 2 || self.logs.iter().any(|log| log.matches(requested)) {
            return Err(Problem::LIMITED.into());
        }
        authorize.await?;
        // The server chooses the actual stream ID to isolate logs between sockets.
        let stream = Uuid::new_v4();
        self.gateway
            .open_logs(agent, stream, container.to_owned(), self.events.clone())?;
        self.logs.push(LogSubscription {
            agent,
            stream,
            requested,
        });
        Ok(json!({"stream":stream}))
    }

    pub fn close_log(&mut self, stream: Uuid) {
        // A client can cancel before it receives the server-assigned stream ID.
        if let Some(index) = self.logs.iter().position(|log| log.matches(stream)) {
            let log = self.logs.swap_remove(index);
            self.gateway.close_logs(log.agent, log.stream);
        }
    }

    pub async fn watch_operation<E: From<Problem>>(
        &mut self,
        id: Uuid,
        authorize: impl Future<Output = Result<(), E>>,
    ) -> Result<(), E> {
        if self.operations.contains(&id) {
            return Ok(());
        }
        if self.operations.len() >= 8 {
            return Err(Problem::LIMITED.into());
        }
        authorize.await?;
        if !self
            .gateway
            .watch_operation(id, self.socket, self.events.clone())
        {
            return Err(Problem::LIMITED.into());
        }
        self.operations.push(id);
        Ok(())
    }

    pub fn close_operation(&mut self, id: Uuid) {
        self.operations.retain(|operation| *operation != id);
        self.gateway.close_operation(id, self.socket);
    }

    pub fn receive(&mut self, event: &Value) {
        if event["type"] == "log.end"
            && let Some(id) = event["stream"]
                .as_str()
                .and_then(|id| Uuid::parse_str(id).ok())
        {
            self.logs.retain(|log| log.stream != id);
        }
        release_operation(&mut self.operations, event);
    }
}

impl Drop for SocketSubscriptions {
    fn drop(&mut self) {
        for log in &self.logs {
            self.gateway.close_logs(log.agent, log.stream);
        }
        for id in &self.operations {
            self.gateway.close_operation(*id, self.socket);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shared_snapshot_is_released_with_the_last_subscription() {
        let registry = LiveSnapshots::default();
        let first = registry.subscribe(View::Docker { agent: None }, false);
        let second = registry.subscribe(View::Docker { agent: None }, false);
        let other = registry.subscribe(View::Docker { agent: None }, true);
        assert!(Arc::ptr_eq(&first, &second));
        assert!(!Arc::ptr_eq(&first, &other));
        let frame: Arc<str> = "{}".into();
        *first.last.lock().await = Some((Instant::now(), frame.clone()));

        drop(first);
        assert_eq!(Arc::strong_count(&frame), 2);
        drop(second);
        assert_eq!(Arc::strong_count(&frame), 1);
        let replacement = registry.subscribe(View::Docker { agent: None }, false);
        assert!(replacement.last.lock().await.is_none());
        assert_eq!(registry.views.lock().unwrap().len(), 2);
    }
}
