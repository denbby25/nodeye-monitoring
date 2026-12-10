use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tokio::sync::mpsc;
use uuid::Uuid;

const BUFFER_BYTES: usize = 256 * 1024;
const RETENTION: Duration = Duration::from_secs(600);
const MAX_OPERATIONS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Output(String),
    Progress(String),
    End {
        state: String,
        message: Option<String>,
    },
}

#[derive(Default)]
pub struct OperationStreams {
    streams: Mutex<HashMap<Uuid, Entry>>,
}

#[derive(Default)]
struct Entry {
    text: String,
    progress: Option<String>,
    state: Option<String>,
    ended: bool,
    updated: Option<Instant>,
    last_sequence: u64,
    subscribers: HashMap<Uuid, mpsc::Sender<Value>>,
}

impl OperationStreams {
    pub fn watch(&self, id: Uuid, socket: Uuid, sender: mpsc::Sender<Value>) -> bool {
        let mut streams = self.streams.lock().expect("operation streams");
        prune(&mut streams);
        let now = Instant::now();
        let entry = streams.entry(id).or_default();
        entry.updated = Some(now);
        entry.subscribers.insert(socket, sender);
        let snapshot = json!({
            "type": "operation.snapshot",
            "operation": id,
            "text": entry.text,
            "progress": entry.progress,
            "state": entry.state,
            "ended": entry.ended,
        });
        let sent = entry
            .subscribers
            .get(&socket)
            .is_some_and(|sender| sender.try_send(snapshot).is_ok());
        if !sent {
            entry.subscribers.remove(&socket);
        }
        sent
    }

    pub fn close(&self, id: Uuid, socket: Uuid) {
        if let Some(entry) = self.streams.lock().expect("operation streams").get_mut(&id) {
            entry.subscribers.remove(&socket);
        }
    }

    pub fn publish(&self, id: Uuid, sequence: u64, event: Event) {
        let mut streams = self.streams.lock().expect("operation streams");
        prune(&mut streams);
        let entry = streams.entry(id).or_default();
        if sequence <= entry.last_sequence {
            return;
        }
        entry.last_sequence = sequence;
        entry.updated = Some(Instant::now());
        match event {
            Event::Output(text) => {
                append(&mut entry.text, &text);
                broadcast(
                    entry,
                    json!({"type":"operation.chunk","operation":id,"text":text}),
                );
            }
            Event::Progress(message) => {
                append(&mut entry.text, &message);
                append(&mut entry.text, "\n");
                entry.progress = Some(message.clone());
                broadcast(
                    entry,
                    json!({"type":"operation.chunk","operation":id,"text":format!("{message}\n")}),
                );
                broadcast(
                    entry,
                    json!({"type":"operation.progress","operation":id,"message":message}),
                );
            }
            Event::End { state, message } => {
                entry.state = Some(state.clone());
                entry.ended = true;
                broadcast(
                    entry,
                    json!({"type":"operation.end","operation":id,"state":state,"message":message}),
                );
                entry.subscribers.clear();
            }
        }
    }

    #[cfg(test)]
    fn snapshot_for_test(&self, id: Uuid) -> Option<String> {
        self.streams
            .lock()
            .expect("operation streams")
            .get(&id)
            .map(|entry| entry.text.clone())
    }
}

fn broadcast(entry: &mut Entry, event: Value) {
    entry
        .subscribers
        .retain(|_, sender| sender.try_send(event.clone()).is_ok());
}

fn append(text: &mut String, chunk: &str) {
    text.push_str(chunk);
    if text.len() <= BUFFER_BYTES {
        return;
    }
    let mut cut = text.len() - BUFFER_BYTES;
    while cut < text.len() && !text.is_char_boundary(cut) {
        cut += 1;
    }
    text.drain(..cut);
}

fn prune(streams: &mut HashMap<Uuid, Entry>) {
    let now = Instant::now();
    streams.retain(|_, entry| {
        !entry.ended
            || entry
                .updated
                .is_none_or(|updated| now.duration_since(updated) < RETENTION)
    });
    if streams.len() <= MAX_OPERATIONS {
        return;
    }
    let mut ended: Vec<(Uuid, Instant)> = streams
        .iter()
        .filter(|(_, entry)| entry.ended)
        .filter_map(|(id, entry)| Some((*id, entry.updated?)))
        .collect();
    ended.sort_by_key(|(_, updated)| *updated);
    for (id, _) in ended {
        if streams.len() <= MAX_OPERATIONS {
            break;
        }
        streams.remove(&id);
    }
    if streams.len() > MAX_OPERATIONS {
        let mut all: Vec<(Uuid, Instant)> = streams
            .iter()
            .filter_map(|(id, entry)| Some((*id, entry.updated?)))
            .collect();
        all.sort_by_key(|(_, updated)| *updated);
        for (id, _) in all {
            if streams.len() <= MAX_OPERATIONS {
                break;
            }
            streams.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn watch_replays_text_and_state_then_receives_chunks() {
        let streams = OperationStreams::default();
        let id = Uuid::new_v4();
        streams.publish(id, 1, Event::Output("first\n".into()));
        streams.publish(id, 2, Event::Progress("Pulling the image".into()));
        let (sender, mut receiver) = mpsc::channel(8);
        streams.watch(id, Uuid::new_v4(), sender);
        let snapshot = receiver.recv().await.expect("snapshot");
        assert_eq!(snapshot["type"], "operation.snapshot");
        assert!(
            snapshot["text"]
                .as_str()
                .unwrap()
                .contains("first\nPulling the image\n")
        );
        assert_eq!(snapshot["progress"], "Pulling the image");
        assert!(snapshot["state"].is_null());
        streams.publish(id, 3, Event::Output("second\n".into()));
        let chunk = receiver.recv().await.expect("chunk");
        assert_eq!(chunk["type"], "operation.chunk");
        assert_eq!(chunk["text"], "second\n");
    }

    #[test]
    fn publish_ignores_replayed_sequences_and_caps_text() {
        let streams = OperationStreams::default();
        let id = Uuid::new_v4();
        streams.publish(id, 5, Event::Output("kept\n".into()));
        streams.publish(id, 5, Event::Output("duplicate\n".into()));
        streams.publish(id, 99_999, Event::Output("x".repeat(300 * 1024)));
        let snapshot = streams.snapshot_for_test(id).expect("entry");
        assert!(!snapshot.contains("duplicate"));
        assert!(snapshot.len() <= 256 * 1024);
        assert!(snapshot.ends_with('x'));
    }

    #[test]
    fn watch_reports_a_full_socket() {
        let streams = OperationStreams::default();
        let id = Uuid::new_v4();
        let (sender, _receiver) = mpsc::channel(1);
        assert!(streams.watch(id, Uuid::new_v4(), sender.clone()));
        assert!(!streams.watch(id, Uuid::new_v4(), sender));
    }

    #[tokio::test]
    async fn end_marks_terminal_and_notifies_subscribers() {
        let streams = OperationStreams::default();
        let id = Uuid::new_v4();
        let (sender, mut receiver) = mpsc::channel(8);
        streams.watch(id, Uuid::new_v4(), sender);
        let _ = receiver.recv().await;
        streams.publish(
            id,
            1,
            Event::End {
                state: "succeeded".into(),
                message: None,
            },
        );
        let end = receiver.recv().await.expect("end");
        assert_eq!(end["type"], "operation.end");
        assert_eq!(end["state"], "succeeded");
        assert!(streams.snapshot_for_test(id).is_some());
    }
}
