use std::{
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};

use prost::Message;
use serde::Serialize;
use tokio::sync::mpsc;
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tonic::{Status, Streaming};

use crate::protocol::{AgentFrame, ServerFrame, agent_frame::Payload};

// Each uncompressed gRPC message has a one-byte flag and a four-byte length.
const PREFIX_BYTES: u64 = 5;

#[derive(Default)]
pub struct GrpcTraffic {
    received: AtomicU64,
    sent: AtomicU64,
}

#[derive(Default, Serialize)]
pub struct GrpcTrafficTotals {
    pub received_bytes: u64,
    pub sent_bytes: u64,
}

impl GrpcTraffic {
    pub fn totals(&self) -> GrpcTrafficTotals {
        GrpcTrafficTotals {
            received_bytes: self.received.load(Relaxed),
            sent_bytes: self.sent.load(Relaxed),
        }
    }
}

pub struct AgentInbound {
    stream: Streaming<AgentFrame>,
    pub traffic: Arc<GrpcTraffic>,
}

impl AgentInbound {
    pub fn new(stream: Streaming<AgentFrame>) -> Self {
        Self {
            stream,
            traffic: Arc::default(),
        }
    }

    pub async fn receive(&mut self, seconds: u64) -> Result<Option<Payload>, Status> {
        let frame = tokio::time::timeout(Duration::from_secs(seconds), self.stream.message())
            .await
            .map_err(|_| Status::deadline_exceeded("agent stream timed out"))??;
        Ok(frame.and_then(|frame| {
            self.traffic
                .received
                .fetch_add(PREFIX_BYTES + frame.encoded_len() as u64, Relaxed);
            frame.payload
        }))
    }
}

pub struct AgentResponseStream {
    stream: ReceiverStream<Result<ServerFrame, Status>>,
    live_owner: Option<super::LiveOwner>,
    traffic: Arc<GrpcTraffic>,
}

impl AgentResponseStream {
    pub fn new(
        receiver: mpsc::Receiver<Result<ServerFrame, Status>>,
        traffic: Arc<GrpcTraffic>,
        live_owner: Option<super::LiveOwner>,
    ) -> Self {
        Self {
            stream: ReceiverStream::new(receiver),
            live_owner,
            traffic,
        }
    }
}

impl Stream for AgentResponseStream {
    type Item = Result<ServerFrame, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.live_owner.as_ref().is_some_and(|valid| !valid()) {
            return Poll::Ready(None);
        }
        let result = Pin::new(&mut self.stream).poll_next(cx);
        if let Poll::Ready(Some(Ok(frame))) = &result {
            self.traffic
                .sent
                .fetch_add(PREFIX_BYTES + frame.encoded_len() as u64, Relaxed);
        }
        result
    }
}
