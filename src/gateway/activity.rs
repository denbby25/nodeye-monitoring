use super::*;

const HISTORY_FAILED: Problem = Problem(
    StatusCode::SERVICE_UNAVAILABLE,
    "activity_history_unavailable",
    "The agent could not load its history. Try again shortly.",
);

impl Gateway {
    pub(crate) async fn read_activity(
        &self,
        agent: Uuid,
        query: wire::read_activity_history::Query,
    ) -> Result<wire::activity_history::Result, Problem> {
        let storage = matches!(
            query,
            wire::read_activity_history::Query::StorageDirectory(_)
        );
        let id = Uuid::new_v4();
        let (sender, receiver) = oneshot::channel();
        {
            let mut agents = self.agents.lock().expect("agent registry");
            let link = agents
                .get_mut(&agent)
                .filter(|link| !*link.cancelled.borrow())
                .ok_or(Problem::OFFLINE)?;
            if storage && !link.storage_directory {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "agent_upgrade_required",
                    "Update the agent to browse storage.",
                ));
            }
            if !link.activity_history {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "agent_upgrade_required",
                    "Update the agent to view this history.",
                ));
            }
            if link.storage_request.is_some()
                || link
                    .activity_request
                    .as_ref()
                    .is_some_and(|(_, sender)| !sender.is_closed())
            {
                return Err(Problem::LIMITED);
            }
            link.commands
                .try_send(Ok(ServerFrame {
                    payload: Some(ServerPayload::ReadActivityHistory(
                        wire::ReadActivityHistory {
                            request_id: id.to_string(),
                            query: Some(query),
                        },
                    )),
                }))
                .map_err(|_| Problem::OFFLINE)?;
            link.activity_request = Some((id, sender));
        }
        let seconds = if storage {
            crate::activity::STORAGE_READ_SECONDS + 5
        } else {
            10
        };
        let failure = || {
            if storage {
                Problem(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "storage_read_failed",
                    "The agent could not load this directory. Try again shortly.",
                )
            } else {
                HISTORY_FAILED
            }
        };
        tokio::time::timeout(Duration::from_secs(seconds), receiver)
            .await
            .map_err(|_| failure())?
            .map_err(|_| Problem::OFFLINE)?
            .result
            .ok_or_else(failure)
    }

    pub async fn finish_activity(&self, agent: Uuid, response: wire::ActivityHistory) {
        let Ok(id) = Uuid::parse_str(&response.request_id) else {
            return;
        };
        let sender = {
            let mut agents = self.agents.lock().expect("agent registry");
            let Some(link) = agents.get_mut(&agent) else {
                return;
            };
            if link
                .activity_request
                .as_ref()
                .is_some_and(|pending| pending.0 == id)
                && let Some((_, sender)) = link.activity_request.take()
            {
                let _ = sender.send(response);
                return;
            }
            link.storage_request
                .as_ref()
                .filter(|pending| pending.0 == id)
                .map(|(_, sender)| sender.clone())
        };
        if let Some(sender) = sender {
            let page = match response.result {
                Some(wire::activity_history::Result::StorageDirectory(page)) => page,
                _ => wire::StoragePage {
                    error: wire::StorageReadError::ReadFailed.into(),
                    done: true,
                    ..Default::default()
                },
            };
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), sender.send(page)).await,
                Ok(Ok(()))
            ) {
                self.cancel_storage(agent, id);
            }
        }
    }

    pub(crate) fn open_storage(
        &self,
        agent: Uuid,
        request: wire::ReadStorageDirectory,
    ) -> Result<(mpsc::Receiver<wire::StoragePage>, StorageRead<'_>), Problem> {
        let id = Uuid::new_v4();
        let (sender, receiver) = mpsc::channel(16);
        let mut agents = self.agents.lock().expect("agent registry");
        let link = agents
            .get_mut(&agent)
            .filter(|link| !*link.cancelled.borrow())
            .ok_or(Problem::OFFLINE)?;
        if !link.progressive_storage {
            return Err(Problem(
                StatusCode::CONFLICT,
                "agent_upgrade_required",
                "Update the agent to browse storage.",
            ));
        }
        if link.storage_request.is_some()
            || link
                .activity_request
                .as_ref()
                .is_some_and(|(_, sender)| !sender.is_closed())
        {
            return Err(Problem::LIMITED);
        }
        link.commands
            .try_send(Ok(ServerFrame {
                payload: Some(ServerPayload::ReadActivityHistory(
                    wire::ReadActivityHistory {
                        request_id: id.to_string(),
                        query: Some(wire::read_activity_history::Query::StorageDirectory(
                            request,
                        )),
                    },
                )),
            }))
            .map_err(|_| Problem::OFFLINE)?;
        link.storage_request = Some((id, sender));
        Ok((
            receiver,
            StorageRead {
                gateway: self,
                agent,
                id,
            },
        ))
    }

    fn cancel_storage(&self, agent: Uuid, id: Uuid) {
        let mut agents = self.agents.lock().expect("agent registry");
        if let Some(link) = agents.get_mut(&agent)
            && link
                .storage_request
                .as_ref()
                .is_some_and(|(request, _)| *request == id)
        {
            link.storage_request = None;
            let _ = link.commands.try_send(Ok(ServerFrame {
                payload: Some(ServerPayload::CancelStorageRead(wire::CancelStorageRead {
                    request_id: id.to_string(),
                })),
            }));
        }
    }
}

pub(crate) struct StorageRead<'a> {
    gateway: &'a Gateway,
    agent: Uuid,
    id: Uuid,
}

impl Drop for StorageRead<'_> {
    fn drop(&mut self) {
        self.gateway.cancel_storage(self.agent, self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn older_agents_get_an_upgrade_response_without_a_history_request() {
        let gateway = Gateway::default();
        let agent = Uuid::new_v4();
        let (commands, mut received) = mpsc::channel(1);
        let (cancel, _cancelled) = watch::channel(false);
        gateway
            .register(
                agent,
                &wire::AgentHello::default(),
                commands,
                cancel,
                Arc::default(),
            )
            .unwrap();

        let problem = gateway
            .read_activity(
                agent,
                wire::read_activity_history::Query::DockerEvents(wire::ReadDockerEvents {}),
            )
            .await
            .unwrap_err();
        assert_eq!(problem.1, "agent_upgrade_required");
        assert!(matches!(
            received.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
    #[tokio::test]
    async fn streams_listing_and_measurement_before_final_reply() {
        let gateway = Gateway::default();
        let agent = Uuid::new_v4();
        let (commands, mut received) = mpsc::channel(4);
        let (cancel, _cancelled) = watch::channel(false);
        gateway
            .register(
                agent,
                &wire::AgentHello {
                    capabilities: vec![wire::Capability::ProgressiveStorage.into()],
                    ..Default::default()
                },
                commands,
                cancel,
                Arc::default(),
            )
            .unwrap();
        let (sender, mut chunks) = mpsc::channel(1);
        let id = Uuid::new_v4();
        let read =
            crate::activity::stream_storage(&gateway, agent, "/".into(), "".into(), id, sender);
        let peer = async {
            let frame = received.recv().await.unwrap().unwrap();
            let Some(ServerPayload::ReadActivityHistory(request)) = frame.payload else {
                panic!("expected storage read");
            };
            assert!(
                matches!(request.query, Some(wire::read_activity_history::Query::StorageDirectory(ref directory)) if directory.progressive)
            );
            for (listing, done, bytes) in [(true, false, 0), (false, false, 4096), (false, true, 0)]
            {
                gateway
                    .finish_activity(
                        agent,
                        wire::ActivityHistory {
                            request_id: request.request_id.clone(),
                            result: Some(wire::activity_history::Result::StorageDirectory(
                                wire::StoragePage {
                                    rows: if done {
                                        vec![]
                                    } else {
                                        vec![wire::StorageEntry {
                                            name: "small".into(),
                                            directory: true,
                                            bytes,
                                        }]
                                    },
                                    listing,
                                    done,
                                    ..Default::default()
                                },
                            )),
                        },
                    )
                    .await;
                let data = chunks.recv().await.unwrap();
                assert_eq!(data["id"], id.to_string());
                if listing {
                    assert!(data["data"]["rows"][0]["bytes"].is_null());
                } else if !done {
                    assert_eq!(data["data"]["rows"][0]["bytes"], 4096);
                }
            }
        };
        let (result, ()) = tokio::join!(read, peer);
        assert_eq!(result.unwrap()["partial"], false);
        assert!(matches!(
            received.recv().await.unwrap().unwrap().payload,
            Some(ServerPayload::CancelStorageRead(_))
        ));
    }

    #[tokio::test]
    async fn relays_a_storage_page_and_its_cursor() {
        let gateway = Gateway::default();
        let agent = Uuid::new_v4();
        let (commands, mut received) = mpsc::channel(1);
        let (cancel, _cancelled) = watch::channel(false);
        gateway
            .register(
                agent,
                &wire::AgentHello {
                    capabilities: vec![
                        wire::Capability::ActivityHistory.into(),
                        wire::Capability::StorageDirectory.into(),
                    ],
                    ..Default::default()
                },
                commands,
                cancel,
                Arc::default(),
            )
            .unwrap();

        let query = serde_json::from_value(serde_json::json!({
            "kind":"storage_directory", "mount":"/data", "directory":"backups",
            "after":{"bytes":8192,"name":"previous"}, "limit":1
        }))
        .unwrap();
        let peer = async {
            let frame = received.recv().await.unwrap().unwrap();
            let Some(ServerPayload::ReadActivityHistory(request)) = frame.payload else {
                panic!("expected an activity history request");
            };
            let Some(wire::read_activity_history::Query::StorageDirectory(directory)) =
                request.query
            else {
                panic!("expected a directory request");
            };
            assert_eq!(directory.directory, "backups");
            assert_eq!(directory.after.unwrap().name, "previous");
            gateway
                .finish_activity(
                    agent,
                    wire::ActivityHistory {
                        request_id: request.request_id,
                        result: Some(wire::activity_history::Result::StorageDirectory(
                            wire::StoragePage {
                                rows: vec![wire::StorageEntry {
                                    name: "archive".into(),
                                    bytes: 4096,
                                    directory: false,
                                }],
                                next: Some(wire::StorageCursor {
                                    bytes: 4096,
                                    name: "archive".into(),
                                }),
                                ..Default::default()
                            },
                        )),
                    },
                )
                .await;
        };
        let (result, ()) = tokio::join!(crate::activity::read(&gateway, agent, query), peer);
        let result = result.unwrap();
        assert_eq!(result["rows"][0]["bytes"], 4096);
        assert_eq!(result["next"]["name"], "archive");
    }
}
