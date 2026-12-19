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
            if link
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

    pub fn finish_activity(&self, agent: Uuid, response: wire::ActivityHistory) {
        let Ok(id) = Uuid::parse_str(&response.request_id) else {
            return;
        };
        let mut agents = self.agents.lock().expect("agent registry");
        if let Some(link) = agents.get_mut(&agent)
            && link
                .activity_request
                .as_ref()
                .is_some_and(|pending| pending.0 == id)
            && let Some((_, sender)) = link.activity_request.take()
        {
            let _ = sender.send(response);
        }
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
            gateway.finish_activity(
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
            );
        };
        let (result, ()) = tokio::join!(crate::activity::read(&gateway, agent, query), peer);
        let result = result.unwrap();
        assert_eq!(result["rows"][0]["bytes"], 4096);
        assert_eq!(result["next"]["name"], "archive");
    }
}
