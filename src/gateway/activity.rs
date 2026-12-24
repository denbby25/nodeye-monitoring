use super::*;

const STORAGE_UPGRADE_REQUIRED: Problem = Problem(
    StatusCode::CONFLICT,
    "agent_upgrade_required",
    "Update the agent to browse storage.",
);

const HISTORY_FAILED: Problem = Problem(
    StatusCode::SERVICE_UNAVAILABLE,
    "activity_history_unavailable",
    "The agent could not load its history. Try again shortly.",
);

impl Gateway {
    pub fn record_connections_revision(&self, agent: Uuid, revision: Option<i64>) {
        if let Some(revision) = revision
            && let Some(link) = self.agents.lock().expect("agent registry").get_mut(&agent)
            && link.connections_revision.is_some()
        {
            link.connections_revision = Some(revision);
        }
    }

    pub fn connections_revision(&self, agent: Uuid) -> Option<i64> {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .filter(|link| !*link.cancelled.borrow())
            .and_then(|link| link.connections_revision)
    }

    pub fn connection_history(&self, agent: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .is_some_and(|link| link.connection_history && !*link.cancelled.borrow())
    }

    pub fn connection_events(&self, agent: Uuid) -> bool {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .is_some_and(|link| link.connection_events && !*link.cancelled.borrow())
    }

    pub fn record_events_revision(&self, agent: Uuid, revision: Option<i64>) {
        if let Some(link) = self.agents.lock().expect("agent registry").get_mut(&agent)
            && link.server_events
        {
            link.server_events_revision = revision;
        }
    }

    pub fn events_revision(&self, agent: Uuid) -> Option<i64> {
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .filter(|link| !*link.cancelled.borrow())
            .and_then(|link| link.server_events_revision)
    }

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
            if matches!(query, wire::read_activity_history::Query::AgentData(_)) && !link.agent_data
            {
                return Err(AGENT_DATA_UPGRADE);
            }
            if storage && !link.storage_directory {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "agent_upgrade_required",
                    "Update the agent to browse storage.",
                ));
            }
            if let wire::read_activity_history::Query::NetworkConnections(request) = &query
                && (link.connections_revision.is_none()
                    || (request.connection_events && !link.connection_events)
                    || (request.include_history && !link.connection_history))
            {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "agent_upgrade_required",
                    "Update the agent to view network connections.",
                ));
            }
            if !link.activity_history
                || (matches!(&query, wire::read_activity_history::Query::ProcessPeaks(q) if q.statistics)
                    && !link.chart_statistics)
                || (matches!(query, wire::read_activity_history::Query::ServerEvents(_))
                    && !link.server_events)
            {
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

    /// Only bounded replies for an active, server-requested storage stream
    /// qualify for the requested-response frame budget exemption.
    pub fn requested_storage(&self, agent: Uuid, response: &wire::ActivityHistory) -> bool {
        let Ok(id) = Uuid::parse_str(&response.request_id) else {
            return false;
        };
        if !matches!(
            &response.result,
            Some(wire::activity_history::Result::StorageDirectory(page))
                if page.rows.len() <= crate::activity::STORAGE_PAGE_LIMIT as usize
        ) {
            return false;
        }
        self.agents
            .lock()
            .expect("agent registry")
            .get(&agent)
            .is_some_and(|link| {
                link.storage_request
                    .as_ref()
                    .is_some_and(|(request, sender)| *request == id && !sender.is_closed())
            })
    }

    /// Preserve the live-agent and capability checks when serving a cached directory.
    pub fn require_storage_agent(&self, agent: Uuid) -> Result<(), Problem> {
        let agents = self.agents.lock().expect("agent registry");
        let link = agents
            .get(&agent)
            .filter(|link| !*link.cancelled.borrow())
            .ok_or(Problem::OFFLINE)?;
        if !link.progressive_storage {
            return Err(STORAGE_UPGRADE_REQUIRED);
        }
        Ok(())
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
            return Err(STORAGE_UPGRADE_REQUIRED);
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
    async fn agent_data_requires_opt_in_and_works_without_docker_inventory() {
        for (supported, snapshots) in [(false, false), (true, false), (true, true)] {
            let gateway = Gateway::default();
            let agent = Uuid::new_v4();
            let (commands, mut received) = mpsc::channel(1);
            let (cancel, _cancelled) = watch::channel(false);
            let mut capabilities = vec![
                wire::Capability::ActivityHistory.into(),
                wire::Capability::DockerPrune.into(),
                wire::Capability::DockerPruneJournal.into(),
            ];
            if supported {
                capabilities.push(wire::Capability::AgentData.into());
            }
            if snapshots {
                capabilities.push(wire::Capability::AgentDataSnapshot.into());
            }
            gateway
                .register(
                    agent,
                    &wire::AgentHello {
                        capabilities,
                        ..Default::default()
                    },
                    commands,
                    cancel,
                    Arc::default(),
                )
                .unwrap();
            assert_eq!(gateway.reports_agent_data(agent), snapshots);
            let id = Uuid::new_v4();
            let clear = gateway.start_prune(
                agent,
                id,
                wire::DockerPrune {
                    request_id: id.to_string(),
                    clear_agent_data: true,
                    ..Default::default()
                },
            );
            if snapshots {
                let _receiver = clear.unwrap();
                assert!(matches!(
                    received.try_recv().unwrap().unwrap().payload,
                    Some(ServerPayload::PruneDocker(wire::DockerPrune {
                        clear_agent_data: true,
                        history_keep_days: None,
                        ..
                    }))
                ));
                continue;
            }
            assert_eq!(clear.unwrap_err().1, "agent_upgrade_required");
            let read = crate::activity::read(&gateway, agent, crate::activity::Query::AgentData);
            let id = Uuid::new_v4();
            let prune = || {
                gateway.start_prune(
                    agent,
                    id,
                    wire::DockerPrune {
                        request_id: id.to_string(),
                        history_keep_days: Some(7),
                        ..Default::default()
                    },
                )
            };
            if !supported {
                assert_eq!(read.await.unwrap_err().1, "agent_upgrade_required");
                assert_eq!(prune().unwrap_err().1, "agent_upgrade_required");
                assert!(received.try_recv().is_err());
                continue;
            }
            let (page, ()) = tokio::join!(read, async {
                let Some(ServerPayload::ReadActivityHistory(query)) =
                    received.recv().await.unwrap().unwrap().payload
                else {
                    panic!()
                };
                assert!(matches!(
                    query.query,
                    Some(wire::read_activity_history::Query::AgentData(_))
                ));
                gateway
                    .finish_activity(
                        agent,
                        wire::ActivityHistory {
                            request_id: query.request_id,
                            result: Some(wire::activity_history::Result::AgentData(
                                wire::AgentData {
                                    metrics: Some(wire::DatabaseUsage {
                                        rows: 123,
                                        used_bytes: 5_000_000_000,
                                        allocated_bytes: 6_000_000_000,
                                    }),
                                    ..Default::default()
                                },
                            )),
                        },
                    )
                    .await;
            });
            assert_eq!(
                page.unwrap()["metrics"],
                serde_json::json!({"rows":123,"used_bytes":5_000_000_000_u64})
            );
            let receiver = prune().unwrap();
            assert!(matches!(
                received.try_recv().unwrap().unwrap().payload,
                Some(ServerPayload::PruneDocker(wire::DockerPrune {
                    history_keep_days: Some(7),
                    ..
                }))
            ));
            gateway.finish_prune(
                agent,
                wire::DockerPruneResult {
                    request_id: id.to_string(),
                    history_rows_removed: Some(42),
                    ..Default::default()
                },
            );
            let result = gateway.wait_for_prune(agent, id, receiver).await.unwrap();
            assert_eq!(
                crate::docker::prune_response(result),
                serde_json::json!({"removed_rows":42,"complete":true})
            );
        }
    }

    #[tokio::test]
    async fn large_requested_storage_bursts_preserve_the_frame_budget() {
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
        let (mut pages, read) = gateway
            .open_storage(
                agent,
                wire::ReadStorageDirectory {
                    mount: "/".into(),
                    limit: 100,
                    progressive: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let Some(ServerPayload::ReadActivityHistory(request)) =
            received.recv().await.unwrap().unwrap().payload
        else {
            panic!("expected storage request");
        };
        let mut budget = crate::session::FrameBudget::default();
        for index in 0..2_000 {
            let response = wire::ActivityHistory {
                request_id: request.request_id.clone(),
                result: Some(wire::activity_history::Result::StorageDirectory(
                    wire::StoragePage {
                        rows: vec![wire::StorageEntry {
                            name: format!("folder-{index}"),
                            bytes: index,
                            directory: true,
                        }],
                        ..Default::default()
                    },
                )),
            };
            // Older progressive agents emit one measured folder per frame.
            assert!(gateway.requested_storage(agent, &response));
            budget
                .receive(gateway.requested_storage(agent, &response))
                .unwrap();
            gateway.finish_activity(agent, response).await;
            assert_eq!(pages.recv().await.unwrap().rows[0].bytes, index);
        }
        // The unrelated request ID must still be charged against the ordinary budget.
        let unsolicited = wire::ActivityHistory {
            request_id: Uuid::new_v4().to_string(),
            result: Some(wire::activity_history::Result::StorageDirectory(
                wire::StoragePage::default(),
            )),
        };
        assert!(!gateway.requested_storage(agent, &unsolicited));
        for _ in 0..300 {
            budget
                .receive(gateway.requested_storage(agent, &unsolicited))
                .unwrap();
        }
        assert_eq!(
            budget
                .receive(gateway.requested_storage(agent, &unsolicited))
                .unwrap_err()
                .code(),
            tonic::Code::ResourceExhausted,
        );
        drop(read);
        assert!(!gateway.requested_storage(
            agent,
            &wire::ActivityHistory {
                request_id: request.request_id,
                result: unsolicited.result,
            }
        ));
    }

    #[tokio::test]
    async fn streams_listing_and_measurement_before_final_reply() {
        verify_storage_stream(true).await;
        verify_storage_stream(false).await;
    }

    async fn verify_storage_stream(cached: bool) {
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
        let read = async {
            if cached {
                crate::activity::stream_storage(&gateway, agent, "/".into(), "".into(), id, sender)
                    .await
                    .map(|scan| (scan.partial, scan.snapshot))
            } else {
                crate::activity::stream_storage_uncached(
                    &gateway,
                    agent,
                    "/".into(),
                    "".into(),
                    id,
                    sender,
                )
                .await
                .map(|partial| (partial, None))
            }
        };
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
        let (partial, snapshot) = result.unwrap();
        assert!(!partial);
        assert_eq!(snapshot.is_some(), cached);
        if let Some(snapshot) = snapshot {
            let (cached_sender, mut cached_chunks) = mpsc::channel(2);
            let cached_id = Uuid::new_v4();
            snapshot.replay(cached_id, &cached_sender).await.unwrap();
            let listing = cached_chunks.recv().await.unwrap();
            let measurement = cached_chunks.recv().await.unwrap();
            assert_eq!(listing["id"], cached_id.to_string());
            assert!(listing["data"]["rows"][0]["bytes"].is_null());
            assert_eq!(measurement["data"]["rows"][0]["bytes"], 4096);
        }
        assert!(matches!(
            received.recv().await.unwrap().unwrap().payload,
            Some(ServerPayload::CancelStorageRead(_))
        ));
    }

    #[tokio::test]
    async fn connections_require_an_opted_in_agent_and_relay_only_requested_changes() {
        use serde_json::json;
        for (supported, history, events) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, true, true),
        ] {
            let gateway = Gateway::default();
            let agent = Uuid::new_v4();
            let (commands, mut received) = mpsc::channel(1);
            let (cancel, _cancelled) = watch::channel(false);
            let mut capabilities = vec![wire::Capability::ActivityHistory.into()];
            if supported {
                capabilities.push(wire::Capability::NetworkConnections.into());
            }
            if events {
                capabilities.push(wire::Capability::ConnectionEvents.into());
            }
            if history {
                capabilities.push(wire::Capability::ConnectionHistory.into());
            }
            gateway
                .register(
                    agent,
                    &wire::AgentHello {
                        capabilities,
                        ..Default::default()
                    },
                    commands,
                    cancel,
                    Arc::default(),
                )
                .unwrap();
            gateway.record_connections_revision(agent, Some(19));
            assert_eq!(gateway.connections_revision(agent), supported.then_some(19));
            assert_eq!(gateway.connection_history(agent), history);
            assert_eq!(gateway.connections_revision(Uuid::new_v4()), None);
            let query = |fields: Value| serde_json::from_value(fields).unwrap();
            for invalid in [
                json!({"kind":"network_connections","seconds":0}),
                json!({"kind":"network_connections","seconds":300,"before":12,"after":10}),
                json!({"kind":"network_connections","seconds":300,"status":"unknown"}),
            ] {
                assert_eq!(
                    crate::activity::read(&gateway, agent, query(invalid))
                        .await
                        .unwrap_err()
                        .1,
                    "invalid_connections_query"
                );
            }
            let mut fields = json!({
                    "kind":"network_connections","search":"65535","direction":"outbound",
                    "status":"established","after":10,"seconds":3600
            });
            assert_eq!(gateway.connection_events(agent), events);
            if events {
                fields["connection_events"] = json!(true);
            }
            if history {
                fields["include_history"] = json!(true);
            } else {
                let request = query(json!({
                    "kind":"network_connections","seconds":3600,"include_history":true
                }));
                assert_eq!(
                    crate::activity::read(&gateway, agent, request)
                        .await
                        .unwrap_err()
                        .1,
                    "agent_upgrade_required"
                );
                assert!(received.try_recv().is_err());
            }
            let read = crate::activity::read(&gateway, agent, query(fields));
            if !supported {
                assert_eq!(read.await.unwrap_err().1, "agent_upgrade_required");
                assert!(received.try_recv().is_err());
                continue;
            }
            let peer = async {
                let Some(ServerPayload::ReadActivityHistory(request)) =
                    received.recv().await.unwrap().unwrap().payload
                else {
                    panic!()
                };
                let Some(wire::read_activity_history::Query::NetworkConnections(q)) = request.query
                else {
                    panic!()
                };
                assert_eq!(q.after, Some(10));
                assert_eq!(q.search, "65535");
                assert_eq!(q.direction, "outbound");
                assert_eq!(q.status, "established");
                assert_eq!(q.include_history, history);
                assert_eq!(q.connection_events, events);
                gateway
                    .finish_activity(
                        agent,
                        wire::ActivityHistory {
                            request_id: request.request_id,
                            result: Some(wire::activity_history::Result::NetworkConnections(
                                wire::NetworkConnections {
                                    rows: vec![wire::NetworkConnection {
                                        id: 1,
                                        revision: 19,
                                        destination_port: 65535,
                                        direction: "outbound".into(),
                                        direction_unknown: true,
                                        history: if history {
                                            vec![wire::ConnectionObservation {
                                                status: "established".into(),
                                                observed_millis: 12,
                                            }]
                                        } else {
                                            Vec::new()
                                        },
                                        ..Default::default()
                                    }],
                                    revision: 19,
                                    removed: vec![2],
                                    collection: wire::ConnectionCollection::Active.into(),
                                    ..Default::default()
                                },
                            )),
                        },
                    )
                    .await;
            };
            let (response, ()) = tokio::join!(read, peer);
            let response = response.unwrap();
            assert_eq!(response["connections"][0]["destination_port"], 65535);
            assert_eq!(response["connections"][0]["direction"], "outbound");
            assert_eq!(response["connections"][0]["direction_unknown"], true);
            if history {
                assert_eq!(
                    response["connections"][0]["history"],
                    json!([
                        {"status":"established","observed_millis":12}
                    ])
                );
            } else {
                assert!(response["connections"][0].get("history").is_none());
            }
            assert_eq!(response["revision"], 19);
            assert_eq!(response["removed"], json!([2]));
            assert!(response["error"].is_null());
        }
    }

    #[tokio::test]
    async fn server_events_check_capability_and_relay_filtered_pages() {
        for supported in [false, true] {
            let gateway = Gateway::default();
            let agent = Uuid::new_v4();
            let (commands, mut received) = mpsc::channel(1);
            let (cancel, _cancelled) = watch::channel(false);
            let mut capabilities = vec![wire::Capability::ActivityHistory.into()];
            if supported {
                capabilities.push(wire::Capability::ServerEvents.into());
            }
            gateway
                .register(
                    agent,
                    &wire::AgentHello {
                        capabilities,
                        ..Default::default()
                    },
                    commands,
                    cancel,
                    Arc::default(),
                )
                .unwrap();
            let query=serde_json::from_value(serde_json::json!({
                "kind":"server_events","search":"ana","category":"successful_login","before":[1234,42]
            })).unwrap();
            assert_eq!(gateway.events_revision(agent), None);
            gateway.record_events_revision(agent, Some(17));
            assert_eq!(gateway.events_revision(agent), supported.then_some(17));
            assert_eq!(gateway.events_revision(Uuid::new_v4()), None);
            let read = crate::activity::read(&gateway, agent, query);
            if !supported {
                assert_eq!(read.await.unwrap_err().1, "agent_upgrade_required");
                assert!(received.try_recv().is_err());
                continue;
            }
            let peer = async {
                let frame = received.recv().await.unwrap().unwrap();
                let Some(ServerPayload::ReadActivityHistory(request)) = frame.payload else {
                    panic!()
                };
                let Some(wire::read_activity_history::Query::ServerEvents(query)) = request.query
                else {
                    panic!()
                };
                assert_eq!(query.before_id, 42);
                assert_eq!(query.category, "successful_login");
                assert_eq!(query.search, "ana");
                gateway
                    .finish_activity(
                        agent,
                        wire::ActivityHistory {
                            request_id: request.request_id,
                            result: Some(wire::activity_history::Result::ServerEvents(
                                wire::ServerEvents {
                                    rows: vec![wire::ServerEvent {
                                        id: 41,
                                        observed_at_millis: 1234,
                                        ..Default::default()
                                    }],
                                    more: true,
                                    failed_logins: 8,
                                    ..Default::default()
                                },
                            )),
                        },
                    )
                    .await;
            };
            let (result, ()) = tokio::join!(read, peer);
            let result = result.unwrap();
            assert!(result["events"][0]["ip"].is_null());
            assert_eq!(result["next"], serde_json::json!([1234, 41]));
            assert_eq!(result["review"]["failed_logins"], 8);
        }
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
