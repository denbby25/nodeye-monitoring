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
        let id = Uuid::new_v4();
        let (sender, receiver) = oneshot::channel();
        {
            let mut agents = self.agents.lock().expect("agent registry");
            let link = agents
                .get_mut(&agent)
                .filter(|link| !*link.cancelled.borrow())
                .ok_or(Problem::OFFLINE)?;
            if matches!(query, wire::read_activity_history::Query::RefreshStorage(_))
                && !link.storage_refresh
            {
                return Err(Problem(
                    StatusCode::CONFLICT,
                    "agent_upgrade_required",
                    "Update the agent to refresh storage scans.",
                ));
            }
            if !link.activity_history
                || (matches!(query, wire::read_activity_history::Query::StorageScan(_))
                    && !link.storage_scan)
            {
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
        tokio::time::timeout(Duration::from_secs(10), receiver)
            .await
            .map_err(|_| HISTORY_FAILED)?
            .map_err(|_| Problem::OFFLINE)?
            .result
            .ok_or(HISTORY_FAILED)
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
}
