use super::*;
use licoup::domain::client_conversation::{
    ConversationService, DirectTurn, DirectTurnExecutionContext, DispatchSessionMode,
    EventPartKind, ImageAttachment, ImageAttachmentReference, MembershipAccess,
    PersistentRuntimePorts, Principal, PrincipalKind, RuntimeBinding, SubagentDispatchClaimState,
    TurnState,
};
use licoup_conversation::continuity::{
    ASSISTANT_TURN_INVALID_ERROR, ContinuityAssistantTurnResponse, ContinuityCommitmentProposal,
    ContinuityFollowThroughKind, ContinuityInterpretationProposal, ContinuityMatterSubject,
    ContinuityReadPort, ContinuitySpeechAct, ContinuityTaskChildAdmission, ContinuityWriteEnvelope,
    TRUSTED_RESPONSE_MODE_ASSISTANT_TURN, list_all_parent_grants, settlement_applied,
};
use serde_json::{Value, json};

static FAKE_CODEX_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn runtime(cache_budget: usize) -> PersistentConversationRuntime {
    PersistentConversationRuntime::with_cache_budget(
        ConversationStore::open_in_memory().unwrap(),
        cache_budget,
    )
}

fn decode_replay_frames(writer: &Arc<StdioRpcWriter<Vec<u8>>>) -> Vec<Value> {
    String::from_utf8(writer.lock_for_test().clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect()
}

fn assert_contiguous_store_fallback_replay(frames: &[Value], high_water: u64) -> &Value {
    assert!(
        high_water > 0,
        "store-fallback from cursor 0 must have real nonterminal frames"
    );
    assert!(
        frames.len() as u64 > high_water,
        "replay must deliver the committed range then a terminal: {frames:?}"
    );
    let terminal = frames
        .last()
        .expect("replay must end with a terminal frame");
    assert!(
        terminal.get("result").is_some() ^ terminal.get("error").is_some(),
        "replay must end with exactly one terminal result or error frame: {terminal}"
    );
    let event_frames = &frames[..frames.len() - 1];
    assert_eq!(
        event_frames.len() as u64,
        high_water,
        "replay must deliver every committed cursor through high_water: {frames:?}"
    );
    let cursors: Vec<u64> = event_frames
        .iter()
        .map(|frame| {
            frame
                .pointer("/params/event/cursor")
                .and_then(Value::as_u64)
                .expect("committed replay frame must carry a cursor")
        })
        .collect();
    assert_eq!(
        cursors,
        (1..=high_water).collect::<Vec<_>>(),
        "replay cursors must be contiguous through high_water"
    );
    terminal
}

fn public_terminal_code(payload: &Value) -> Option<&str> {
    payload
        .get("code")
        .and_then(Value::as_str)
        .or_else(|| payload.pointer("/error/code").and_then(Value::as_str))
}

fn public_terminal_stage(payload: &Value) -> Option<&str> {
    payload
        .get("stage")
        .and_then(Value::as_str)
        .or_else(|| payload.pointer("/error/stage").and_then(Value::as_str))
}

struct SubagentFixture {
    conversation_id: String,
    caller_membership: String,
    target_membership: String,
    claim_id: String,
}

/// One admitted caller→target edge with the durable claim in `running`,
/// using non-driver agent ids so the callback's lane dispatch fails fast
/// instead of reaching a real provider executable.
fn subagent_fixture(store: &ConversationStore) -> SubagentFixture {
    let owner = Principal {
        id: "human:owner".into(),
        kind: PrincipalKind::Human,
        display_name: "Owner".into(),
        agent_id: None,
        created_at_unix_ms: 1,
    };
    let members = ["caller-agent", "target-agent"].map(|agent_id| {
        (
            Principal {
                id: format!("agent:{agent_id}"),
                kind: PrincipalKind::Agent,
                display_name: agent_id.into(),
                agent_id: Some(agent_id.into()),
                created_at_unix_ms: 1,
            },
            MembershipAccess::Member,
        )
    });
    let conversation = store
        .create_conversation_with_members("Subagent Callback", owner, &members)
        .unwrap();
    let membership = |agent_id: &str| {
        conversation
            .memberships
            .iter()
            .find(|membership| membership.principal.agent_id.as_deref() == Some(agent_id))
            .unwrap()
            .id
            .clone()
    };
    let caller_membership = membership("caller-agent");
    let target_membership = membership("target-agent");
    let claim = store
        .claim_subagent_dispatch(
            &conversation.id,
            &caller_membership,
            &target_membership,
            None,
        )
        .unwrap();
    store
        .update_subagent_claim_state(&claim.id, SubagentDispatchClaimState::Running)
        .unwrap();
    SubagentFixture {
        conversation_id: conversation.id,
        caller_membership,
        target_membership,
        claim_id: claim.id,
    }
}

fn callback_events(
    store: &ConversationStore,
    conversation_id: &str,
) -> Vec<licoup::domain::client_conversation::ConversationEvent> {
    store
        .page_events(conversation_id, None, 50)
        .unwrap()
        .events
        .into_iter()
        .filter(|event| {
            event.causation_id.as_deref() == Some(licoup::domain::subagents::CALLBACK_CAUSATION_ID)
        })
        .collect()
}

fn wait_for_callback_events(
    store: &ConversationStore,
    conversation_id: &str,
    expected: usize,
) -> Vec<licoup::domain::client_conversation::ConversationEvent> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let events = callback_events(store, conversation_id);
        if events.len() >= expected || Instant::now() >= deadline {
            return events;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Runs one `conversation::execute` reply on [lane] from another thread and
/// reports whether it reached the writer inside [within].
///
/// `steer` fails at its first parameter lookup, so this drives the same
/// reply path the request loop uses without needing a live turn, and the
/// deadline is what makes the assertion falsifiable: a reply that waits for
/// a saturated bulk budget fails instead of hanging the suite.
fn spawn_execute_reply(
    writer: &Arc<StdioRpcWriter<Vec<u8>>>,
    lane: StdioRpcFrameLane,
) -> std::sync::mpsc::Receiver<Result<(), String>> {
    let writer = Arc::clone(writer);
    let (finished, reached) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let dispatched = execute(
            &writer,
            lane,
            "request-steer",
            "workflow-1",
            "steer",
            json!({}),
            None,
            false,
            None,
        );
        let _ = finished.send(dispatched.map_err(|error| error.to_string()));
    });
    reached
}

fn execute_reply_finishes_within(
    writer: &Arc<StdioRpcWriter<Vec<u8>>>,
    lane: StdioRpcFrameLane,
    within: std::time::Duration,
) -> bool {
    spawn_execute_reply(writer, lane)
        .recv_timeout(within)
        .is_ok()
}

fn compile_fake_codex() -> std::path::PathBuf {
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    crate::install_test_environment_ports();
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("fake_codex_app_server.rs");
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp_dir = std::env::temp_dir().join(format!("lico-ca-c2-fake-codex-{suffix}"));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let executable = temp_dir.join(format!("fake-codex{}", std::env::consts::EXE_SUFFIX));
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let compile = Command::new(rustc)
        .arg("--edition=2024")
        .arg(&fixture)
        .arg("-o")
        .arg(&executable)
        .status()
        .expect("fake Codex fixture should compile");
    assert!(compile.success(), "fake Codex fixture failed to compile");
    executable
}

/// Wait until the runtime has persisted the `dispatch.turn.bound` frame for
/// an admitted native turn. That frame is emitted only once the official
/// lane's process-local in-flight control channel is registered, so it is
/// the first observable point at which a live steer can be accepted. The
/// runtime reports the native `turnId` earlier (as soon as the app-server
/// acknowledges `turn/start`), so polling `inspect_turn` alone leaves a
/// window in which a steer is answered `session_unavailable`.
fn wait_for_bound_native_turn(
    service: &ConversationService,
    child_conversation_id: &str,
    child_membership_id: &str,
    dispatch_id: &str,
    expected_turn_id: &str,
) {
    const NATIVE_TURN_BIND_WAIT: Duration = Duration::from_secs(20);
    let deadline = Instant::now() + NATIVE_TURN_BIND_WAIT;
    while !native_turn_is_bound(
        service,
        child_conversation_id,
        child_membership_id,
        dispatch_id,
        expected_turn_id,
    ) {
        assert!(
            Instant::now() < deadline,
            "waited {NATIVE_TURN_BIND_WAIT:?} for admitted native turn {expected_turn_id} to \
             bind its live control channel (no dispatch.turn.bound frame persisted for \
             dispatch {dispatch_id})"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn native_turn_is_bound(
    service: &ConversationService,
    child_conversation_id: &str,
    child_membership_id: &str,
    dispatch_id: &str,
    expected_turn_id: &str,
) -> bool {
    let Ok(Some(turn_event)) = service
        .store()
        .agent_turn_event_for_dispatch(child_conversation_id, dispatch_id)
    else {
        return false;
    };
    let scope = licoup::domain::client_conversation::ConversationRuntimeScope {
        dispatch_id: dispatch_id.to_owned(),
        conversation_id: child_conversation_id.to_owned(),
        membership_id: child_membership_id.to_owned(),
        event_id: turn_event.id,
    };
    service
        .store()
        .runtime_frames_after(&scope, 0, i64::MAX as u64, 512)
        .map(|frames| {
            frames.iter().any(|frame| {
                frame.get("event").and_then(Value::as_str) == Some("dispatch.turn.bound")
                    && frame.get("turnId").and_then(Value::as_str) == Some(expected_turn_id)
            })
        })
        .unwrap_or(false)
}

fn with_test_executable(params: &Value, executable: &std::path::Path) -> Value {
    let mut value = params.clone();
    if let Some(object) = value.as_object_mut() {
        let path = json!(executable.to_string_lossy());
        object.insert("executable".to_owned(), path.clone());
        object.insert("binary".to_owned(), path);
    }
    value
}

fn visible_text(store: &ConversationStore, conversation_id: &str, event_id: &str) -> String {
    store
        .event(conversation_id, event_id)
        .unwrap()
        .unwrap()
        .parts
        .iter()
        .filter(|part| part.kind == EventPartKind::Text)
        .map(|part| part.content.as_str())
        .collect()
}

fn question_proposal_json(conversation_id: &str) -> String {
    serde_json::to_string(&ContinuityInterpretationProposal {
        envelope: ContinuityWriteEnvelope {
            conversation_id: conversation_id.to_owned(),
            source_event_refs: Vec::new(),
            observed_revision: 0,
            designation_epoch: 0,
            request_id: "request:question".into(),
        },
        matter_associations: Vec::new(),
        speech_act: ContinuitySpeechAct::Question,
        commitment_proposals: Vec::new(),
        agreement_proposals: Vec::new(),
        capability_needs: Vec::new(),
        uncertainty_reasons: Vec::new(),
        requested_reads: Vec::new(),
        task_child_admission: None,
    })
    .unwrap()
}

fn assistant_envelope_json(reply: &str, proposal_json: &str) -> String {
    let proposal: ContinuityInterpretationProposal = serde_json::from_str(proposal_json).unwrap();
    serde_json::to_string(&ContinuityAssistantTurnResponse {
        reply_text: reply.to_owned(),
        interpretation_proposal: proposal,
    })
    .unwrap()
}

fn create_designated_group(service: &ConversationService, title: &str) -> (String, String, String) {
    let group = service
        .execute(json!({
            "action": "conversation.create",
            "title": title,
            "owner": {"id": "human:local", "kind": "human", "displayName": "You"},
            "members": [{
                "principal": {
                    "id": "agent:codex",
                    "kind": "agent",
                    "displayName": "Codex",
                    "agentId": "codex"
                },
                "access": "member"
            }]
        }))
        .unwrap();
    let conversation_id = group["id"].as_str().unwrap().to_owned();
    let owner = group["memberships"]
        .as_array()
        .unwrap()
        .iter()
        .find(|membership| membership["principal"]["kind"] == "human")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let agent = group["memberships"]
        .as_array()
        .unwrap()
        .iter()
        .find(|membership| membership["principal"]["kind"] == "agent")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let revision = service.store().get(&conversation_id).unwrap().revision;
    service
        .execute(json!({
            "action": "conversation.assistant.set",
            "conversationId": conversation_id,
            "ownerMembershipId": owner,
            "expectedRevision": revision,
            "membershipId": agent,
        }))
        .unwrap();
    (conversation_id, owner, agent)
}

#[allow(clippy::type_complexity)]
fn bind_fake_codex_parent_runtime(
    store: ConversationStore,
    executable: std::path::PathBuf,
    start_kinds: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) -> (
    PersistentConversationRuntime,
    ConversationService,
    std::sync::mpsc::Receiver<(String, Value, Result<Value, String>)>,
) {
    let runtime = PersistentConversationRuntime::new(store.clone());
    let (tx, rx) = std::sync::mpsc::channel::<(String, Value, Result<Value, String>)>();
    let send_runtime = runtime.clone();
    let send_executable = executable;
    let start_kinds_for_send = start_kinds;
    let service = ConversationService::from_store(store).bind_conversation_runtime(
        PersistentRuntimePorts::new(
            move |params: &Value| {
                let kind = params
                    .get("continuityKind")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                start_kinds_for_send
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(kind.clone());
                let params = with_test_executable(params, &send_executable);
                if kind == "child-work" {
                    Ok(json!({
                        "ok": true,
                        "accepted": true,
                        "turnHandle": "turn:child-stub",
                    }))
                } else {
                    send_runtime.start_admitted_background(&params, None)
                }
            },
            |_conversation_id: &str| json!([]),
            |_params: &Value| Ok(json!({ "ok": true })),
            |_params: &Value| Ok(json!({ "ok": true, "output": "" })),
            |_request: Value| Ok(json!({})),
        ),
    );
    let hooked = service.clone();
    runtime.set_settlement_hook(move |conversation_id, payload| {
        let result = hooked
            .after_runtime_settlement(conversation_id, payload)
            .map_err(|err| err.to_string());
        let _ = tx.send((conversation_id.to_owned(), payload.clone(), result.clone()));
        result.map(|_| ())
    });
    (runtime, service, rx)
}

fn typed_child_proposal_json(conversation_id: &str) -> String {
    serde_json::to_string(&ContinuityInterpretationProposal {
        envelope: ContinuityWriteEnvelope {
            conversation_id: conversation_id.to_owned(),
            source_event_refs: Vec::new(),
            observed_revision: 0,
            designation_epoch: 0,
            request_id: "request:goal:matter:notes".into(),
        },
        matter_associations: Vec::new(),
        speech_act: ContinuitySpeechAct::Delegation,
        commitment_proposals: vec![ContinuityCommitmentProposal {
            matter_id: Some("matter:notes".into()),
            subject: ContinuityMatterSubject::New,
            expected_result: "Prepare notes".into(),
            criteria: Vec::new(),
            create_goal: true,
        }],
        agreement_proposals: Vec::new(),
        capability_needs: Vec::new(),
        uncertainty_reasons: Vec::new(),
        requested_reads: Vec::new(),
        task_child_admission: Some(ContinuityTaskChildAdmission {
            goal_id: "goal:matter:notes".into(),
            parent_conversation_id: conversation_id.to_owned(),
            speech_act: ContinuitySpeechAct::Delegation,
            follow_through_kind: ContinuityFollowThroughKind::Durable,
            observed_child_conversation_id: None,
            observed_card_anchor: None,
            request_id: "request:admit:goal:matter:notes".into(),
        }),
    })
    .unwrap()
}

fn typed_child_proposal_json_with_result(conversation_id: &str, expected_result: &str) -> String {
    let mut proposal = serde_json::from_str::<ContinuityInterpretationProposal>(
        &typed_child_proposal_json(conversation_id),
    )
    .unwrap();
    if let Some(commitment) = proposal.commitment_proposals.first_mut() {
        commitment.expected_result = expected_result.to_owned();
    }
    serde_json::to_string(&proposal).unwrap()
}

#[path = "tests_runtime_replay.rs"]
mod runtime_replay;

#[path = "tests_subagent_completion.rs"]
mod subagent_completion;

#[path = "tests_turn_admission.rs"]
mod turn_admission;

#[path = "tests_child_dispatch.rs"]
mod child_dispatch;

#[path = "tests_live_control.rs"]
mod live_control;

#[path = "tests_response_privacy.rs"]
mod response_privacy;
