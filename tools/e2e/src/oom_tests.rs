//! The OOM check against a fake Docker server (#1886, `fake_docker.rs`).

#![allow(clippy::assert_is_empty)]

use std::sync::{Arc, Mutex};

use crate::docker::ContainerSpec;
use crate::fake_docker::{not_found, router_json, serve, Fake, Reply, Req};
use crate::world::World;

/// What the fake router `id1` currently answers.
#[derive(Clone)]
struct State {
    events: Arc<Mutex<String>>,
    /// `false`: `exec` fails (HTTP 500).
    exec_ok: Arc<Mutex<bool>>,
    /// `false`: the container has no router label.
    labelled: bool,
    /// `false`: the list call fails.
    list_ok: bool,
    /// Whether `/containers/<name>/json` finds it by name (else only by `id1`).
    by_name: bool,
}

fn events(n: u64) -> String {
    format!("low 0\nhigh 0\nmax 81\noom {n}\noom_kill {n}\noom_group_kill 0\n")
}

impl State {
    fn new(n: u64) -> Self {
        Self {
            events: Arc::new(Mutex::new(events(n))),
            exec_ok: Arc::new(Mutex::new(true)),
            labelled: true,
            list_ok: true,
            by_name: false,
        }
    }

    fn set(&self, n: u64) {
        *self.events.lock().unwrap() = events(n);
    }

    fn handle(&self, r: &Req) -> Reply {
        let p = r.path.as_str();
        let json = |s: &str| Reply::Json(200, s.to_string());
        if p.starts_with("/containers/json") {
            if !self.list_ok {
                return Reply::Json(500, r#"{"message":"boom"}"#.into());
            }
            return json(r#"[{"Id":"id1","Labels":{"nos-e2e.router":"router-a"}}]"#);
        }
        if r.method == "GET" && p.starts_with("/containers/") && p.ends_with("/json") {
            let name = &p["/containers/".len()..p.len() - "/json".len()];
            if name != "id1" && !self.by_name {
                return not_found();
            }
            return if self.labelled {
                json(&router_json("id1", "router-a", true, false))
            } else {
                json(r#"{"Id":"id1","Config":{"Labels":{}},"State":{"Running":true}}"#)
            };
        }
        if p.ends_with("/exec") {
            return if *self.exec_ok.lock().unwrap() {
                json(r#"{"Id":"e1"}"#)
            } else {
                Reply::Json(500, r#"{"message":"exec boom"}"#.into())
            };
        }
        if p == "/exec/e1/start" {
            return Reply::Exec(self.events.lock().unwrap().clone());
        }
        if p == "/exec/e1/json" {
            return json(r#"{"ExitCode":0,"Running":false}"#);
        }
        if p == "/volumes" || p.starts_with("/volumes?") {
            return json(r#"{"Volumes":[]}"#);
        }
        if p.starts_with("/networks") {
            return json("[]");
        }
        if p == "/volumes/create" {
            return json(
                r#"{"Name":"v","Driver":"local","Mountpoint":"/x","Labels":{},"Scope":"local","Options":{}}"#,
            );
        }
        if p.starts_with("/containers/create") {
            return json(r#"{"Id":"id9","Warnings":[]}"#);
        }
        Reply::Json(204, String::new())
    }
}

fn fake(lab: u8, st: &State) -> Fake {
    let st = st.clone();
    serve(lab, move |r| st.handle(r))
}

fn pos(calls: &[String], needle: &str) -> usize {
    calls
        .iter()
        .position(|c| c.contains(needle))
        .unwrap_or_else(|| panic!("no call {needle}: {calls:?}"))
}

#[tokio::test]
async fn start_labels_the_router() {
    let st = State::new(0);
    let f = fake(0, &st);
    let spec = ContainerSpec {
        name: "router-a",
        network: "net",
        ip: "10.0.0.2",
        cmd: vec![],
        seed: None,
        memory: 1 << 30,
    };
    let r = f.dock.start(&spec).await;
    r.unwrap_or_else(|e| panic!("{e:#} {:?}", f.calls()));
    let bodies = f.bodies.lock().unwrap().clone();
    let create = bodies
        .iter()
        .find(|b| b.starts_with("/containers/create"))
        .unwrap_or_else(|| panic!("{bodies:?}"));
    assert!(
        create.contains(r#""nos-e2e.router":"router-a""#),
        "{create}"
    );
}

/// A docker call that changes the lab taints it (#1763); the OOM read does not.
#[tokio::test]
async fn lab_changes_taint_and_reads_do_not() {
    let st = State::new(0);
    let f = fake(0, &st);
    let _ = f.dock.check_oom().await;
    assert!(!f.dock.take_taint(), "an OOM read is not a taint");
    f.dock.start_host("host-a", "h", "net").await.unwrap();
    assert!(f.dock.take_taint());
    assert!(!f.dock.take_taint(), "take clears it");
    f.dock.network_connect("n", "router-a").await;
    assert!(f.dock.take_taint());
    f.dock.exec_root("router-a", &["true"]).await.unwrap();
    assert!(f.dock.take_taint());
    f.dock.set_tainted();
    assert!(f.dock.take_taint());
}

/// `NOS_E2E_CPUSET` (#1770) reaches the create body of a router, a fixture and
/// an end host; unset, none carries it.
#[tokio::test]
async fn cpuset_pins_every_container_kind() {
    for cpuset in [Some("2-3"), None] {
        let st = State::new(0);
        let mut f = fake(0, &st);
        f.dock.cpuset = cpuset.map(String::from);
        let spec = ContainerSpec {
            name: "router-a",
            network: "net",
            ip: "10.0.0.2",
            cmd: vec![],
            seed: None,
            memory: 1 << 30,
        };
        f.dock.start(&spec).await.unwrap();
        f.dock
            .start_plain(
                "router-f",
                "frr",
                "net",
                "10.0.0.9",
                &[],
                ("/etc", "x", b""),
            )
            .await
            .unwrap();
        f.dock.start_host("host-a", "h", "net").await.unwrap();
        let bodies = f.bodies.lock().unwrap().clone();
        let creates: Vec<_> = bodies
            .iter()
            .filter(|b| b.starts_with("/containers/create"))
            .collect();
        assert_eq!(creates.len(), 3, "{bodies:?}");
        for c in creates {
            assert_eq!(c.contains(r#""CpusetCpus":"2-3""#), cpuset.is_some(), "{c}");
        }
    }
}

#[tokio::test]
async fn check_reports_a_kill_and_filters_on_both_labels() {
    let st = State::new(0);
    let f = fake(0, &st);
    assert_eq!(
        f.dock.check_oom().await,
        (vec![], vec!["router-a".to_string()])
    );
    st.set(2);
    let (found, read) = f.dock.check_oom().await;
    assert_eq!(read, ["router-a"]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].starts_with("router-a: OOM kill since the last check (oom_kill 0 -> 2;"),
        "{found:?}"
    );
    let calls = f.calls();
    let list = &calls[pos(&calls, "GET /containers/json")];
    assert!(list.contains("all=true"), "{list}");
    assert!(
        list.contains("nos-e2e.router") && list.contains("nos-e2e.lab"),
        "{list}"
    );
    // Same count, no new finding.
    assert!(f.dock.check_oom().await.0.is_empty());
}

#[tokio::test]
async fn an_unlabelled_container_gets_no_exec() {
    let mut st = State::new(5);
    st.labelled = false;
    let f = fake(0, &st);
    assert_eq!(f.dock.check_oom().await, (vec![], vec![]));
    assert!(
        !f.calls().iter().any(|c| c.contains("exec")),
        "{:?}",
        f.calls()
    );
}

#[tokio::test]
async fn failed_read_and_failed_list_are_findings() {
    let st = State::new(0);
    let f = fake(0, &st);
    *st.exec_ok.lock().unwrap() = false;
    let (found, read) = f.dock.check_oom().await;
    assert!(
        found[0].starts_with("router-a: memory.events unreadable"),
        "{found:?}"
    );
    assert!(read.contains(&"router-a".to_string()));

    let mut st = State::new(0);
    st.list_ok = false;
    let f = fake(0, &st);
    let (found, read) = f.dock.check_oom().await;
    assert!(found[0].contains("listing the routers failed"), "{found:?}");
    assert!(read.is_empty());
}

#[tokio::test]
async fn removal_reads_before_it_deletes() {
    let mut st = State::new(3);
    st.by_name = true;
    let f = fake(0, &st);
    f.dock.container_remove("router-a").await;
    let calls = f.calls();
    assert!(
        pos(&calls, "/exec/e1/start") < pos(&calls, "DELETE /containers/router-a"),
        "{calls:?}"
    );
    let found = f.dock.take_oom();
    assert!(found[0].contains("oom_kill 0 -> 3"), "{found:?}");
}

#[tokio::test]
async fn restart_reads_first_and_counts_again_from_zero() {
    let mut st = State::new(2);
    st.by_name = true;
    let f = fake(0, &st);
    f.dock.restart("router-a").await.unwrap();
    let calls = f.calls();
    assert!(
        pos(&calls, "/exec/e1/start") < pos(&calls, "/containers/router-a/restart"),
        "{calls:?}"
    );
    assert_eq!(f.dock.take_oom().len(), 1);
    // The new cgroup has one kill: 1 is more than the 0 after the restart.
    st.set(1);
    let (found, _) = f.dock.check_oom().await;
    assert!(found[0].contains("oom_kill 0 -> 1"), "{found:?}");
}

#[tokio::test]
async fn teardown_does_not_prefix_the_id_again() {
    let st = State::new(0);
    let f = fake(1, &st);
    f.dock.teardown_lab().await;
    let calls = f.calls();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("DELETE /containers/id1")),
        "{calls:?}"
    );
    assert!(!calls.iter().any(|c| c.contains("l1-id1")), "{calls:?}");
}

#[tokio::test]
async fn a_new_world_drops_old_kills() {
    let st = State::new(2);
    let f = fake(0, &st);
    let w = World::with_dock(f.dock).await.unwrap();
    assert!(w.check_oom().await.is_empty());
    st.set(4);
    assert!(w.check_oom().await[0].contains("oom_kill 2 -> 4"));
}

/// `phases::run`'s future is huge: poll it on a thread with a big stack.
#[test]
fn a_failed_phase_names_the_router_first() {
    let body = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let st = State::new(0);
                let f = fake(0, &st);
                let mut w = World::with_dock(f.dock).await.unwrap();
                st.set(2);
                let e = crate::run_phase("no-such-phase", &mut w, None)
                    .await
                    .unwrap_err();
                let text = format!("{e:#}");
                assert!(
                    text.starts_with("router-a: OOM kill since the last check"),
                    "{text}"
                );
                assert!(text.contains("unknown phase 'no-such-phase'"), "{text}");
                assert_eq!(World::failing_container(&text), Some("router-a"));
            });
    };
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(body)
        .unwrap()
        .join()
        .unwrap();
}

#[tokio::test]
async fn a_kill_at_teardown_fails_the_group() {
    let st = State::new(0);
    let f = fake(0, &st);
    let mut w = World::with_dock(f.dock).await.unwrap();
    st.set(2);
    let e = crate::run_group(&mut w, "no-such-group", 10, None)
        .await
        .unwrap_err();
    assert!(e.to_string().starts_with("router-a: OOM kill"), "{e:#}");
    // Without a kill the empty group passes.
    assert!(crate::run_group(&mut w, "no-such-group", 10, None)
        .await
        .is_ok());
}
