//! Syslog intake: from the socket to the incident, over UDP, TCP and TLS;
//! registration, places where a device must not count as an agent, silence.

mod pipeline_common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pipeline_common::*;
use reqwest::StatusCode;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use uuid::Uuid;

async fn start() -> Option<TestServer> {
    TestServer::start_with(|c| {
        for bind in [&mut c.syslog.udp_bind, &mut c.syslog.tcp_bind, &mut c.syslog.tls_bind] {
            *bind = "127.0.0.1:0".into();
        }
    })
    .await
}

async fn listener(c: &Client, transport: &str) -> SocketAddr {
    wait_for(20, "the listener", || async {
        let (_, d) = c.get("/devices").await;
        d["listeners"][transport]["listening"].as_str().and_then(|a| a.parse().ok())
    })
    .await
}

async fn system(c: &Client, name: &str) -> String {
    let (s, b) = c.post("/systems", json!({ "name": name })).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_string()
}

async fn register(c: &Client, body: Value) -> String {
    let (s, b) = c.post("/devices", body).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    b["id"].as_str().unwrap().to_string()
}

async fn events(c: &Client, n: usize, query: &str) -> Vec<Value> {
    wait_for(20, "events", || async {
        let (s, b) = c.get(&format!("/events?module=device.syslog&{query}")).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        b["items"].as_array().filter(|i| i.len() >= n).cloned()
    })
    .await
}

/// A connection from another loopback address, which stands for another device.
async fn connect(from: &str, to: SocketAddr) -> TcpStream {
    let s = TcpSocket::new_v4().unwrap();
    s.bind(format!("{from}:0").parse().unwrap()).unwrap();
    s.connect(to).await.unwrap()
}

#[tokio::test]
async fn from_the_first_datagram_to_the_incident() {
    let Some(srv) = start().await else { return };
    let admin = srv.admin().await;
    let udp = listener(&admin, "udp").await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bad = "<36>Dec 22 10:00:00 gw dropbear[77]: Bad password attempt for 'root' from 203.0.113.50:41022";

    // not registered: dropped, but offered for registration
    socket.send_to(bad.as_bytes(), udp).await.unwrap();
    let u = wait_for(20, "the unknown sender", || async {
        let (_, u) = admin.get("/devices/unknown").await;
        u["items"].as_array().and_then(|i| i.first().cloned())
    })
    .await;
    assert_eq!((u["address"].clone(), u["hostname"].clone(), u["app"].clone()), (json!("127.0.0.1"), json!("gw"), json!("dropbear")));

    let sys = system(&admin, "net").await;
    let id = register(&admin, json!({ "name": "gateway", "address": u["address"], "system_id": sys })).await;
    let (_, u) = admin.get("/devices/unknown").await;
    assert_eq!((u["items"].clone(), u["dropped"].clone()), (json!([]), json!(1)));
    for _ in 0..12 {
        socket.send_to(bad.as_bytes(), udp).await.unwrap();
    }
    let ev = events(&admin, 12, "action=login_failed").await;
    assert_eq!((ev[0]["agent_id"].clone(), ev[0]["host"].clone()), (json!(id), json!("gateway")));
    assert_eq!((ev[0]["agent_kind"].clone(), ev[0]["src_ip"].clone()), (json!("device"), json!("203.0.113.50")));
    let inc = wait_for(20, "the incident", || async { incidents(&admin, "rule_id=auth-bruteforce-source").await.into_iter().next() }).await;
    assert_eq!((inc["agent_id"].clone(), inc["agent_kind"].clone()), (json!(id), json!("device")));
    let incident: Uuid = inc["id"].as_str().unwrap().parse().unwrap();
    assert!(ilios_server::intake::syslog::only_from_device(&srv.state.db, incident).await.unwrap());

    // a device is not an agent
    let (_, a) = admin.get("/agents").await;
    assert_eq!(a["total"], 0, "{a}");
    for path in [format!("/agents/{id}"), format!("/agents/{id}/config")] {
        assert_eq!(admin.get(&path).await.0, StatusCode::NOT_FOUND, "{path}");
    }
    for path in ["disable", "revoke"] {
        assert_eq!(admin.post(&format!("/agents/{id}/{path}"), json!({})).await.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(admin.delete(&format!("/agents/{id}")).await.0, StatusCode::NOT_FOUND);
    let (_, s) = admin.get(&format!("/systems/{sys}")).await;
    assert_eq!((s["agent_count"].clone(), s["online_count"].clone(), s["device_count"].clone()), (json!(0), json!(0), json!(1)));
    let (_, o) = admin.get("/dashboard/overview").await;
    assert_eq!(o["agents"]["total"], 0, "{}", o["agents"]);
    let (s, b) =
        admin.post(&format!("/incidents/{incident}/remediations"), json!({ "action_type": "disable_agent", "rationale": "x" })).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::UNPROCESSABLE_ENTITY, json!("validation_failed")), "{b}");

    // switched off, then removed
    let path = format!("/devices/{id}");
    let (s, d) = admin.patch(&path, json!({ "enabled": false })).await;
    assert_eq!((s, d["enabled"].clone(), d["received"].clone()), (StatusCode::OK, json!(false), json!(12)), "{d}");
    socket.send_to(b"<14>while off", udp).await.unwrap();
    let (s, _) = admin.patch(&path, json!({ "enabled": true })).await;
    assert_eq!(s, StatusCode::OK);
    socket.send_to(b"<14>on again", udp).await.unwrap();
    let ev = events(&admin, 1, "action=log_record").await;
    assert_eq!((ev.len(), ev[0]["message"].clone()), (1, json!("on again")));
    let (s, b) = admin.delete(&format!("/systems/{sys}")).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("system_in_use")));
    assert_eq!(admin.delete(&path).await.0, StatusCode::NO_CONTENT);
    assert_eq!(admin.get(&path).await.0, StatusCode::NOT_FOUND);
    let actions = audit_actions(&srv).await;
    for a in ["device.create", "device.update", "device.delete"] {
        assert!(actions.iter().any(|x| x == a), "{a}: {actions:?}");
    }
    srv.stop().await;
}

#[tokio::test]
async fn streams_and_networks() {
    let Some(srv) = start().await else { return };
    let admin = srv.admin().await;
    let (tcp, tls) = (listener(&admin, "tcp").await, listener(&admin, "tls").await);
    let sys = system(&admin, "net").await;
    // somebody unknown is noted and cut off
    let mut s = connect("127.0.0.9", tcp).await;
    s.write_all(b"<14>who am i\n").await.unwrap();
    wait_for(20, "the unknown sender", || async {
        let (_, u) = admin.get("/devices/unknown").await;
        (u["items"][0]["sample"] == "who am i").then_some(())
    })
    .await;

    let id = register(&admin, json!({ "name": "switches", "address": "127.0.0.0/28", "system_id": sys, "max_per_minute": 100 })).await;
    let mut s = connect("127.0.0.3", tcp).await;
    // both framings on one connection, cut at an unfortunate place
    s.write_all(b"<14>first line\n17 <14>counted\nfra").await.unwrap();
    s.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    s.write_all(b"me<11>\xff\xfe broken \x00 text\n").await.unwrap();
    s.write_all(&vec![b'z'; 100_000]).await.unwrap();
    s.write_all(b"\n<14>last").await.unwrap();
    drop(s);
    let ev = events(&admin, 5, "action=log_record").await;
    assert_eq!(ev.len(), 5);
    let with = |t: &str| ev.iter().find(|e| e["message"].as_str().unwrap().starts_with(t)).unwrap_or_else(|| panic!("{t}: {ev:?}"));
    assert_eq!(with("counted fra")["message"], "counted frame");
    assert_eq!((with("last")["host"].clone(), with("last")["agent_id"].clone()), (json!("127.0.0.3"), json!(id)));
    assert_eq!(with("\u{fffd}")["severity"], "medium");
    assert_eq!(with("zzz")["data"]["fields"]["syslog"]["truncated"], true);

    // TLS with the certificate of the server
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls::pki_types::CertificateDer::pem_slice_iter(srv.grpc_ca_pem().as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(ilios_notify::http::ring_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut s = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect("localhost".try_into().unwrap(), connect("127.0.0.4", tls).await)
        .await
        .expect("handshake");
    s.write_all(b"30 <14>1 - ap4 app - - - over tls").await.unwrap();
    s.flush().await.unwrap();
    let ev = events(&admin, 1, "q=over%20tls").await;
    let f = &ev[0]["data"]["fields"]["syslog"];
    assert_eq!((f["transport"].clone(), f["hostname"].clone(), f["sender"].clone()), (json!("tls"), json!("ap4"), json!("127.0.0.4")));

    // over the limit of the device: dropped, counted and visible
    let mut s = connect("127.0.0.3", tcp).await;
    s.write_all("<14>flood\n".repeat(1000).as_bytes()).await.unwrap();
    let d = wait_for(20, "dropped messages", || async {
        let (_, d) = admin.get(&format!("/devices/{id}")).await;
        (d["received"] == 1006).then_some(d)
    })
    .await;
    assert!(d["dropped"].as_u64().unwrap() > 850 && d["last_dropped_at"].is_string(), "{d}");
    let c = ilios_server::intake::components(&srv.state).await;
    let c = serde_json::to_value(&c).unwrap();
    assert_eq!((c[0]["id"].clone(), c[0]["state"].clone()), (json!("syslog"), json!("warning")), "{c}");
    assert!(c[0]["detail"].as_str().unwrap().contains("switches"));
    srv.stop().await;
}

/// Senders that are not registered use up only the few places they have.
#[tokio::test]
async fn a_crowd_of_strangers_does_not_lock_devices_out() {
    let Some(srv) = start().await else { return };
    let admin = srv.admin().await;
    let tcp = listener(&admin, "tcp").await;
    let sys = system(&admin, "net").await;
    register(&admin, json!({ "name": "switch", "address": "127.0.0.3", "system_id": sys })).await;
    let mut crowd = Vec::new();
    for host in 1..=40 {
        for _ in 0..16 {
            crowd.push(connect(&format!("127.0.1.{host}"), tcp).await);
        }
    }
    let mut s = connect("127.0.0.3", tcp).await;
    s.write_all(b"<14>through the crowd\n").await.unwrap();
    let ev = events(&admin, 1, "action=log_record").await;
    assert_eq!(ev[0]["message"], "through the crowd");
    drop(crowd);
    srv.stop().await;
}

#[tokio::test]
async fn validation_permissions_and_a_taken_port() {
    let taken = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap();
    let Some(srv) = TestServer::start_with(|c| c.syslog.udp_bind = port.to_string()).await else { return };
    let admin = srv.admin().await;
    let sys = system(&admin, "net").await;
    let body = |address: &str| json!({ "name": "x", "address": address, "system_id": sys });
    for bad in ["router.lan", "0.0.0.0/0", "10.0.0.0/8", "0.0.0.0", "224.0.0.1", "2001:db8::/32", ""] {
        let (s, b) = admin.post("/devices", body(bad)).await;
        assert_eq!((s, b["error"]["code"].clone()), (StatusCode::UNPROCESSABLE_ENTITY, json!("validation_failed")), "{bad}: {b}");
    }
    let mut wrong = body("192.0.2.1");
    wrong["silence_minutes"] = json!(1);
    assert_eq!(admin.post("/devices", wrong).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    let id = register(&admin, body("192.0.2.1")).await;
    let (s, b) = admin.post("/devices", body("::ffff:192.0.2.1")).await;
    assert_eq!((s, b["error"]["code"].clone()), (StatusCode::CONFLICT, json!("address_in_use")), "{b}");

    let viewer = srv.user(&admin, "vera", "viewer").await;
    assert_eq!(viewer.get("/devices").await.0, StatusCode::OK);
    assert_eq!(viewer.get("/devices/unknown").await.0, StatusCode::FORBIDDEN);
    assert_eq!(viewer.post("/devices", body("192.0.2.2")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(viewer.delete(&format!("/devices/{id}")).await.0, StatusCode::FORBIDDEN);

    // the server runs, says what is wrong, and listens once the port is free
    let state = |want: &'static str| {
        let state = srv.state.clone();
        wait_for(30, want, move || {
            let state = state.clone();
            async move {
                let c = serde_json::to_value(ilios_server::intake::components(&state).await).unwrap();
                (c[0]["state"] == want).then_some(c)
            }
        })
    };
    let c = state("failed").await;
    assert!(c[0]["detail"].as_str().unwrap().contains(&port.to_string()), "{c}");
    drop(taken);
    state("ok").await;
    srv.stop().await;
}

#[tokio::test]
async fn silence_is_reported_only_when_asked_for() {
    let Some(srv) = TestServer::start().await else { return };
    let admin = srv.admin().await;
    // without [syslog] nothing listens, and the status does not mention it
    assert!(ilios_server::intake::components(&srv.state).await.is_empty());
    let sys = system(&admin, "net").await;
    let quiet = register(&admin, json!({ "name": "quiet", "address": "192.0.2.1", "system_id": sys })).await;
    let watched = register(&admin, json!({ "name": "watched", "address": "192.0.2.2", "system_id": sys, "silence_minutes": 10 })).await;
    let new = register(&admin, json!({ "name": "new", "address": "192.0.2.3", "system_id": sys, "silence_minutes": 10 })).await;
    let db = &srv.state.db;
    let seen = |minutes: i32| async move {
        sqlx::query("UPDATE agents SET last_seen_at = now() - make_interval(mins => $1) WHERE kind = 'device' AND name <> 'new'")
            .bind(minutes)
            .execute(db)
            .await
            .unwrap()
    };
    // the outbox is emptied as soon as something is in it
    for sql in [
        "CREATE TABLE seen (n bigserial, trigger text, subject uuid)",
        "CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS
            $$BEGIN INSERT INTO seen (trigger, subject) VALUES (NEW.trigger, NEW.subject_id); RETURN NEW; END$$",
        "CREATE TRIGGER note AFTER INSERT ON notification_outbox FOR EACH ROW EXECUTE FUNCTION note()",
    ] {
        sqlx::query(sql).execute(db).await.unwrap();
    }
    let reported = || async {
        sqlx::query_as::<_, (String, Uuid)>("SELECT trigger, subject FROM seen WHERE subject IS NOT NULL ORDER BY n")
            .fetch_all(db)
            .await
            .unwrap()
    };
    let check = |minutes: i64| {
        let since = chrono::Utc::now() - chrono::Duration::minutes(minutes);
        ilios_server::intake::syslog::check_silence(&srv.state, since)
    };
    seen(30).await;
    check(5).await.unwrap();
    assert!(reported().await.is_empty(), "the server itself has not listened long enough");
    check(60).await.unwrap();
    check(60).await.unwrap();
    let watched_id: Uuid = watched.parse().unwrap();
    assert_eq!(reported().await, [("agent_offline".to_string(), watched_id)]);
    let (_, d) = admin.get("/devices").await;
    let silent = |id: &str| d["items"].as_array().unwrap().iter().find(|i| i["id"] == *id).unwrap()["silent"].clone();
    assert_eq!((silent(&quiet), silent(&watched), silent(&new)), (Value::Null, json!(true), Value::Null));
    // the text speaks of a device
    let ctx =
        ilios_server::notify_service::agent_context(&srv.state, watched_id, ilios_notify::Trigger::AgentOffline).await.unwrap().unwrap();
    assert_eq!(ctx.notification.title, "Device watched is silent");
    // and the check of the agents leaves devices alone
    tokio::time::sleep(Duration::from_secs(6)).await;
    seen(0).await;
    sqlx::query("UPDATE agents SET last_seen_at = now() + interval '1 second' WHERE name = 'watched'").execute(db).await.unwrap();
    check(60).await.unwrap();
    assert_eq!(reported().await.last(), Some(&("agent_online".to_string(), watched_id)));
    assert_eq!(reported().await.len(), 2);
    // silent again soon after: reported when it lasts, not each time
    seen(30).await;
    check(60).await.unwrap();
    assert_eq!(reported().await.len(), 2);
    sqlx::query("UPDATE agents SET offline_reported_at = now() - interval '16 minutes'").execute(db).await.unwrap();
    check(60).await.unwrap();
    assert_eq!(reported().await.last(), Some(&("agent_offline".to_string(), watched_id)));
    assert_eq!(reported().await.len(), 3);
    srv.stop().await;
}
