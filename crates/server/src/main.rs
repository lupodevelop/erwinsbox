//! erwinsbox-server: see the crate docs in lib.rs for flags.
use erwinsbox_server::{parse_peer, router, serve, start_onion, Cfg, Peer};
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |n: &str| args.iter().position(|a| a == n).and_then(|i| args.get(i + 1).cloned());
    let addr = args.first().filter(|a| !a.starts_with("--")).cloned().unwrap_or_else(|| "127.0.0.1:8080".into());
    let peers: Vec<Peer> = args.windows(2).filter(|w| w[0] == "--bridge").map(|w| parse_peer(&w[1])).collect();
    let mut cfg = Cfg::local();
    cfg.accept = flag("--accept-bridges").map(Arc::new);
    cfg.proxy = flag("--proxy")
        .or_else(|| flag("--onion-socks").map(|p| format!("127.0.0.1:{p}")))
        .or_else(|| peers.iter().any(|p| p.host.ends_with(".onion")).then(|| "127.0.0.1:9050".into()));
    cfg.peers = Arc::new(peers);
    let app = router(cfg.clone());
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    println!(
        "erwinsbox listening on http://{addr} · bridges out: {} · accepting bridges: {}",
        cfg.peers.len(),
        if cfg.accept.is_some() { "yes" } else { "no" }
    );
    let onion = if args.iter().any(|a| a == "--onion") {
        let socks = flag("--onion-socks").map(|p| p.parse::<u16>().expect("--onion-socks PORT"));
        // A server killed with SIGKILL cannot delete its onion keys: do it for the dead ones now.
        #[cfg(unix)]
        {
            let swept = erwinsbox_server::onion_dirs::sweep_stale().len();
            if swept > 0 {
                println!("removed {swept} onion director{} left by a server that was killed", if swept == 1 { "y" } else { "ies" });
            }
        }
        let o = start_onion(&addr, socks).await;
        println!("onion: http://{}  (new for this run; reachable in about a minute)", o.2);
        println!("open it in Tor Browser, close a box, send the invite link. Ctrl-C ends everything.");
        Some(o)
    } else {
        None
    };
    serve(listener, app, async { let _ = tokio::signal::ctrl_c().await; }).await.expect("serve");
    if let Some((mut tor, dir, _)) = onion {
        let _ = tor.kill().await;
        let _ = std::fs::remove_dir_all(&dir); // onion keys gone: the address is dead for good
        println!("tor stopped, onion keys deleted");
    }
}
