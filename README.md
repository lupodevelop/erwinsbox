# Erwin’s Box

End-to-end encrypted group chat for the browser and desktop. Rooms support text, files, voice, read-once messages, expiry and cover traffic. The creator approves who joins and can remove members or close the room.

## Run locally

```sh
cargo run --locked -p erwinsbox-server
```

Open `http://127.0.0.1:8080` and share the invite through a trusted channel. Compare the safety code with the people joining. The portable browser client is `web/dist/erwins-box.html`.

## Test

Use a recent Node.js version and the locked Rust dependencies:

```sh
node test/v5_vectors.mjs
node test/v5_client.mjs
cargo test --locked -p erwinsbox-proto --features testing --test v5_vectors --test v5_client
cargo build --locked -p erwinsbox-proto --features testing --example v5_session
node test/v5_session.mjs target/debug/examples/v5_session
```

The [candidate verification summary](website/src/data/verification.json) records the checks and hashes for the tested v5 beta artifacts. Its scope is the candidate identified by those hashes.

## Build

`scripts/release.sh` builds the portable browser client, relay and desktop app and prints their SHA-256 hashes. See [website/README.md](website/README.md) for the Astro site.

## Privacy limits

The relay can observe connections and timing. Removal takes effect for each sender when it adopts the updated membership. Recipients can keep a copy of content they receive, including read-once and expiring messages.
