# Erwin’s Box

<p align="center">
  <img src="website/public/erwins-box.svg" alt="The Erwin’s Box illustration: a cat in an open blue and yellow box" width="320">
</p>

<p align="center"><em>The name and the cat in the logo are a nod to Erwin Schrödinger’s thought experiment. In Erwin’s Box, encryption is what keeps the conversation sealed.</em></p>

> [!NOTE]
> **Protocol v5 is in beta.** The security guarantees apply within the scope and assumptions of the verification performed. Independent verification is pending, and feedback is welcome.

End-to-end encrypted group chat for the browser and desktop. Rooms support text, files, voice, read-once messages, expiry and cover traffic. The creator approves who joins and can remove members or close the room.

[Download the v5 beta](https://github.com/lupodevelop/erwinsbox/releases/tag/v0.1.0-beta.1) · [Website](https://lupodevelop.github.io/erwinsbox/)

## Native desktop app

The Rust desktop app can host a room from your device or join an invitation. It uses embedded Tor (Arti) to publish a fresh onion address when you host and to connect to onion invitations. Text, files, voice, read-once messages and expiry are available in the native client.

To build and launch the graphical app:

```sh
cargo run --locked -p erwinsbox-app
```

Create a room in the app or paste an invite link to join. Browser participants can use the same invite. Compare the safety code before sharing sensitive content.

## Browser client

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

`scripts/release.sh` builds the portable browser client, relay and desktop app and prints their SHA-256 hashes.

## Privacy limits

The relay can observe connections and timing. Removal takes effect for each sender when it adopts the updated membership. Recipients can keep a copy of content they receive, including read-once and expiring messages.

## Support

<a href="https://ko-fi.com/lupodevelop"><img src="assets/ko-fi-fire.gif" width="88" alt="Support lupodevelop on Ko-fi"></a>

[Support the project on Ko-fi](https://ko-fi.com/lupodevelop). GIF by Sammy Doo.
