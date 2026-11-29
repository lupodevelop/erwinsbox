//! The Rust client's v5 member on an in-memory relay, as test/v5_client.mjs does for the browser's: a creator opens a room from a fresh link, a
//! joiner enters with the link and the keyword, the creator lets it in, both read each other, and the creator's Close ends the joiner. The
//! derivation of W15 is checked against the values the JS codec gives for the same inputs.
use erwinsbox_proto::v5::{self, hex, Invite};
use erwinsbox_proto::v5_client::{Client, Ev};

/// Hands every frame to the other client, in order, answers included; returns the events of each side.
fn pump(from: &mut Client, to: &mut Client, frames: Vec<Vec<u8>>, ev_from: &mut Vec<Ev>, ev_to: &mut Vec<Ev>) {
    for f in frames {
        assert_eq!(f.len(), v5::FRAME);
        let (out, ev) = to.handle(&f);
        ev_to.extend(ev);
        if !out.is_empty() {
            pump(to, from, out, ev_to, ev_from);
        }
    }
}

#[test]
fn derivation_matches_js() {
    let (s, i, a) = ([1u8; 32], [2u8; 8], [3u8; 32]);
    let f = v5::invite_fragment(&Invite { secret: s.to_vec(), incarnation: i.to_vec(), authority: a.to_vec(), keyword: true });
    assert_eq!(f.len(), 98);
    assert!(v5::parse_invite(&f).is_some_and(|p| p.keyword && p.secret == s && p.authority == a));
    let (id, _) = v5::derive_room(&s, &i, "");
    assert_eq!(hex(&id), "27acbc3ec66f989410363298d3d2c7f0731760a8c1a15c0442428248772ebc59");
    let (_, key) = v5::derive_room(&s, &i, " wolf ");
    assert_eq!(&hex(&key)[..16], "c98afb6e59ca88de");
    assert_eq!(&hex(&v5::rules_hash(true))[..16], "6d95fef579c4a246");
    assert_eq!(&hex(&v5::sas(&id, &[a.to_vec(), s.to_vec()]))[..16], "fe2fc9c67d31df7f");
    let mut bad = v5::parse_invite(&f).unwrap();
    bad.keyword = false;
    let other = v5::invite_fragment(&bad).replace('A', "B");
    assert!(v5::parse_invite(&format!("{other}x")).is_none(), "a fragment of another length is refused");
}

#[test]
fn create_join_talk_close() {
    let (mut c, fragment) = Client::create("wolf").unwrap();
    let invite = v5::parse_invite(&fragment).unwrap();
    assert!(invite.keyword);
    let mut j = Client::join(&invite, " wolf ").unwrap();
    assert_eq!(j.route(), c.route());
    assert_ne!(Client::join(&invite, "other").unwrap().route(), c.route());
    let (mut ec, mut ej) = (vec![], vec![]);
    let hello = j.hello().unwrap();
    pump(&mut j, &mut c, vec![hello], &mut ej, &mut ec);
    let Some(Ev::Knock { id, fp }) = ec.iter().find(|e| matches!(e, Ev::Knock { .. })).cloned() else { panic!("no knock: {ec:?}") };
    assert_eq!(fp, j.fingerprint());
    let (out, ev) = c.admit(&id);
    ec.extend(ev);
    assert_eq!(out.len(), 5, "approval, view, the join request, announcement and Keys");
    pump(&mut c, &mut j, out, &mut ec, &mut ej);
    assert!(ej.contains(&Ev::Admitted));
    assert_eq!((c.safety_emoji(), c.safety_code()), (j.safety_emoji(), j.safety_code()));
    let m = c.send("hello from the creator").unwrap();
    pump(&mut c, &mut j, m, &mut ec, &mut ej);
    assert!(ej.iter().any(|e| matches!(e, Ev::Msg { fp, text, ttl: 0, once: false, .. } if *fp == c.fingerprint() && text == "hello from the creator")));
    let m = j.send("hello back").unwrap();
    pump(&mut j, &mut c, m, &mut ej, &mut ec);
    assert!(ec.iter().any(|e| matches!(e, Ev::Msg { fp, text, .. } if *fp == j.fingerprint() && text == "hello back")));
    let under_room_key = c.seal_as_room_class_for_test("under the room key");
    assert!(!j.handle(&under_room_key).1.iter().any(|e| matches!(e, Ev::Msg { .. })), "a record sealed under room_key is dropped");
    let (mut other, _) = Client::create("").unwrap();
    let f = other.send("elsewhere").unwrap();
    let (out, ev) = j.handle(&f[0]);
    assert!(out.is_empty() && ev.iter().all(|e| matches!(e, Ev::Trace(_))), "a frame of another room is dropped");
    let bye = c.close().unwrap().to_vec();
    assert_eq!(bye.len(), v5::FRAME);
    let ev: Vec<Ev> = j.handle(&bye).1.into_iter().filter(|e| !matches!(e, Ev::Trace(_))).collect();
    assert_eq!(ev, vec![Ev::End("closed")]);
}

/// A relay that forwards every frame to every other client in order of sending; frames to a held client are kept aside.
struct Relay {
    clients: Vec<Client>,
    ev: Vec<Vec<Ev>>,
    held: Vec<Vec<Vec<u8>>>,
    hold: Vec<bool>,
}

impl Relay {
    fn add(&mut self, c: Client) -> usize {
        self.clients.push(c);
        self.ev.push(vec![]);
        self.held.push(vec![]);
        self.hold.push(false);
        self.clients.len() - 1
    }

    fn run(&mut self, from: usize, frames: Vec<Vec<u8>>) {
        let mut q: std::collections::VecDeque<(usize, Vec<u8>)> = frames.into_iter().map(|f| (from, f)).collect();
        while let Some((src, f)) = q.pop_front() {
            for i in (0..self.clients.len()).filter(|i| *i != src) {
                if self.hold[i] {
                    self.held[i].push(f.clone());
                    continue;
                }
                let (out, ev) = self.clients[i].handle(&f);
                self.ev[i].extend(ev);
                q.extend(out.into_iter().map(|o| (i, o)));
            }
        }
    }

    fn reads(&self, i: usize, text: &str) -> bool {
        self.ev[i].iter().any(|e| matches!(e, Ev::Msg { text: t, .. } if t == text))
    }

    fn say(&mut self, i: usize, text: &str) {
        let f = self.clients[i].send(text).unwrap();
        self.run(i, f);
    }
}

/// Three members through a relay that forwards the newcomer's join request to the member before the view that admits it: after the admission all
/// three read each other with no frame delivered twice. The creator then removes one: the other two go on, a record of the earlier view that
/// reaches the creator after the rotation is dropped, the records of the new generation do not open for the removed one, and the new view ends it.
#[test]
fn three_members_and_a_removal() {
    let (c, fragment) = Client::create("").unwrap();
    let mut r = Relay { clients: vec![], ev: vec![], held: vec![], hold: vec![] };
    let cr = r.add(c);
    let enter = |r: &mut Relay| {
        let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
        let hello = j.hello().unwrap();
        let i = r.add(j);
        r.run(i, vec![hello]);
        let Some(Ev::Knock { id, .. }) = r.ev[cr].iter().rev().find(|e| matches!(e, Ev::Knock { .. })).cloned() else { panic!("no knock") };
        let (out, ev) = r.clients[cr].admit(&id);
        r.ev[cr].extend(ev);
        r.run(cr, out);
        i
    };
    let a = enter(&mut r);
    let b = enter(&mut r);
    assert_eq!(r.ev[a].iter().filter(|e| matches!(e, Ev::Join { .. })).count(), 2);
    assert!(r.ev[b].contains(&Ev::Admitted));
    for (i, t) in [(cr, "c to all"), (a, "a to all"), (b, "b to all")] {
        r.say(i, t);
    }
    for (i, t) in [(a, "c to all"), (b, "c to all"), (cr, "a to all"), (b, "a to all"), (cr, "b to all"), (a, "b to all")] {
        assert!(r.reads(i, t), "{i} reads {t}");
    }
    assert_eq!(r.clients[a].safety_code(), r.clients[b].safety_code());
    assert_eq!(r.clients[b].safety_code(), r.clients[cr].safety_code());

    let late = r.clients[a].send("a before the removal").unwrap();
    r.hold[b] = true;
    let fb = r.clients[b].fingerprint();
    let id = r.clients[cr].member_id(&fb).unwrap();
    let (out, ev) = r.clients[cr].remove(&id);
    assert_eq!(out.len(), 2, "the new view and the Keys for a");
    assert!(ev.contains(&Ev::Leave { fp: fb.clone() }));
    r.run(cr, out);
    assert!(r.ev[a].contains(&Ev::Leave { fp: fb.clone() }));
    r.run(a, late);
    assert!(!r.reads(cr, "a before the removal"), "a record of the earlier view that reaches the creator after the rotation is dropped");
    r.say(cr, "c after the removal");
    r.say(a, "a after the removal");
    assert!(r.reads(a, "c after the removal") && r.reads(cr, "a after the removal"));
    let held = std::mem::take(&mut r.held[b]);
    for f in &held[held.len() - 2..] {
        let (out, ev) = r.clients[b].handle(f);
        assert!(out.is_empty() && ev.iter().all(|e| matches!(e, Ev::Trace(_))), "a record of the new generation does not open for b");
    }
    assert!(r.clients[b].handle(&held[0]).1.contains(&Ev::End("removed")));
}

/// A joiner that writes as soon as it is admitted, before the creator's announcement reaches it: the record waits, and goes out after the Keys the
/// joiner seals to the creator on that announcement, so the creator reads it.
#[test]
fn a_record_before_the_keys_of_every_member_waits() {
    let (mut c, fragment) = Client::create("").unwrap();
    let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    let hello = j.hello().unwrap();
    let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
    let adm = c.admit(&id).0;
    for f in &adm[..2] {
        j.handle(f);
    }
    assert!(j.send("right after the admission").unwrap().is_empty(), "the record waits");
    let (mut after, mut why) = (vec![], vec![]);
    for f in &adm[2..] {
        let (o, e) = j.handle(f);
        after.extend(o);
        why.extend(e);
    }
    assert!(why.iter().any(|e| matches!(e, Ev::Diag { what: "held ready", .. })), "the release reports that the keys were ready");
    why.extend(j.tick().1);
    let traced: Vec<String> = why.iter().filter_map(|e| if let Ev::Trace(t) = e { Some(t.rsplit_once(" t=").map_or(t.clone(), |x| x.0.to_string())) } else { None }).collect();
    for want in ["held texts=1", "out rec g=1 n=0", "in type=2 accept"] {
        assert!(traced.iter().any(|t| t == want), "trace {want} in {traced:?}");
    }
    assert_eq!(after.len(), 2, "the Keys for the creator, then the waiting record");
    let ev: Vec<Ev> = after.iter().flat_map(|f| c.handle(f).1).collect();
    assert!(ev.iter().any(|e| matches!(e, Ev::Msg { fp, text, .. } if *fp == j.fingerprint() && text == "right after the admission")));

    // A member whose keys never arrive: after 15 s of the monotonic clock the waiting text goes out anyway.
    let mut j2 = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    let hello = j2.hello().unwrap();
    let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
    for f in &c.admit(&id).0[..2] {
        j2.handle(f);
    }
    assert!(j2.send("nobody holds my keys").unwrap().is_empty() && j2.tick().0.is_empty(), "the text waits while a key is missing");
    j2.advance_for_test(14);
    assert!(j2.tick().0.is_empty());
    j2.advance_for_test(2);
    let (out, ev) = j2.tick();
    assert_eq!(out.len(), 1, "after 15 s the waiting text goes out without the missing keys");
    assert!(ev.iter().any(|e| matches!(e, Ev::Diag { what: "held timeout", .. })), "the release reports the timeout");
}

/// Both newcomers knock before any approval, through the same relay: A is still pending when B's join request reaches it. The creator lets A in,
/// then B; B's admission forwards B's request after the view, and A and B read each other.
#[test]
fn crossed_knocks() {
    let (c, fragment) = Client::create("").unwrap();
    let mut r = Relay { clients: vec![], ev: vec![], held: vec![], hold: vec![] };
    let cr = r.add(c);
    let joiner = || Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    let (a, b) = (r.add(joiner()), r.add(joiner()));
    for i in [a, b] {
        let hello = r.clients[i].hello().unwrap();
        r.run(i, vec![hello]);
    }
    for i in [a, b] {
        let fp = r.clients[i].fingerprint();
        let Some(Ev::Knock { id, .. }) = r.ev[cr].iter().find(|e| matches!(e, Ev::Knock { fp: f, .. } if *f == fp)).cloned() else { panic!("no knock") };
        let (out, _) = r.clients[cr].admit(&id);
        r.run(cr, out);
    }
    r.say(a, "a to b, crossed");
    r.say(b, "b to a, crossed");
    assert!(r.reads(b, "a to b, crossed") && r.reads(a, "b to a, crossed"));
    assert!(r.reads(cr, "a to b, crossed") && r.reads(cr, "b to a, crossed"));
}

/// An expiry is traced with both readings of the local clock, the readings at the send of the last accepted lease request, and the deadline
/// applied: enough to tell a deadline reached on the monotonic clock from a gap seen only by the wall clock.
#[test]
fn the_expiry_is_traced_with_its_clocks() {
    let (mut c, fragment) = Client::create("").unwrap();
    let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    let hello = j.hello().unwrap();
    let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
    for f in &c.admit(&id).0 {
        j.handle(f);
    }
    j.advance_for_test(3600);
    let (_, ev) = j.tick();
    assert!(ev.contains(&Ev::End("expired")), "the joiner ends at its deadline");
    let line = ev.iter().find_map(|e| if let Ev::Trace(t) = e { t.strip_prefix("expired ").map(str::to_string) } else { None }).expect("an expiry trace");
    let field = |k: &str| -> i64 {
        line.split(' ').find_map(|p| p.strip_prefix(&format!("{k}="))).and_then(|v| v.parse().ok()).unwrap_or_else(|| panic!("no {k} in {line}"))
    };
    let (mono, wall, sent_mono, sent_wall, deadline) = (field("mono"), field("wall"), field("sent_mono"), field("sent_wall"), field("deadline"));
    assert!(sent_mono < deadline && deadline <= mono, "the monotonic reading passed the deadline set from the accepted send: {line}");
    assert!(sent_wall <= wall && wall - sent_wall < mono - sent_mono, "the wall clock saw less of the gap than the monotonic clock: {line}");
}

/// Removal across two views, with the removed member as an insider: it keeps its keys, ignores its removal and is shown every record sent
/// afterwards. A member that has not adopted the removal yet still sends on the old generation, which the insider reads and the members that
/// adopted the removal drop as a record of the view they left; from each sender's own
/// adoption of the removal on, it reads nothing, and neither after a later view that only adds a member, whose chains the others seal again.
#[test]
fn a_removed_insider_reads_each_sender_until_that_sender_adopts_the_removal() {
    let (c, fragment) = Client::create("").unwrap();
    let mut r = Relay { clients: vec![], ev: vec![], held: vec![], hold: vec![] };
    let cr = r.add(c);
    let enter = |r: &mut Relay| {
        let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
        let hello = j.hello().unwrap();
        let i = r.add(j);
        r.run(i, vec![hello]);
        let Some(Ev::Knock { id, .. }) = r.ev[cr].iter().rev().find(|e| matches!(e, Ev::Knock { .. })).cloned() else { panic!("no knock") };
        let (out, ev) = r.clients[cr].admit(&id);
        r.ev[cr].extend(ev);
        r.run(cr, out);
        i
    };
    let a = enter(&mut r);
    let x = enter(&mut r);
    // The insider is handed every frame the relay carried, except the view that removes it; what it sends back goes nowhere. An honest client
    // drops Keys stamped with a view it does not hold, a malicious one would open them: the count is of the Keys items addressed to it.
    let invite = v5::parse_invite(&fragment).unwrap();
    let (room_id, room_key) = v5::derive_room(&invite.secret, &invite.incarnation, "");
    // The frames that open under a frame key x held before its removal, by sender order of arrival.
    let mut opened = 0;
    let show = |r: &mut Relay, removal: &[u8], id: &str, keys: &[Vec<u8>], opened: &mut usize| -> usize {
        let mut to_x = 0;
        for f in std::mem::take(&mut r.held[x]).into_iter().filter(|f| f != removal) {
            *opened += keys.iter().filter(|k| v5::open_outer(k, &room_id, 1, &f).is_some()).count();
            let key = v5::open_outer(&room_key, &room_id, 0, &f).and_then(|i| v5::unwrap(&i).ok()).and_then(|c| v5::parse_key(&c).ok());
            to_x += key.map_or(0, |k| k.items.iter().filter(|i| hex(&i.to) == id).count());
            let (_, ev) = r.clients[x].handle(&f);
            r.ev[x].extend(ev);
        }
        to_x
    };
    let say = |r: &mut Relay, i: usize, text: &str| {
        let f = r.clients[i].send(text).unwrap();
        r.run(i, f);
    };
    say(&mut r, a, "a before");
    say(&mut r, cr, "creator before");
    assert!(r.reads(x, "a before") && r.reads(x, "creator before"), "x is a member and reads a and the creator");
    // The generations of the records a member sent, from its traces; the insider holds every generation sent before the removal.
    let gens = |r: &mut Relay, i: usize| -> Vec<u64> {
        let (_, ev) = r.clients[i].tick();
        r.ev[i].extend(ev);
        r.ev[i].iter().filter_map(|e| if let Ev::Trace(t) = e { t.strip_prefix("out rec g=")?.split(' ').next()?.parse().ok() } else { None }).collect()
    };
    let (known_a, known_cr) = (gens(&mut r, a).len(), gens(&mut r, cr).len());
    let old = |g: &[u64], from: usize| g[..from].iter().copied().max().unwrap_or(0);

    r.hold[a] = true;
    r.hold[x] = true;
    let fx = r.clients[x].fingerprint();
    let id = r.clients[cr].member_id(&fx).unwrap();
    let keys = r.clients[x].peer_frame_keys_for_test();
    assert_eq!(keys.len(), 2, "x holds the frame keys of the creator and of a");
    let (out, _) = r.clients[cr].remove(&id);
    let removal = out[0].clone();
    r.run(cr, out);
    let mut to_x = 0;
    let f_behind = r.clients[a].send("a behind").unwrap();
    r.run(a, f_behind);
    to_x += show(&mut r, &removal, &id, &keys, &mut opened);
    assert!(r.reads(x, "a behind") && opened == 1, "a has not adopted the removal: its record is still on the generation x holds");
    say(&mut r, cr, "creator after");
    to_x += show(&mut r, &removal, &id, &keys, &mut opened);
    assert!(!r.reads(x, "creator after"), "the creator adopted the removal when it signed it");

    // A record sealed before a's adoption and still in a's local queue when a adopts: it leaves afterwards on the old generation.
    let queued = r.clients[a].send("a queued").unwrap();
    r.hold[a] = false;
    let held = std::mem::take(&mut r.held[a]);
    for f in held {
        let (o, ev) = r.clients[a].handle(&f);
        r.ev[a].extend(ev);
        r.run(a, o);
    }
    assert!(!r.reads(cr, "a behind"), "the creator drops a record stamped with the view it left, which the insider read");
    r.run(a, queued);
    to_x += show(&mut r, &removal, &id, &keys, &mut opened);
    assert!(r.reads(x, "a queued") && opened == 2 && !r.reads(cr, "a queued"),
        "the queue is not purged at the adoption: a record sealed before it opens for x and is dropped by the creator");
    assert!(r.reads(a, "creator after"), "a reads the creator's new generation once it adopts");
    say(&mut r, a, "a after");
    to_x += show(&mut r, &removal, &id, &keys, &mut opened);
    assert!(r.reads(cr, "a after") && !r.reads(x, "a after"), "after its own adoption a sends on a generation x never held");

    let d = enter(&mut r);
    for (i, t) in [(cr, "creator to d"), (a, "a to d"), (d, "d to all")] {
        say(&mut r, i, t);
    }
    to_x += show(&mut r, &removal, &id, &keys, &mut opened);
    assert!(r.reads(d, "creator to d") && r.reads(d, "a to d") && r.reads(a, "d to all") && r.reads(cr, "d to all"), "a view that only adds d: all three read each other");
    for t in ["creator to d", "a to d", "d to all"] {
        assert!(!r.reads(x, t), "x reads nothing after the addition: {t}");
    }
    assert_eq!(to_x, 0, "no Keys item is addressed to x after its removal, neither by a rotation nor by the re-seal of an addition");
    assert_eq!(opened, 2, "no frame sealed after a's adoption opens under a frame key x held");
    let (ga, gc) = (gens(&mut r, a), gens(&mut r, cr));
    // a's records after "a behind" (the last one on the old generation) and every record of the creator after the removal.
    assert!(ga.len() > known_a + 2 && ga[known_a + 2..].iter().all(|g| *g > old(&ga, known_a)), "a sends on a new generation once it adopts: {ga:?}");
    assert!(gc.len() > known_cr && gc[known_cr..].iter().all(|g| *g > old(&gc, known_cr)), "the creator sends on a new generation from the removal: {gc:?}");
}

/// The emission boundary: a record sealed before its sender adopts a removal and still waiting to leave is refused at the hand-over to the
/// socket afterwards; one sealed after the adoption, or a frame that is not a record, is handed over.
#[test]
fn a_record_sealed_before_the_adoption_of_a_removal_is_not_handed_over_after_it() {
    let (c, fragment) = Client::create("").unwrap();
    let mut r = Relay { clients: vec![], ev: vec![], held: vec![], hold: vec![] };
    let cr = r.add(c);
    let enter = |r: &mut Relay| {
        let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
        let hello = j.hello().unwrap();
        let i = r.add(j);
        r.run(i, vec![hello]);
        let Some(Ev::Knock { id, .. }) = r.ev[cr].iter().rev().find(|e| matches!(e, Ev::Knock { .. })).cloned() else { panic!("no knock") };
        let (out, ev) = r.clients[cr].admit(&id);
        r.ev[cr].extend(ev);
        r.run(cr, out);
        i
    };
    let (a, x) = (enter(&mut r), enter(&mut r));
    let early = r.clients[a].send("a early").unwrap();
    assert!(early.iter().all(|f| r.clients[a].sendable(f)), "before the adoption the record is handed over");
    let queued = r.clients[a].send("a queued").unwrap();
    let pad = r.clients[a].pad().0;
    assert_eq!(pad.len(), 1, "a pad sealed before the adoption, held back by the socket");
    r.hold[a] = true;
    let id = r.clients[cr].member_id(&r.clients[x].fingerprint()).unwrap();
    let (out, _) = r.clients[cr].remove(&id);
    r.run(cr, out);
    let mut keys = vec![];
    for f in std::mem::take(&mut r.held[a]) {
        let (o, _) = r.clients[a].handle(&f);
        keys.extend(o);
    }
    assert!(!keys.is_empty() && keys.iter().all(|f| r.clients[a].sendable(f)), "the Keys of the rotation are handed over");
    assert!(queued.iter().all(|f| !r.clients[a].sendable(f)), "the record of the old generation is refused");
    assert!(!r.clients[a].sendable(&pad[0]), "a pad of the old generation is refused like any record");
    let (_, ev) = r.clients[a].tick();
    assert!(ev.iter().any(|e| matches!(e, Ev::Trace(t) if t.starts_with("out drop rec g=1 view=3"))), "the refusal is traced with its generation and view");
    r.hold[a] = false;
    r.run(a, keys);
    let after = r.clients[a].send("a after").unwrap();
    assert!(after.iter().all(|f| r.clients[a].sendable(f)));
    r.run(a, after);
    assert!(r.reads(cr, "a after"), "the member left reads the new record");
}

/// The hand-over after the end: once Close has arrived, or once the lease deadline has passed on the clock (with no tick since to notice it),
/// no frame waiting in the queue is handed to the socket, records and others alike.
#[test]
fn nothing_waiting_is_handed_over_after_close_or_past_the_deadline() {
    let fresh = || {
        let (mut c, fragment) = Client::create("").unwrap();
        let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
        let hello = j.hello().unwrap();
        let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
        for f in &c.admit(&id).0 {
            for o in j.handle(f).0 {
                c.handle(&o);
            }
        }
        (c, j)
    };
    let (mut c, mut j) = fresh();
    let waiting = j.send("waiting").unwrap();
    j.advance_for_test(60);
    let (requests, _) = j.tick();
    assert!(!requests.is_empty(), "a lease request waits too");
    let close = c.close().unwrap().to_vec();
    let (_, ev) = j.handle(&close);
    assert!(ev.contains(&Ev::End("closed")));
    assert!(waiting.iter().chain(&requests).all(|f| !j.sendable(f)), "after Close nothing waiting is handed over");

    let (_c, mut j) = fresh();
    let waiting = j.send("waiting").unwrap();
    j.advance_for_test(300);
    assert!(waiting.iter().all(|f| !j.sendable(f)), "past the deadline, before any tick, the record is not handed over");
    let (_, ev) = j.tick();
    assert!(ev.contains(&Ev::End("expired")), "the next tick ends the session");
}

/// The lease across a suspension and a jump of the wall clock. Premise on the local clocks: the monotonic reading never goes back; a
/// suspension stops it and not the wall clock; a jump moves the wall clock alone. The lease counts the larger of the two readings; a gap only
/// the wall clock saw, or a wall clock gone back, leaves it unverified until a fresh request is answered within fresh_window.
#[test]
fn the_lease_across_a_suspension_and_a_jump_of_the_wall_clock() {
    let pair = || {
        let (mut c, fragment) = Client::create("").unwrap();
        let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
        let hello = j.hello().unwrap();
        let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
        for f in &c.admit(&id).0 {
            for o in j.handle(f).0 {
                c.handle(&o);
            }
        }
        (c, j)
    };
    let asked = |ev: &[Ev]| ev.iter().any(|e| matches!(e, Ev::Diag { what: "lease request", .. }));

    // Past the deadline on the wall clock alone: nothing waiting goes out.
    let (_c, mut j) = pair();
    let waiting = j.send("waiting").unwrap();
    j.shift_wall_for_test(300);
    assert!(waiting.iter().all(|f| !j.sendable(f)), "past the deadline on the wall clock alone, nothing waiting is handed over");

    // A suspension: a fresh request at once; its answer, 3 s later, sets the deadline from that send.
    let (mut c, mut j) = pair();
    j.advance_for_test(5);
    j.shift_wall_for_test(15);
    let (out, ev) = j.tick();
    assert!(asked(&ev) && !out.is_empty(), "after a suspension a fresh request goes out at once");
    let answers: Vec<Vec<u8>> = out.iter().flat_map(|f| c.handle(f).0).collect();
    j.advance_for_test(3);
    let renewed = answers.iter().flat_map(|f| j.handle(f).1).find_map(|e| if let Ev::Diag { what: "lease renewed", deadline } = e { deadline } else { None });
    assert_eq!(renewed, Some(305), "the deadline counts from the send of the fresh request, not from its answer");

    // Unanswered: past fresh_window the session ends and nothing waiting goes out.
    let (_c, mut j) = pair();
    let waiting = j.send("waiting").unwrap();
    j.shift_wall_for_test(10);
    assert!(!j.tick().0.is_empty());
    j.advance_for_test(15);
    j.shift_wall_for_test(15);
    assert!(j.tick().1.contains(&Ev::End("expired")), "unanswered within fresh_window, the session ends");
    assert!(waiting.iter().all(|f| !j.sendable(f)));

    // A wall clock gone back: unverified, a fresh request at once.
    let (_c, mut j) = pair();
    j.shift_wall_for_test(-10);
    let (out, ev) = j.tick();
    assert!(asked(&ev) && !out.is_empty(), "a wall clock gone back asks at once");

    // Every call reads the clock first, so a request can leave with a pad or a frame handled: it is said there too.
    let (_c, mut j) = pair();
    j.shift_wall_for_test(15);
    let (out, ev) = j.pad();
    assert!(asked(&ev) && out.len() == 1, "a request that leaves with a pad is said with it (no pad goes out while the lease is unverified)");
    let (mut c, mut j) = pair();
    j.shift_wall_for_test(15);
    let (pad, _) = c.pad();
    let (out, ev) = j.handle(&pad[0]);
    assert!(asked(&ev) && !out.is_empty(), "a request that leaves while a frame is handled is said with it");
}

/// The frames the transport sends ahead of what waits: the lease requests, and only while they are not handed over yet.
#[test]
fn only_lease_requests_are_urgent_until_handed_over() {
    let (mut c, fragment) = Client::create("").unwrap();
    let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    let hello = j.hello().unwrap();
    assert!(!j.urgent(&hello), "the join request is not urgent");
    let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
    let mut keys = vec![];
    for f in &c.admit(&id).0 {
        let out = j.handle(f).0;
        for o in &out {
            c.handle(o);
        }
        keys.extend(out);
    }
    let text = j.send("a record").unwrap();
    let (pad, _) = j.pad();
    j.advance_for_test(60);
    let (requests, ev) = j.tick();
    assert!(ev.iter().any(|e| matches!(e, Ev::Diag { what: "lease request", .. })) && requests.len() == 1);
    assert!(requests.iter().all(|f| j.urgent(f)), "the lease request is urgent");
    assert!(keys.iter().chain(&text).chain(&pad).all(|f| !j.urgent(f)), "Keys, records and pads are not");
    assert!(j.sendable(&requests[0]) && !j.urgent(&requests[0]), "once handed over it is no longer marked");
}

/// A pending client whose Close was lost and whose admission arrives late. Its lease counts from the send of its join request: an admission
/// that arrives before that deadline makes it a member; one that arrives at the deadline or after ends it as expired, with no frame and no
/// member state, in either order of approval and view, and a second delivery changes nothing.
#[test]
fn an_admission_that_arrives_after_the_lease_ran_out_ends_the_client() {
    let admitted_at = |secs: u64, view_first: bool| {
        let (mut c, fragment) = Client::create("").unwrap();
        let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
        let hello = j.hello().unwrap();
        let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
        let mut bundle = c.admit(&id).0;
        let _lost = c.close();
        if view_first {
            bundle.swap(0, 1);
        }
        j.advance_for_test(secs);
        let (mut out, mut ev) = (vec![], vec![]);
        for f in &bundle {
            let (o, e) = j.handle(f);
            out.extend(o);
            ev.extend(e);
        }
        let again: Vec<Vec<u8>> = bundle.iter().flat_map(|f| j.handle(f).0).collect();
        (out, ev, again, j.peers())
    };
    for view_first in [false, true] {
        let (out, ev, _, _) = admitted_at(298, view_first);
        assert!(ev.contains(&Ev::Admitted) && !out.is_empty(), "before the deadline the admission goes through (view first: {view_first})");
        for secs in [300, 301] {
            let (out, ev, again, peers) = admitted_at(secs, view_first);
            assert!(out.is_empty() && again.is_empty(), "at {secs} s no frame comes out (view first: {view_first})");
            assert!(!ev.contains(&Ev::Admitted) && ev.contains(&Ev::End("expired")), "at {secs} s the client ends as expired: {ev:?}");
            assert!(peers.is_empty(), "no member state is installed");
        }
    }
}

/// Admission and rejoin (K13). Every admission needs the creator's approval of this identity, its keys and this join request's challenge,
/// for the view it names; a rejoin is a new identity with a new approval; after Close the incarnation admits nobody. Every refusal leaves the
/// state as it was (a pending client may keep a verified approval while it waits for its view) and gives no frame and no admission.
#[test]
fn admission_needs_its_own_approval_and_a_rejoin_a_new_identity() {
    let (mut c, fragment) = Client::create("").unwrap();
    let invite = v5::parse_invite(&fragment).unwrap();
    let knock = |c: &mut Client, hello: &[u8]| c.handle(hello).1.into_iter().find_map(|e| if let Ev::Knock { id, .. } = e { Some(id) } else { None });
    let refused = |j: &mut Client, frames: &[Vec<u8>], what: &str| {
        let before = j.state_for_test();
        let (mut out, mut ev) = (vec![], vec![]);
        for f in frames {
            let (o, e) = j.handle(f);
            out.extend(o);
            ev.extend(e);
        }
        assert!(out.is_empty(), "{what}: no frame");
        assert!(!ev.contains(&Ev::Admitted), "{what}: no admission");
        assert_eq!(j.state_for_test(), before, "{what}: the state is unchanged");
    };

    // J1 is admitted, then removed.
    let mut j1 = Client::join(&invite, "").unwrap();
    let hello1 = j1.hello().unwrap();
    let id1 = knock(&mut c, &hello1).unwrap();
    let bundle1 = c.admit(&id1).0;
    for f in &bundle1 {
        for o in j1.handle(f).0 {
            c.handle(&o);
        }
    }
    assert!(j1.state_for_test()["phase"] == "member");
    let (out, _) = c.remove(&id1);
    for f in &out {
        j1.handle(f);
    }
    assert!(j1.state_for_test()["phase"] == "terminal");

    // The old identity's join request again, and the creator letting it in: the session refuses it.
    let before = c.state_for_test();
    let _ = knock(&mut c, &hello1);
    let again = c.admit(&id1).0;
    assert!(again.is_empty() && c.state_for_test() == before, "a seen identity is never admitted again in this incarnation");

    // A rejoin: a new identity, its own challenge. J1's approval and view do not admit it; neither does its approval with another view.
    let mut j2 = Client::join(&invite, "").unwrap();
    let hello2 = j2.hello().unwrap();
    refused(&mut j2, &bundle1[..1], "J1's approval at J2 (another challenge and identity)");
    let id2 = knock(&mut c, &hello2).unwrap();
    let bundle2 = c.admit(&id2).0;
    refused(&mut j2, &bundle1[1..2], "J1's view at J2 (it does not name J2)");
    for f in &bundle2 {
        for o in j2.handle(f).0 {
            c.handle(&o);
        }
    }
    assert!(j2.state_for_test()["phase"] == "member", "the new identity, with its own approval, is admitted");

    // An approval paired with a later view that names the client: the digest refuses it; the client keeps the approval and waits.
    let mut j3 = Client::join(&invite, "").unwrap();
    let id3 = knock(&mut c, &j3.hello().unwrap()).unwrap();
    let bundle3 = c.admit(&id3).0;
    let mut j4 = Client::join(&invite, "").unwrap();
    let id4 = knock(&mut c, &j4.hello().unwrap()).unwrap();
    let bundle4 = c.admit(&id4).0;
    let later_view = bundle4[1].clone();
    // J4's approval at J3: its view names J3 too, so only the challenge and the binding keep J3 from being admitted on it.
    refused(&mut j3, &bundle4[..1], "another newcomer's approval, whose view also names the client");
    let (out, ev) = j3.handle(&later_view);
    let latest = c.state_for_test()["view"]["seq"].clone();
    assert!(j3.state_for_test()["held"] == serde_json::json!({"approval": false, "view": latest}), "a later view that names it is held: {}", j3.state_for_test()["held"]);
    let (out2, ev2) = j3.handle(&bundle3[0]);
    assert!(out.is_empty() && out2.is_empty() && !ev.contains(&Ev::Admitted) && !ev2.contains(&Ev::Admitted), "a view the approval does not name admits nobody");
    assert!(j3.state_for_test()["phase"] == "pending");
    assert!(j3.state_for_test()["held"] == serde_json::json!({"approval": true, "view": null}), "the mismatch drops the view and keeps the approval");
    let (_, ev) = j3.handle(&bundle3[1]);
    assert!(ev.contains(&Ev::Admitted), "with the view its approval names, the client is admitted");
    let _ = j4;

    // After Close: the creator lets nobody in, not even a client that knocked before it closed; a new client on the same link stays out.
    let mut j5 = Client::join(&invite, "").unwrap();
    let hello5 = j5.hello().unwrap();
    let id5 = knock(&mut c, &hello5).unwrap();
    let close = c.close().unwrap().to_vec();
    let before = c.state_for_test();
    let late = c.admit(&id5).0;
    assert!(late.is_empty() && c.state_for_test() == before, "after Close the creator signs nothing");
    refused(&mut j5, &[bundle2[0].clone(), bundle2[1].clone(), bundle3[0].clone(), bundle3[1].clone()], "old approvals and views after Close");
    let (_, ev) = j5.handle(&close);
    assert!(ev.contains(&Ev::End("closed")) && j5.state_for_test()["phase"] == "terminal", "the Close ends the client on the old link");
}

/// A pending client that holds its approval and never gets the view: it has no lease of its own (its lease would start at the admission,
/// counted from the send of its join request), so past that deadline a tick or the approval again changes nothing and emits nothing; the
/// matching view, arriving late, ends it as expired with no frame; Close would end it at any time.
#[test]
fn a_pending_client_without_its_view_ends_on_the_late_view_or_on_close() {
    let (mut c, fragment) = Client::create("").unwrap();
    let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    let hello = j.hello().unwrap();
    let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
    let bundle = c.admit(&id).0;
    j.handle(&bundle[0]);
    assert!(j.state_for_test()["held"] == serde_json::json!({"approval": true, "view": null}));
    j.advance_for_test(400);
    let (out, ev) = j.tick();
    assert!(out.is_empty() && !ev.iter().any(|e| matches!(e, Ev::End(_))) && j.state_for_test()["phase"] == "pending", "a tick past the deadline: nothing");
    let (out, ev) = j.handle(&bundle[0]);
    assert!(out.is_empty() && !ev.iter().any(|e| matches!(e, Ev::End(_) | Ev::Admitted)), "the approval again: nothing");
    let (out, ev) = j.handle(&bundle[1]);
    assert!(out.is_empty() && ev.contains(&Ev::End("expired")) && !ev.contains(&Ev::Admitted), "the late view ends it as expired, with no frame");
}

/// The budget of a chain: a member sends at most 2^24 records on one generation (one AEAD key per record, from the ratchet; the frame key
/// of the generation seals at most that many outer frames). The record at index 2^24 - 1 is sealed; at 2^24 the send is refused with no
/// frame, and so is the next; the member keeps receiving.
#[test]
fn a_chain_sends_at_most_two_to_the_twenty_four_records() {
    let (mut c, fragment) = Client::create("").unwrap();
    let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    let hello = j.hello().unwrap();
    let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
    for f in &c.admit(&id).0 {
        for o in j.handle(f).0 {
            c.handle(&o);
        }
    }
    j.set_send_counter_for_test((1 << 24) - 1);
    let last = j.send("the last record").unwrap();
    let (_, ev) = j.tick();
    assert!(!last.is_empty() && ev.iter().any(|e| matches!(e, Ev::Trace(t) if t.starts_with("out rec g=1 n=16777215 "))), "index 2^24 - 1 is sealed");
    for _ in 0..2 {
        assert!(j.send("one too many").is_err(), "at 2^24 the send is refused");
    }
    let back = c.send("still read").unwrap();
    let ev: Vec<Ev> = back.iter().flat_map(|f| j.handle(f).1).collect();
    assert!(ev.iter().any(|e| matches!(e, Ev::Msg { text, .. } if text == "still read")), "the exhausted member still receives");
}

/// The size of a room (W7): at most 64 members in a view, the creator included. The creator admits its 63rd newcomer; the next admission is
/// refused, with no frame and no change.
#[test]
fn a_room_holds_at_most_sixty_four_members() {
    let (mut c, fragment) = Client::create("").unwrap();
    let invite = v5::parse_invite(&fragment).unwrap();
    let admit_one = |c: &mut Client| {
        let mut j = Client::join(&invite, "").unwrap();
        let hello = j.hello().unwrap();
        let id = c.handle(&hello).1.into_iter().find_map(|e| if let Ev::Knock { id, .. } = e { Some(id) } else { None }).unwrap();
        c.admit(&id).0
    };
    for _ in 0..62 {
        assert!(!admit_one(&mut c).is_empty());
    }
    assert!(!admit_one(&mut c).is_empty(), "the view of 64 members is admitted");
    assert_eq!(c.state_for_test()["members"], 64);
    let before = c.state_for_test();
    assert!(admit_one(&mut c).is_empty(), "a 65th member is refused: no frame");
    assert_eq!(c.state_for_test(), before, "and no change");
}

/// A view of 65 members, even signed by the authority, is refused before it is applied (W7).
#[test]
fn a_view_of_sixty_five_members_is_refused() {
    let seed = [7u8; 32];
    let mut members: Vec<String> = (0..65u8).map(|i| hex(&[i; 32])).collect();
    members.sort();
    let view = |m: &[String]| v5::build("view", &serde_json::json!({"room_id": hex(&[1; 32]), "incarnation": hex(&[2; 8]), "rules_hash": hex(&[3; 32]),
        "authority_seed": hex(&seed), "seq": "0000000000000002", "pred": hex(&[4; 32]), "members": m})).unwrap();
    assert!(v5::parse_view(&v5::unwrap(&view(&members[..64])).unwrap()).is_ok(), "64 members parse");
    assert!(v5::parse_view(&v5::unwrap(&view(&members)).unwrap()).is_err(), "65 members are refused");
}

/// L11: at most 2^16 encryptions under room_key in a session, counted before each one. The 65,536th goes out; the first attempt past it
/// ends the session with no frame, and that encryption is never made.
#[test]
fn room_key_encrypts_at_most_two_to_the_sixteen_times_a_session() {
    let (mut c, fragment) = Client::create("").unwrap();
    let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    let hello = j.hello().unwrap();
    let Some(Ev::Knock { id, .. }) = c.handle(&hello).1.into_iter().find(|e| matches!(e, Ev::Knock { .. })) else { panic!("no knock") };
    for f in &c.admit(&id).0 {
        for o in j.handle(f).0 {
            c.handle(&o);
        }
    }
    j.set_budget_uses_for_test(Some((1 << 16) - 1), None);
    j.advance_for_test(60);
    let (out, ev) = j.tick();
    assert!(!out.is_empty() && !ev.iter().any(|e| matches!(e, Ev::End(_))), "the 65,536th encryption under room_key goes out");
    assert_eq!(j.budget_uses_for_test().0, 1 << 16);
    j.advance_for_test(60);
    let (out, ev) = j.tick();
    assert!(out.is_empty() && ev.contains(&Ev::End("exhausted")), "the next attempt ends the session with no frame: {ev:?}");
    assert_eq!(j.budget_uses_for_test().0, 1 << 16, "the encryption past the limit is never made");
    assert!(j.tick().0.is_empty() && j.send("after").map_or(true, |f| f.is_empty()), "nothing more goes out");
}

/// L12: at most 2^24 encryptions under one frame key, padding included, counted before each one. The last allowed record goes out; the next
/// is refused before it is encrypted while room_key frames still go out; a new frame key (a new generation) starts the count again.
#[test]
fn a_frame_key_encrypts_at_most_two_to_the_twenty_four_times() {
    let (c, fragment) = Client::create("").unwrap();
    let mut r = Relay { clients: vec![], ev: vec![], held: vec![], hold: vec![] };
    let cr = r.add(c);
    let enter = |r: &mut Relay| {
        let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
        let hello = j.hello().unwrap();
        let i = r.add(j);
        r.run(i, vec![hello]);
        let Some(Ev::Knock { id, .. }) = r.ev[cr].iter().rev().find(|e| matches!(e, Ev::Knock { .. })).cloned() else { panic!("no knock") };
        let (out, ev) = r.clients[cr].admit(&id);
        r.ev[cr].extend(ev);
        r.run(cr, out);
        i
    };
    let (a, x) = (enter(&mut r), enter(&mut r));
    r.clients[a].set_budget_uses_for_test(None, Some((1 << 24) - 1));
    assert!(!r.clients[a].send("the last one").unwrap().is_empty(), "the 2^24th encryption under the frame key goes out");
    assert_eq!(r.clients[a].budget_uses_for_test().1, 1 << 24);
    assert!(r.clients[a].send("one too many").is_err(), "the next is refused");
    assert_eq!(r.clients[a].budget_uses_for_test().1, 1 << 24, "and never encrypted");
    r.clients[a].advance_for_test(60);
    assert!(!r.clients[a].tick().0.is_empty(), "room_key frames still go out");
    let id = r.clients[cr].member_id(&r.clients[x].fingerprint()).unwrap();
    let (out, _) = r.clients[cr].remove(&id);
    r.run(cr, out);
    let fresh = r.clients[a].send("on a new generation").unwrap();
    assert!(!fresh.is_empty() && r.clients[a].budget_uses_for_test().1 == 1, "a new frame key starts the count again");
}

impl Relay {
    /// Hands the records of `from`'s transfer to the others as the pacer does: one pull whenever the queue is empty, each record checked at the
    /// hand-over; at most `max` pulls. -> the sender's events.
    fn drain(&mut self, from: usize, max: usize) -> Vec<Ev> {
        let mut ev = vec![];
        for _ in 0..max {
            let (out, e) = self.clients[from].pull();
            ev.extend(e);
            if out.is_empty() {
                break;
            }
            let out: Vec<Vec<u8>> = out.into_iter().filter(|f| self.clients[from].sendable(f)).collect();
            self.run(from, out);
        }
        ev
    }

    fn files(&self, i: usize) -> Vec<(String, String, Vec<u8>, bool)> {
        self.ev[i].iter().filter_map(|e| if let Ev::File { name, mime, data, voice, .. } = e { Some((name.clone(), mime.clone(), data.clone(), *voice)) } else { None }).collect()
    }
}

/// Files and voice (W19): a member sends a file and another a voice message; every other member gets the same bytes once, after an announcement,
/// and the sender is told when the last record went out. One transfer at a time. A transfer is cut by a change of view or by Close: its record
/// still in the queue is not handed over, nothing more is sealed, and no member gets a partial file.
#[test]
fn files_and_voice_go_out_one_record_at_a_time_and_a_change_of_view_cuts_them() {
    let (c, fragment) = Client::create("").unwrap();
    let mut r = Relay { clients: vec![], ev: vec![], held: vec![], hold: vec![] };
    let cr = r.add(c);
    let enter = |r: &mut Relay| {
        let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
        let hello = j.hello().unwrap();
        let i = r.add(j);
        r.run(i, vec![hello]);
        let Some(Ev::Knock { id, .. }) = r.ev[cr].iter().rev().find(|e| matches!(e, Ev::Knock { .. })).cloned() else { panic!("no knock") };
        let (out, ev) = r.clients[cr].admit(&id);
        r.ev[cr].extend(ev);
        r.run(cr, out);
        i
    };
    let a = enter(&mut r);
    let b = enter(&mut r);
    let photo: Vec<u8> = (0..3 * v5::CHUNK + 7).map(|i| (i * 7 % 256) as u8).collect();
    assert_eq!(r.clients[a].send_file("holiday/photo.png", "image/png", &photo, 0, false, false), Ok(5));
    assert!(r.clients[a].send_file("other.png", "image/png", &photo, 0, false, false).unwrap_err().starts_with("a transfer is still going out"), "one transfer at a time");
    let sent = r.drain(a, usize::MAX);
    for d in [cr, b] {
        assert_eq!(r.files(d), vec![("holidayphoto.png".into(), "image/png".into(), photo.clone(), false)], "each member gets the file once, bytes equal");
        assert!(r.ev[d].iter().any(|e| matches!(e, Ev::FileStart { size, .. } if *size == photo.len() as u64)), "and its announcement");
    }
    assert!(sent.contains(&Ev::Sent { name: "holidayphoto.png".into() }));
    let voice: Vec<u8> = (0..9000).map(|i| (i % 199) as u8).collect();
    r.clients[b].send_file("voice.ogg", "audio/ogg;codecs=opus", &voice, 0, false, true).unwrap();
    r.drain(b, usize::MAX);
    for d in [cr, a] {
        assert_eq!(r.files(d).last(), Some(&("voice message".into(), "audio/ogg".into(), voice.clone(), true)), "voice: bytes equal, as audio");
    }
    assert!(r.clients[b].send_file("v", "image/png", &voice, 0, false, true).is_err(), "voice: only an audio type");
    r.clients[a].send_file("x", "text/html", &[1], 0, false, false).unwrap();
    r.drain(a, usize::MAX);
    assert_eq!(r.files(cr).last().unwrap().1, "application/octet-stream");
    // Cut by a removal: a's chunk is sealed and waits in the queue when a adopts the view that removes b.
    let before = r.files(cr).len() + r.files(b).len();
    r.clients[a].send_file("cut.bin", "application/octet-stream", &photo, 0, false, false).unwrap();
    r.drain(a, 1);
    let (queued, _) = r.clients[a].pull();
    assert_eq!(queued.len(), 1, "one chunk waits in the queue");
    let id = r.clients[cr].member_id(&r.clients[b].fingerprint()).unwrap();
    let (out, ev) = r.clients[cr].remove(&id);
    r.ev[cr].extend(ev);
    r.run(cr, out);
    assert!(r.ev[a].iter().any(|e| matches!(e, Ev::NotSent { name, .. } if name == "cut.bin")), "the sender is told");
    assert!(queued.iter().all(|f| !r.clients[a].sendable(f)), "the queued chunk is not handed over after the removal");
    assert!(r.clients[a].pull().0.is_empty(), "nothing more is sealed");
    assert_eq!(r.files(cr).len() + r.files(b).len(), before, "no member gets a partial file");
    // Cut by Close: a's chunk waits when the creator's Close arrives.
    r.clients[a].send_file("closed.bin", "application/octet-stream", &photo, 0, false, false).unwrap();
    r.drain(a, 1);
    let (waiting, _) = r.clients[a].pull();
    let bye = r.clients[cr].close().unwrap().to_vec();
    let (_, ev) = r.clients[a].handle(&bye);
    assert!(ev.contains(&Ev::End("closed")));
    assert!(waiting.iter().all(|f| !r.clients[a].sendable(f)), "after Close the queued chunk is not handed over");
    assert_eq!(r.files(cr).len() + r.files(b).len(), before, "and nothing partial is delivered");
}

/// A creator and one admitted joiner.
fn pair() -> (Client, Client) {
    let (mut c, fragment) = Client::create("").unwrap();
    let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    let (mut ec, mut ej) = (vec![], vec![]);
    let hello = j.hello().unwrap();
    pump(&mut j, &mut c, vec![hello], &mut ej, &mut ec);
    let Some(Ev::Knock { id, .. }) = ec.iter().find(|e| matches!(e, Ev::Knock { .. })).cloned() else { panic!("no knock") };
    let (out, _) = c.admit(&id);
    pump(&mut c, &mut j, out, &mut ec, &mut ej);
    (c, j)
}

fn expired(ev: &[Ev]) -> Vec<String> {
    ev.iter().filter_map(|e| if let Ev::Expire { id } = e { Some(id.clone()) } else { None }).collect()
}

/// Timed presentation (W20): each recipient counts `ttl` from the moment the message is shown, on the larger of the monotonic and the wall
/// reading. Kept at ttl - 1, gone at ttl, once. The same record again shows nothing and leaves the start where it was.
#[test]
fn a_timed_message_is_gone_ttl_seconds_after_it_is_shown() {
    let (mut c, mut j) = pair();
    let m = c.send_timed("vanishing", 30, false).unwrap();
    let mut shown = vec![];
    for f in &m {
        shown.extend(j.handle(f).1);
    }
    let Some(Ev::Msg { id, text, ttl: 30, once: false, .. }) = shown.iter().find(|e| matches!(e, Ev::Msg { .. })).cloned() else { panic!("no message: {shown:?}") };
    assert_eq!(text, "vanishing");
    j.advance_for_test(10);
    let again: Vec<Ev> = m.iter().flat_map(|f| j.handle(f).1).collect();
    assert!(!again.iter().any(|e| matches!(e, Ev::Msg { .. })), "the same record again shows nothing");
    assert!(j.present_again_for_test(&id).is_empty(), "a message shown and not yet gone is not shown again");
    j.advance_for_test(19);
    assert!(expired(&j.tick().1).is_empty(), "kept at 29 s");
    j.advance_for_test(1);
    assert_eq!(expired(&j.tick().1), vec![id.clone()], "gone at 30 s: the duplicate at 10 s did not move the start");
    assert!(expired(&j.tick().1).is_empty(), "once");
    assert!(j.reveal(&id).is_none(), "an ordinary message is not revealed");

    let m = c.send_timed("wall", 30, false).unwrap();
    let shown: Vec<Ev> = m.iter().flat_map(|f| j.handle(f).1).collect();
    let Some(Ev::Msg { id, .. }) = shown.into_iter().find(|e| matches!(e, Ev::Msg { .. })) else { panic!("no message") };
    j.shift_wall_for_test(29);
    assert!(expired(&j.tick().1).is_empty(), "kept at 29 s on the wall clock");
    j.shift_wall_for_test(1);
    assert_eq!(expired(&j.tick().1), vec![id], "the wall clock moved 30 s ahead: gone");

    let m = c.send_timed("kept", 0, false).unwrap();
    let shown: Vec<Ev> = m.iter().flat_map(|f| j.handle(f).1).collect();
    assert!(shown.iter().any(|e| matches!(e, Ev::Msg { ttl: 0, .. })));
    j.advance_for_test(200);
    assert!(expired(&j.tick().1).is_empty(), "no ttl: no deadline");
}

/// Read-once (W20): the message arrives sealed, with no content, and has no deadline until it is revealed. It is revealed once: a second reveal
/// gets nothing, whoever asks. It stays open 20 s, or `ttl` if shorter, from the reveal. A record of a consumed message that arrives again opens
/// nothing (the chain refuses it first; the consumed set is checked as well).
#[test]
fn a_read_once_message_is_revealed_once_and_closes_after_its_window() {
    let (mut c, mut j) = pair();
    let m = c.send_timed("secret", 0, true).unwrap();
    let shown: Vec<Ev> = m.iter().flat_map(|f| j.handle(f).1).collect();
    let Some(Ev::Msg { id, text, once: true, .. }) = shown.into_iter().find(|e| matches!(e, Ev::Msg { .. })) else { panic!("no message") };
    assert_eq!(text, "", "sealed: no content until revealed");
    j.advance_for_test(100);
    assert!(expired(&j.tick().1).is_empty(), "no deadline before the reveal");
    let Some(Ev::Msg { text, .. }) = j.reveal(&id) else { panic!("not revealed") };
    assert_eq!(text, "secret");
    assert!(j.reveal(&id).is_none(), "revealed once");
    j.advance_for_test(19);
    assert!(expired(&j.tick().1).is_empty(), "open at 19 s");
    j.advance_for_test(1);
    assert_eq!(expired(&j.tick().1), vec![id.clone()], "closed at 20 s");
    assert!(j.reveal(&id).is_none());
    assert!(j.present_again_for_test(&id).is_empty(), "a consumed message shows nothing again, past its deadline too");

    let m = c.send_timed("short", 5, true).unwrap();
    let shown: Vec<Ev> = m.iter().flat_map(|f| j.handle(f).1).collect();
    let Some(Ev::Msg { id, ttl: 5, .. }) = shown.into_iter().find(|e| matches!(e, Ev::Msg { .. })) else { panic!("no message") };
    assert!(j.reveal(&id).is_some());
    j.advance_for_test(4);
    assert!(expired(&j.tick().1).is_empty(), "open at 4 s");
    j.advance_for_test(1);
    assert_eq!(expired(&j.tick().1), vec![id], "a ttl under 20 s closes it sooner");

    let m = c.send_timed("long", 60, true).unwrap();
    let shown: Vec<Ev> = m.iter().flat_map(|f| j.handle(f).1).collect();
    let Some(Ev::Msg { id, .. }) = shown.into_iter().find(|e| matches!(e, Ev::Msg { .. })) else { panic!("no message") };
    assert!(j.reveal(&id).is_some());
    j.advance_for_test(20);
    assert_eq!(expired(&j.tick().1), vec![id], "a ttl over 20 s still closes it at 20 s");

    let photo: Vec<u8> = (0..v5::CHUNK + 3).map(|i| (i % 251) as u8).collect();
    c.send_file("p.png", "image/png", &photo, 0, true, false).unwrap();
    let mut shown = vec![];
    loop {
        let (out, _) = c.pull();
        if out.is_empty() {
            break;
        }
        for f in out {
            shown.extend(j.handle(&f).1);
        }
    }
    let Some(Ev::File { id, data, once: true, .. }) = shown.into_iter().find(|e| matches!(e, Ev::File { .. })) else { panic!("no file") };
    assert!(data.is_empty(), "a sealed file carries no bytes");
    let Some(Ev::File { data, .. }) = j.reveal(&id) else { panic!("not revealed") };
    assert_eq!(data, photo);
    assert!(j.reveal(&id).is_none());
}

/// A sealed message still unopened when the session ends cannot be revealed after the end.
#[test]
fn nothing_is_revealed_after_the_end() {
    let (mut c, mut j) = pair();
    let m = c.send_timed("too late", 0, true).unwrap();
    let shown: Vec<Ev> = m.iter().flat_map(|f| j.handle(f).1).collect();
    let Some(Ev::Msg { id, .. }) = shown.into_iter().find(|e| matches!(e, Ev::Msg { .. })) else { panic!("no message") };
    let bye = c.close().unwrap().to_vec();
    assert!(j.handle(&bye).1.contains(&Ev::End("closed")));
    assert!(j.reveal(&id).is_none());
}

/// A room of the creator and `n` admitted members, every frame delivered. -> the relay, the creator's index, the fragment.
fn room(n: usize) -> (Relay, usize, String) {
    let (c, fragment) = Client::create("").unwrap();
    let mut r = Relay { clients: vec![], ev: vec![], held: vec![], hold: vec![] };
    let cr = r.add(c);
    for _ in 0..n {
        enter(&mut r, cr, &fragment);
    }
    (r, cr, fragment)
}

fn enter(r: &mut Relay, cr: usize, fragment: &str) -> usize {
    let mut j = Client::join(&v5::parse_invite(fragment).unwrap(), "").unwrap();
    let hello = j.hello().unwrap();
    let i = r.add(j);
    r.run(i, vec![hello]);
    let Some(Ev::Knock { id, .. }) = r.ev[cr].iter().rev().find(|e| matches!(e, Ev::Knock { .. })).cloned() else { panic!("no knock") };
    let (out, ev) = r.clients[cr].admit(&id);
    r.ev[cr].extend(ev);
    r.run(cr, out);
    i
}

/// Cover (W21): a pad is one record of the sender's chain under its frame key, with no content. Every other member accepts it and shows nothing,
/// not even a trace; the same pad again is a duplicate and shows nothing either; a text after pads is read. With two and with three members.
#[test]
fn a_pad_moves_the_chain_and_shows_nothing() {
    for n in [1, 2] {
        let (mut r, _, _) = room(n);
        let all: Vec<usize> = (0..r.clients.len()).collect();
        for &i in &all {
            r.clients[i].tick();
            r.ev[i].clear();
        }
        for &i in &all {
            let uses = r.clients[i].budget_uses_for_test().1;
            for _ in 0..3 {
                let (out, ev) = r.clients[i].pad();
                assert!(ev.is_empty() && out.len() == 1, "one pad record, no event");
                r.run(i, out);
            }
            assert_eq!(r.clients[i].budget_uses_for_test().1, uses + 3, "each pad is charged to the frame key");
        }
        for &i in &all {
            assert!(r.ev[i].is_empty(), "{n} members: member {i} shows nothing for pads: {:?}", r.ev[i]);
        }
        // A receiver cannot tell a pad from any other record before it opens it: a repeat is traced as a duplicate, as any record is.
        let (again, _) = r.clients[0].pad();
        r.run(0, again.clone());
        r.run(0, again);
        for &i in &all {
            assert!(r.ev[i].iter().all(|e| matches!(e, Ev::Trace(t) if t.contains(" duplicate "))), "{n} members: a repeated pad: {:?}", r.ev[i]);
            r.ev[i].clear();
        }
        for &i in &all {
            r.say(i, &format!("after pads {i}"));
        }
        for &i in &all {
            for &k in all.iter().filter(|k| **k != i) {
                assert!(r.reads(k, &format!("after pads {i}")), "{n} members: {k} reads {i} after its pads");
            }
        }
    }
}

/// Pads lost on the way are skipped like any record, up to the receiver's bound of 64; the text after them is read.
#[test]
fn up_to_sixty_four_lost_pads_are_skipped() {
    let (mut r, cr, _) = room(1);
    for _ in 0..64 {
        r.clients[cr].pad();
    }
    r.say(cr, "after 64 lost pads");
    assert!(r.reads(1, "after 64 lost pads"));
}

/// A member that joins after the others sent many pads reads them from its admission on: the Keys it gets name each chain where it stands.
#[test]
fn a_member_admitted_after_long_cover_reads_everyone() {
    let (mut r, cr, fragment) = room(1);
    for _ in 0..200 {
        for i in [cr, 1] {
            let (out, _) = r.clients[i].pad();
            r.run(i, out);
        }
    }
    let b = enter(&mut r, cr, &fragment);
    for i in [cr, 1, b] {
        r.say(i, &format!("hello from {i}"));
    }
    for (k, i) in [(b, cr), (b, 1), (cr, b), (1, b)] {
        assert!(r.reads(k, &format!("hello from {i}")), "{k} reads {i}");
    }
}

/// No pad from a client that cannot send a record: pending, after Close, after the end.
#[test]
fn no_pad_without_a_chain_or_after_the_end() {
    let (c, fragment) = Client::create("").unwrap();
    let mut j = Client::join(&v5::parse_invite(&fragment).unwrap(), "").unwrap();
    assert!(j.pad().0.is_empty(), "a pending client has no chain");
    drop(c);
    let (mut c, mut j) = pair();
    let bye = c.close().unwrap().to_vec();
    assert!(c.pad().0.is_empty(), "nothing after the creator's Close");
    j.handle(&bye);
    assert!(j.pad().0.is_empty(), "nothing after the end");
}

/// Past 64 lost records of one sender the receiver cannot read that sender any more in this generation: it says so once, with the sender, so
/// the member knows to rejoin; the other senders are still read.
#[test]
fn past_sixty_four_lost_records_the_receiver_says_it_lost_that_sender() {
    let (mut r, cr, _) = room(2);
    for _ in 0..65 {
        r.clients[cr].pad();
    }
    r.say(cr, "after 65 lost pads");
    r.say(cr, "and another");
    r.say(2, "from the other member");
    let fp = r.clients[cr].fingerprint();
    assert!(!r.reads(1, "after 65 lost pads") && !r.reads(1, "and another"));
    let gaps: Vec<&Ev> = r.ev[1].iter().filter(|e| matches!(e, Ev::Gap { .. })).collect();
    assert_eq!(gaps, vec![&Ev::Gap { fp }], "said once, naming the sender");
    assert!(r.reads(1, "from the other member"), "the other senders are still read");
}

/// The cost of receiving cover in a room of N members (env N, default 32; STEADY_S, default 20), on the schedule of test/v5_replay_bench.mjs:
/// the assembly, a steady part where every other member sends pads to one member at the cover rate (nine a second each) while that member
/// pads and ticks, 300 frames under no key it holds, a removal and an admission, and a second steady part. Its own randomness, so the same
/// schedule and not the same bytes. Per segment: frames a second through `handle`, and the time of a frame by how many outer keys were
/// tried. Run: cargo test --release -p erwinsbox-proto --test v5_client -- --ignored --nocapture receive_cost
#[test]
#[ignore]
fn receive_cost() {
    use std::time::Instant;
    let n: usize = std::env::var("N").ok().and_then(|v| v.parse().ok()).unwrap_or(32);
    let steady_s: usize = std::env::var("STEADY_S").ok().and_then(|v| v.parse().ok()).unwrap_or(20);
    let t0 = Instant::now();
    let (mut r, cr, fragment) = room(n - 1);
    let target = 1;
    for i in 0..r.clients.len() {
        let (out, _) = r.clients[i].tick();
        r.run(i, out);
    }
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let room_id = v5::unhex(&r.clients[target].route()).unwrap();
    // Outer keys tried for a record: room_key first, then each peer frame key in the order the client tries them; all of them if none opens.
    let tries = |c: &Client, f: &[u8]| -> usize {
        let keys = c.peer_frame_keys_for_test();
        keys.iter().position(|k| v5::open_outer(k, &room_id, 1, f).is_some()).map_or(1 + keys.len(), |p| p + 2)
    };
    let report = |name: &str, rows: &[(usize, f64)], wall: f64| {
        let mut by: std::collections::BTreeMap<usize, (usize, f64)> = Default::default();
        for (t, us) in rows {
            let e = by.entry(*t).or_default();
            e.0 += 1;
            e.1 += us;
        }
        let by: Vec<String> = by.iter().map(|(t, (k, s))| format!("\"{t}\": {{\"n\": {k}, \"us\": {:.1}}}", s / *k as f64)).collect();
        println!("{{\"segment\": \"{name}\", \"N\": {n}, \"frames\": {}, \"perSec\": {:.0}, \"byTries\": {{{}}}}}", rows.len(), rows.len() as f64 / wall, by.join(", "));
    };
    println!("{{\"assemblyS\": {:.1}}}", t0.elapsed().as_secs_f64());
    let steady = |r: &mut Relay, name: &str, next: &mut dyn FnMut() -> u64| {
        let mut rows = vec![];
        let mut wall = 0.0;
        for round in 0..steady_s * 9 {
            let mut order: Vec<(u64, usize)> = (0..r.clients.len()).filter(|i| *i != target && !r.hold[*i]).map(|i| (next(), i)).collect();
            order.sort();
            for (_, i) in order {
                let (out, _) = r.clients[i].pad();
                for f in out {
                    let t = tries(&r.clients[target], &f);
                    let s = Instant::now();
                    let (_, ev) = r.clients[target].handle(&f);
                    let d = s.elapsed().as_secs_f64();
                    wall += d;
                    rows.push((t, d * 1e6));
                    assert!(!ev.iter().any(|e| matches!(e, Ev::End(_))), "the target ended: {ev:?}");
                }
            }
            let s = Instant::now();
            r.clients[target].pad();
            if round % 9 == 8 {
                r.clients[target].tick();
            }
            wall += s.elapsed().as_secs_f64();
        }
        report(name, &rows, wall);
    };
    steady(&mut r, "steady", &mut next);
    let mut rows = vec![];
    let s = Instant::now();
    for _ in 0..300 {
        let f: Vec<u8> = (0..v5::FRAME).map(|_| next() as u8).collect();
        let t = tries(&r.clients[target], &f);
        let s = Instant::now();
        r.clients[target].handle(&f);
        rows.push((t, s.elapsed().as_secs_f64() * 1e6));
    }
    report("unknown", &rows, s.elapsed().as_secs_f64());
    let s = Instant::now();
    let fp = r.clients[3].fingerprint();
    let id = r.clients[cr].member_id(&fp).unwrap();
    let (out, _) = r.clients[cr].remove(&id);
    r.hold[3] = true;
    r.run(cr, out);
    assert!(r.ev[target].contains(&Ev::Leave { fp }), "the target sees the removal");
    let late = enter(&mut r, cr, &fragment);
    assert!(r.clients[target].peers().contains(&r.clients[late].fingerprint()), "the target sees the admission");
    println!("{{\"segment\": \"view\", \"N\": {n}, \"wallMs\": {:.0}}}", s.elapsed().as_secs_f64() * 1e3);
    steady(&mut r, "steady2", &mut next);
}

/// Keys sealed under a view since superseded are dropped from the send queue: every sender seals its chain again under the view it adopts, to
/// every member whose keys it holds, the creator included when it admits. Two admissions back to back, with every Keys frame of the first one
/// still queued when the second view is adopted: those are purged and never reach a socket, and the two newcomers, the members already inside
/// and one left behind (the creator's frames reach it only at the end, after everyone else's Keys of the second view) all read each other's
/// first text.
#[test]
fn superseded_keys_are_purged_and_every_member_still_gets_the_current_ones() {
    use std::collections::VecDeque;
    struct Room {
        c: Vec<Client>,
        ev: Vec<Vec<Ev>>,
        q: Vec<VecDeque<Vec<u8>>>,
        late: Vec<Vec<Vec<u8>>>,
        purged: Vec<usize>,
        stale_sent: usize,
        behind: Option<usize>,
    }
    impl Room {
        fn add(&mut self, c: Client) -> usize {
            self.c.push(c);
            self.ev.push(vec![]);
            self.q.push(VecDeque::new());
            self.late.push(vec![]);
            self.purged.push(0);
            self.c.len() - 1
        }
        fn put(&mut self, i: usize, out: Vec<Vec<u8>>) {
            self.purged[i] += self.c[i].purge(&mut self.q[i]);
            self.q[i].extend(out);
        }
        fn deliver(&mut self, i: usize, f: &[u8]) {
            let (out, ev) = self.c[i].handle(f);
            self.ev[i].extend(ev);
            self.put(i, out);
        }
        // Hands i's queue to the socket, frame by frame, as the pacer does: each frame is checked at the hand-over, then goes to every other.
        fn drain(&mut self, i: usize) {
            while let Some(f) = self.q[i].pop_front() {
                let stale = self.c[i].stale(&f);
                if !self.c[i].sendable(&f) {
                    continue;
                }
                self.stale_sent += usize::from(stale);
                for o in (0..self.c.len()).filter(|o| *o != i) {
                    if self.behind == Some(o) && i == 0 {
                        self.late[o].push(f.clone());
                    } else {
                        self.deliver(o, &f);
                    }
                }
            }
        }
        fn drain_all(&mut self) {
            while self.q.iter().any(|q| !q.is_empty()) {
                for i in 0..self.c.len() {
                    self.drain(i);
                }
            }
        }
        fn admit(&mut self, who: usize) {
            let fp = self.c[who].fingerprint();
            let Some(Ev::Knock { id, .. }) = self.ev[0].iter().rev().find(|e| matches!(e, Ev::Knock { fp: f, .. } if *f == fp)).cloned() else { panic!("no knock") };
            let (out, ev) = self.c[0].admit(&id);
            self.ev[0].extend(ev);
            self.put(0, out);
        }
        fn knock(&mut self, fragment: &str) -> usize {
            let mut j = Client::join(&v5::parse_invite(fragment).unwrap(), "").unwrap();
            let hello = j.hello().unwrap();
            let i = self.add(j);
            self.q[i].push_back(hello);
            self.drain(i);
            i
        }
    }
    let (c, fragment) = Client::create("").unwrap();
    let mut r = Room { c: vec![], ev: vec![], q: vec![], late: vec![], purged: vec![], stale_sent: 0, behind: None };
    r.add(c);
    for _ in 0..2 {
        let i = r.knock(&fragment);
        r.admit(i);
        r.drain_all();
    }
    let (a, l) = (1, 2);
    let n1 = r.knock(&fragment);
    let n2 = r.knock(&fragment);
    r.behind = Some(l);
    r.admit(n1);
    // The creator's frames of the first view are held aside, out of the queue the purge sees, while it admits n2; then those still valid go back.
    let first_view: Vec<Vec<u8>> = r.q[0].drain(..).collect();
    r.admit(n2);
    let stale: Vec<bool> = first_view.iter().map(|f| r.c[0].stale(f)).collect();
    assert!(stale.iter().any(|s| *s), "the creator's Keys of the first view are stale");
    for (f, _) in first_view.iter().zip(&stale).filter(|(_, s)| **s) {
        assert!(!r.c[0].sendable(f), "a stale Keys frame that escaped the purge is refused at the hand-over");
    }
    for (f, _) in first_view.into_iter().zip(stale).rev().filter(|(_, s)| !*s) {
        r.q[0].push_front(f);
    }
    r.drain(0);
    r.drain_all();
    r.behind = None;
    for f in std::mem::take(&mut r.late[l]) {
        r.deliver(l, &f);
    }
    r.drain_all();
    let members = [0, a, l, n1, n2];
    for &i in &members {
        let text = format!("first from {i}");
        let f = r.c[i].send(&text).unwrap();
        r.put(i, f);
        r.drain_all();
    }
    let missing: Vec<String> = members.iter().flat_map(|&i| members.iter().filter(move |&&o| o != i).map(move |&o| (i, o)))
        .filter(|&(i, o)| !r.ev[i].iter().any(|e| matches!(e, Ev::Msg { text, .. } if *text == format!("first from {o}"))))
        .map(|(i, o)| format!("{i}<-{o}")).collect();
    assert!(r.purged[a] > 0, "a member's Keys of the first view are purged: {:?}", r.purged);
    assert_eq!(r.stale_sent, 0, "no stale Keys reaches a socket");
    assert!(missing.is_empty(), "every member reads every other's first text; missing {missing:?}");
}
