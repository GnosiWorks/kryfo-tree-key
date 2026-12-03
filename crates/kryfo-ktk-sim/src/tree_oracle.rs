//! the stage 2 oracle: what a device can derive from every key it ever held and every rekey the relays
//! carry, tried with the core's own opens. keys are tagged by height above the leaves and index, which a
//! grow does not change.

use crate::check::short;
use crate::tree::{Ep, TreeWorld};
use kryfo_ktk::epoch::{EpochKeys, Key, history_secret, open_history_link, open_voided_link, tick_n};
use kryfo_ktk::tree::{History, Mode, level};
use kryfo_ktk::types::{Cid, Er, Id};
use kryfo_ktk::wrap::KIND_REKEY;
use std::collections::{BTreeMap, BTreeSet};

/// (height above the leaves, index in its level)
pub type Tag = (u8, u32);

/// keys a device or keeper held: tag, key, the period it held it at
pub type Held = Vec<(Tag, Key, u32)>;

pub fn tag(depth: u8, v: u32) -> Tag {
    let l = level(v);
    ((u32::from(depth) - l) as u8, v - (1 << l))
}

/// epochs whose root a device reaches (with the first period it holds it at), and, with history on,
/// epochs whose content key it reaches through history and voided links
pub struct Know {
    pub roots: BTreeMap<Id, u32>,
    pub cks: BTreeSet<Id>,
}

/// every epoch's ancestors, itself included
pub fn ancestors(eps: &BTreeMap<Id, Ep>, order: &[Id]) -> BTreeMap<Id, BTreeSet<Id>> {
    let mut out: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    for id in order {
        let mut s = out.get(&eps[id].prev).cloned().unwrap_or_default();
        s.insert(*id);
        out.insert(*id, s);
    }
    out
}

fn descendants(anc: &BTreeMap<Id, BTreeSet<Id>>, order: &[Id], e: &Id) -> BTreeSet<Id> {
    order.iter().filter(|x| anc[*x].contains(e)).copied().collect()
}

fn root_is(cid: &Cid, ep: &Ep, k: &Key, q: u32) -> bool {
    if q <= ep.period {
        *tick_n(cid, k, ep.period - q).expect("tick") == ep.root
    } else {
        *tick_n(cid, &ep.root, q - ep.period).expect("tick") == *k
    }
}

fn add(keys: &mut BTreeMap<Tag, Vec<(Key, u32)>>, t: Tag, k: Key, q: u32) -> bool {
    let v = keys.entry(t).or_default();
    if v.contains(&(k, q)) {
        return false;
    }
    v.push((k, q));
    true
}

pub fn closure(w: &TreeWorld, init: &[(Tag, Key, u32)]) -> Know {
    let cid = &w.cid;
    let mut keys: BTreeMap<Tag, Vec<(Key, u32)>> = BTreeMap::new();
    for (t, k, q) in init {
        add(&mut keys, *t, *k, *q);
    }
    let mut roots = BTreeMap::new();
    let mut opened: BTreeSet<(usize, u32)> = BTreeSet::new();
    loop {
        let mut grew = false;
        for (n, id) in w.order.iter().enumerate() {
            let ep = &w.eps[id];
            // deepest children first, so a parent opened here opens its own parent in the same pass
            for wr in ep.wraps.iter().rev() {
                if opened.contains(&(n, wr.child)) {
                    continue;
                }
                let Some(cands) = keys.get(&tag(ep.depth, wr.child)) else {
                    continue;
                };
                let mut got = None;
                for (k, q) in cands.iter().filter(|x| x.1 <= ep.period) {
                    let u = tick_n(cid, k, ep.period - q).expect("tick");
                    if let Ok(x) = wr.open(&u, &ep.salt, cid, KIND_REKEY, &ep.prev) {
                        got = Some(*x);
                        break;
                    }
                }
                if let Some(x) = got {
                    opened.insert((n, wr.child));
                    grew |= add(&mut keys, tag(ep.depth, wr.child / 2), x, ep.period);
                }
            }
            if !roots.contains_key(id)
                && let Some(v) = keys.get(&(ep.depth, 0))
                && let Some((_, q)) = v.iter().find(|(k, q)| root_is(cid, ep, k, *q))
            {
                roots.insert(*id, (*q).max(ep.period));
            }
        }
        if !grew {
            break;
        }
    }
    let mut cks = BTreeSet::new();
    if w.history == History::On {
        let mut stack: Vec<(Id, Key)> = Vec::new();
        for id in roots.keys() {
            let ep = &w.eps[id];
            cks.insert(*id);
            stack.push((*id, *history_secret(&ep.root, &ep.salt, cid, &ep.prev)));
        }
        let mut seen = BTreeSet::new();
        while let Some((id, hs)) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            let ep = &w.eps[&id];
            // a repair's voided epoch items open under its history secret, so whoever walks the chain to the
            // repair reads the voided epochs too
            for item in &ep.voided {
                if let Ok((v, _, h2)) = open_voided_link(&hs, &ep.salt, cid, item) {
                    cks.insert(v);
                    stack.push((v, *h2));
                }
            }
            if let Some(link) = &ep.link
                && let Ok((_, h2)) = open_history_link(&hs, cid, &ep.prev, link)
            {
                cks.insert(ep.prev);
                if w.eps.contains_key(&ep.prev) {
                    stack.push((ep.prev, *h2));
                }
            }
        }
    }
    Know { roots, cks }
}

/// history on: from a root, every history link back to the first keying. returns the links walked
pub fn walk(w: &TreeWorld, from: &Id, root: &Key) -> Result<usize, String> {
    let cid = &w.cid;
    let ep = &w.eps[from];
    let er = Er {
        epoch: *from,
        period: 0,
    };
    if *EpochKeys::derive(root, cid, &er).content != ep.ck {
        return Err("the joiner's content key is not the keeper's".into());
    }
    let mut hs = *history_secret(root, &ep.salt, cid, &ep.prev);
    if hs != ep.hs {
        return Err("the joiner's history secret is not the keeper's".into());
    }
    for item in &ep.voided {
        match open_voided_link(&hs, &ep.salt, cid, item) {
            Ok((v, ck, h2)) if *ck == w.eps[&v].ck && *h2 == w.eps[&v].hs => {}
            _ => return Err("a voided link does not give its epoch".into()),
        }
    }
    let mut cur = *from;
    let mut n = 0;
    loop {
        let e = &w.eps[&cur];
        let Some(link) = &e.link else {
            if e.first {
                return Ok(n);
            }
            return Err(format!("{} carries no link", short(&cur)));
        };
        let (ck, h2) = open_history_link(&hs, cid, &e.prev, link)
            .map_err(|x| format!("link of {}: {x:?}", short(&cur)))?;
        let Some(p) = w.eps.get(&e.prev) else {
            return Err(format!("{} links past the first keying", short(&cur)));
        };
        if *ck != p.ck || *h2 != p.hs {
            return Err(format!("link of {} gives another key", short(&cur)));
        }
        hs = *h2;
        cur = e.prev;
        n += 1;
    }
}

/// the end of a run: removal (5, pooled too), the read fence after a repair (21), history-off joiners (6)
pub fn check_end(w: &mut TreeWorld) {
    let mut fails: Vec<(&'static str, String)> = Vec::new();
    let mut stats: Vec<(&'static str, u64)> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    {
        let w: &TreeWorld = w;
        let anc = ancestors(&w.eps, &w.order);
        let mut pool: Vec<(Tag, Key, u32)> = Vec::new();
        let mut pool_forb: Option<BTreeSet<Id>> = None;
        let mut pooled = 0;
        for (i, s) in w.stints.iter().enumerate() {
            if s.ends.is_empty() {
                continue;
            }
            // a joiner the second keeper let in holds what that keeper hands out, which reads the
            // keeper's branch as the second keeper's own state does until the repair (21). its own
            // branch's removals and the repairs count
            let thief = s.packet.as_ref().is_some_and(|p| p.who == 1);
            let forb: BTreeSet<Id> = s
                .ends
                .iter()
                .filter(|e| !thief || w.repairs.contains(e) || w.eps[*e].who == 1)
                .flat_map(|e| descendants(&anc, &w.order, e))
                .collect();
            let k = closure(w, &s.know);
            let hit: Vec<&Id> = forb
                .iter()
                .filter(|e| k.roots.contains_key(*e) || k.cks.contains(*e))
                .collect();
            if let Some(first) = hit.first() {
                fails.push((
                    "5 removal works",
                    format!(
                        "device {} (stint {i}) opens {} epochs after it left, first {}",
                        s.dev,
                        hit.len(),
                        short(first)
                    ),
                ));
            }
            stats.push(("removed devices checked", 1));
            pool.extend_from_slice(&s.know);
            pooled += 1;
            pool_forb = Some(match pool_forb {
                None => forb,
                Some(p) => p.intersection(&forb).copied().collect(),
            });
        }
        if pooled >= 2
            && let Some(forb) = pool_forb.filter(|f| !f.is_empty())
        {
            let k = closure(w, &pool);
            let n = forb
                .iter()
                .filter(|e| k.roots.contains_key(*e) || k.cks.contains(*e))
                .count();
            if n > 0 {
                fails.push((
                    "5 removal works",
                    format!("{pooled} removed devices pooled open {n} epochs none of them is in"),
                ));
            }
            stats.push(("pooled removal checks", 1));
        }
        for (know, rep) in &w.copies {
            let Some(r) = rep else { continue };
            let k = closure(w, know);
            let n = descendants(&anc, &w.order, r)
                .iter()
                .filter(|e| k.roots.contains_key(*e) || k.cks.contains(*e))
                .count();
            if n > 0 {
                fails.push((
                    "21 read fence",
                    format!(
                        "the second keeper's state opens {n} epochs from the repair {}",
                        short(r)
                    ),
                ));
            }
            stats.push(("read fence checks", 1));
        }
        if w.history == History::Off {
            let mut out = (Vec::new(), Vec::new(), Vec::new());
            joiners(w, &mut out);
            fails.append(&mut out.0);
            stats.append(&mut out.1);
            notes = out.2;
        }
    }
    for n in notes {
        w.note_log(n);
    }
    for (inv, d) in fails {
        w.fail(inv, d);
    }
    for (k, n) in stats {
        *w.stats.entry(k).or_insert(0) += n;
    }
}

/// history off: a joiner opens of the posts before its join exactly the last 50 the keeper read, plus,
/// in a public tree, posts of its join epoch in its own period (a public joiner holds the current path;
/// a join in a period that had a rekey goes into a path rekey, so no earlier epoch of the period opens)
type Notes = (Vec<(&'static str, String)>, Vec<(&'static str, u64)>, Vec<String>);

fn joiners(w: &TreeWorld, out: &mut Notes) {
    let (fails, stats, notes) = (&mut out.0, &mut out.1, &mut out.2);
    for (i, s) in w.stints.iter().enumerate() {
        let Some(pk) = s.packet.as_ref().filter(|p| !p.resent) else {
            continue;
        };
        let want: BTreeSet<usize> = pk.want.iter().copied().collect();
        let got: BTreeSet<usize> = pk.post_keys.iter().copied().collect();
        let before: Vec<usize> = (0..w.posts.len())
            .filter(|&n| w.posts[n].time < pk.time)
            .collect();
        let readable = before
            .iter()
            .filter(|&&n| w.eps[&w.posts[n].epoch].who == pk.who)
            .count();
        if got != want {
            fails.push((
                "6 history off joiners",
                format!(
                    "stint {i}: the packet carries {} post keys, the last {} are {}",
                    got.len(),
                    crate::tree::POST_KEYS,
                    want.len()
                ),
            ));
            continue;
        }
        let init: Vec<(Tag, Key, u32)> = s.know.iter().take(pk.keys.len()).copied().collect();
        let k = closure(w, &init);
        let mut derived = 0;
        let mut earlier = 0;
        let mut outside = 0;
        let mut first = None;
        for &n in &before {
            let p = &w.posts[n];
            let derive = k.roots.get(&p.epoch).is_some_and(|q| *q <= p.period);
            let opens = got.contains(&n) || derive;
            // a public joiner holds the current path, so its own epoch in its own period is open to it. one
            // the second keeper let in during a fork reads the other branch's epochs of that period as the
            // second keeper's own state does, until the repair (21)
            let other_branch = pk.who == 1 && w.eps[&p.epoch].who != pk.who;
            let own_period =
                w.plan.mode == Mode::Public && p.period == pk.period && (p.epoch == pk.epoch || other_branch);
            if derive && !own_period || opens && !want.contains(&n) && !own_period {
                fails.push((
                    "6 history off joiners",
                    format!(
                        "stint {i} (device {}) opens post {n} from before its join (post in {} p{}, join on {} p{})",
                        s.dev,
                        short(&p.epoch),
                        p.period,
                        short(&pk.epoch),
                        pk.period
                    ),
                ));
                break;
            }
            if derive {
                derived += 1;
                if p.epoch != pk.epoch {
                    earlier += 1;
                    first.get_or_insert((n, p.epoch));
                    if !want.contains(&n) {
                        outside += 1;
                    }
                }
            }
            if w.plan.mode == Mode::Public && p.epoch == pk.epoch && p.period == pk.period && !derive {
                fails.push((
                    "4 keys agree",
                    format!("stint {i}: a public joiner cannot open its own epoch's post {n}"),
                ));
                break;
            }
        }
        stats.push(("history off joiners checked", 1));
        if readable > crate::tree::POST_KEYS {
            stats.push(("joiner after more than 50 posts", 1));
        }
        if let Some((n, e)) = first {
            notes.push(format!(
                "public joiner stint {i} device {} joins at {} period {}: derives {earlier} posts of earlier \
                 epochs of its period (first post {n} of {}), {outside} outside the last 50",
                s.dev,
                short(&pk.epoch),
                pk.period,
                short(&e)
            ));
        }
        if outside > 0 {
            stats.push(("public joiner opened posts outside the last 50", 1));
        }
        if earlier > 0 {
            stats.push(("public joiner opened an earlier epoch of its period", 1));
        }
        if derived > 0 {
            stats.push(("public joiner opened posts of its period", 1));
        }
    }
}

/// keys of one epoch at a period, for tests
pub fn content_key(w: &TreeWorld, id: &Id, period: u32) -> Key {
    let ep = &w.eps[id];
    let root = tick_n(&w.cid, &ep.root, period - ep.period).expect("tick");
    let er = Er { epoch: *id, period };
    *EpochKeys::derive(&root, &w.cid, &er).content
}
