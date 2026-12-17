# 0010 Device 2 was offline and comes back

## 1. What this is

Device 2 was closed for two days. Meanwhile Bob invited Alice to a new group, Bob and device 1 chatted, both made
changes, and device 1 created a group. Device 2 opens and fetches everything at once. This file puts the other
scenarios together: what device 2 can rebuild from the relay alone, in which order it must process it, and where it
gets stuck.

It adds no new mechanism, but it is the best end-to-end test: one script that replays every scenario.

This file describes the HD-seed design plus own-message decryption (as in 0004 section 4). Section 5 covers today.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

### Catching up in MLS

MLS has no "send me the current state" message. A member that was away must process **every commit in order**,
because each epoch is computed from the one before (RFC 9420 §8). Application messages can be read later, but only
while the member still has the keys of their epoch: MDK keeps 5 past epochs (`DEFAULT_MAX_PAST_EPOCHS`,
`cgka-engine/src/wire_format.rs:46`) and, inside an epoch, can jump up to 1000 generations ahead
(`DEFAULT_MAXIMUM_FORWARD_DISTANCE`, `wire_format.rs:57`). The relay is the only memory: what it deleted is gone.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s), including Alice's inbox relay |
| **Bob** | Bob's MC (his RS is not drawn) |

Every arrow is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in the MC).

## 3. One device: an MC catches up

### 3.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    Note over MC1: offline since epoch N in group G
    MC1->>Relay: REQ kind 1059, #p = alice_npub, since last seen
    Relay-->>MC1: new invites (gift wraps)
    MC1->>RS1: NIP-46 nip44_decrypt, mls_hpke_decap (per invite, 0003)
    MC1->>Relay: REQ kind 445, #h = each known group, since last seen
    Relay-->>MC1: events, in the relay's order
    MC1->>MC1: sort: by epoch, the commit at the end of each epoch
    MC1->>MC1: MLS: process one by one (0005, 0008)
    MC1->>RS1: NIP-46 mls_hpke_dh (per commit that encrypts to Alice's leaf, 0008)
    Note over MC1: same state as if it had been online
```

### 3.2 The messages

Nothing new: gift wraps (0003) and kind-445 events (0004, 0008), fetched with a `since` filter instead of live.

### 3.3 Which values come from where

| Value | Comes from | Call |
|---|---|---|
| Invites | RS | `nip44_decrypt`, `mls_hpke_decap` |
| Commits to Alice's leaf | RS | `mls_hpke_dh` |
| Everything else | MC, from the epoch chain | — |

## 4. Device 2 catches up after device 1 was active

### 4.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    Note over MC1: while MC2 was away: Bob's invite to H, Bob's and MC1's messages in G, Bob's commit, MC1's commit, MC1 created group K
    MC2->>Relay: REQ kind 1059 and kind 445, since last seen
    Relay-->>MC2: everything that is still there
    MC2->>RS2: NIP-46 nip44_decrypt, mls_hpke_decap
    MC2->>MC2: Bob's invite to H ✅ joins (0003)
    MC2->>MC2: G, epoch N: Bob's messages ✅ (0005)
    MC2->>MC2: G, epoch N: MC1's messages ✅ if no gaps (0004)
    MC2->>RS2: NIP-46 mls_hpke_dh
    MC2->>MC2: G: Bob's commit ✅ epoch N+1 (0008)
    MC2->>MC2: G: MC1's commit ❌ stuck in N+1 from here (0007)
    Note over MC2: group K: never seen (0002)
```

### 4.2 The messages

The same events MC1 and Bob published. Nothing is sent to MC2 because it was away.

### 4.3 What MC2 rebuilds

| What happened while away | Result | See |
|---|---|---|
| Bob invited Alice | ✅ | 0003 |
| Bob's messages | ✅ | 0005 |
| MC1's messages | ✅ with own-message decryption, ⚠️ gaps lose messages | 0004 |
| Bob's commits | ✅ if E is RS-held | 0008 |
| MC1's commits | ❌ stuck, ✅ with a fix from 0007 | 0007, 0007-fix |
| MC1 created a group | ❌ never seen | 0002 |
| More than 5 epochs passed in a group | ⚠️ messages of the oldest epochs can't be read any more; commits can still be processed in order | — |
| The relay deleted old events | ❌ a missing commit means MC2 can never catch up in that group | — |

## 5. How it is today

Today MC2 isn't in the same seat (0001, 0003): it only catches up on what it would see as a separate client, and
drops MC1's messages as its own echo (0004 section 5).

## 6. Order

Catching up is where order matters most, because the relay delivers everything at once and in its own order:

1. **Group by epoch.** Each event says its epoch in clear in the MLS layer, but the outer kind-445 key depends on the
   epoch, so an MC can only open epoch N+1 events after processing the commit that starts N+1. MDK retries events it
   can't open yet ("deferred peel", MDK `transport-nostr-peeler/AGENTS.md` "Wire invariants").
2. **Inside an epoch:** application messages, then the commit that ends it. If there are competing commits, MDK's
   branch selection picks one (0008 section 6).
3. **Own seat's messages in generation order**, so processing itself creates no gap. The DWDC fork's flag throws away
   skipped keys (0004 section 6).
4. **On screen:** MDK's timeline sort by sender `created_at`, then message id (0005 section 6).
5. **Don't send** in a group until it is caught up (0006), and never in an epoch known to be behind (0007 section 4.4).

[open] How MDK orders a large catch-up batch before processing (by `created_at`, by arrival, or by epoch). The
recovery code fetches oldest first (MDK `storage-sqlite/src/app/recovery_staging.rs:186`, `ORDER BY created_at_seconds,
event_id`).

## 7. Result

The sum of the others: ✅ for everything Bob does, ❌ for anything MC1 committed or created, until 0002 and 0007 are
fixed.

| Today (M1) | HD-seed design | HD-seed + own-message decryption + 0007 fix |
|---|---|---|
| ❌ not one seat | ⚠️ Bob's activity only | ✅ except groups created on MC1 (0002) |

## 8. Test cases

1. MC2 offline, MC1 sends 20 messages, MC2 back: all 20, same order as on MC1.
2. MC2 offline, Bob commits twice and sends in each epoch, MC2 back: all messages, in the right epochs.
3. MC2 offline, MC1 commits once: MC2 stuck (shows 0007).
4. MC2 offline for 7 epochs: which messages are still readable?
5. MC2 offline longer than the relay keeps events: MC2 stuck (shows the relay limit).
6. Full replay: one script runs 0003 → 0010 with MC2 offline in the middle, then compares MC1's and MC2's state
   (epoch, exporter secret hash, message list).

## 9. Code references

Checked 16 Dec 2026 against MDK [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c:

| What | Path |
|---|---|
| 5 past epochs, forward distance 1000 | `crates/cgka-engine/src/wire_format.rs:46`, :57 |
| Deferred peel | `crates/transport-nostr-peeler/AGENTS.md` "Wire invariants" |
| Recovery fetch, oldest first | `crates/storage-sqlite/src/app/recovery_staging.rs:186` |
