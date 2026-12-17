# 0002 Alice creates a group with Bob

## 1. What this is

Alice, on device 1, creates a group "Lunch" and adds Bob. This file shows what MC1 builds, what it publishes, which
values come from the RS, and why device 2 can't follow: **creating a group publishes nothing that Alice's own seat
can read.**

This file describes the HD-seed design plus today's MDK behaviour (MDK 4768ef1c). Today's differences are in section 5.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

### How an MLS group starts

An MLS group starts with **one member at epoch 0** (RFC 9420 §11). The creator picks the group id and makes the
epoch-0 secrets alone, at random. Nobody else is involved yet. Adding the first members is a normal commit with `Add`
proposals (epoch 0 → 1) plus a Welcome for each new member (0003 explains the Welcome).

MDK does one thing differently from a normal add: at creation it applies epoch 0 and the founding commit **locally**
and publishes **only the Welcomes**. No kind-445 commit goes to the relay (`SendResult::FoundingGroupCreated`,
MDK `cgka-engine/AGENTS.md` "Design deviations" 2; the commit output is dropped at
`cgka-engine/src/group_lifecycle.rs:777-781`). The new members don't need the commit: the Welcome gives them epoch 1.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, a NIP-46 remote signer. Forwards every request to KeyMaster on Alice's phone. Both reach the **same** KeyMaster |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s) |
| **Bob** | Bob's MC (his RS is not drawn) |
| **G** | the new group's MLS group id |
| **ps0** | the first path secret of the founding commit (see 0007-fix for the term) |

Every arrow is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in the MC).

## 3. One device: MC1 creates "Lunch"

### 3.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    participant Bob
    MC1->>Relay: REQ kind 30443, author bob_npub
    Relay-->>MC1: Bob's key package KPb (init key Ib)
    MC1->>MC1: MLS: MlsGroup::new: random group id G, random epoch-0 secrets, tree [Alice]
    MC1->>MC1: MLS: commit Add(Bob) + UpdatePath (ps0 random), epoch 0 to 1
    MC1->>RS1: NIP-46 mls_sign(commit)
    RS1-->>MC1: signature (Ed25519, S)
    MC1->>MC1: MLS: Welcome for Bob: GroupSecrets encrypted to Ib, GroupInfo signed
    MC1->>RS1: NIP-46 mls_sign(GroupInfo)
    RS1-->>MC1: signature
    MC1->>MC1: MLS: merge: epoch 1, tree [Alice, Bob]. Commit not published
    MC1->>MC1: Nostr: rumor kind 444 {e = KPb event id, base64 Welcome}
    MC1->>RS1: NIP-46 nip44_encrypt(bob_npub, rumor)
    RS1-->>MC1: seal content
    MC1->>RS1: NIP-46 sign_event(kind 13 seal)
    RS1-->>MC1: seal signature (Schnorr, Alice's Nostr key)
    MC1->>MC1: Nostr: gift wrap kind 1059 {p = bob_npub}, throwaway key
    MC1->>Relay: EVENT kind 1059 (to Bob's inbox)
    Relay-->>Bob: gift wrap
    Note over Bob: joins epoch 1 (as in 0003)
    Note over MC1: state: G, epoch 1, tree [Alice, Bob], chains at generation 0
```

### 3.2 The messages

**What is published: one gift wrap per new member.** The three layers are the same as in 0003 section 3.2, with
Alice as sender and Bob as receiver: the seal is signed by **Alice's** Nostr key and encrypted to bob_npub, the wrap's
`p` tag is bob_npub.

**What is not published:** the founding commit. It exists only inside MC1, and in the Welcome's transcript hash.

**What the Welcome carries** (RFC 9420 §12.4.3.1, fields as in 0003):

| Field | Value |
|---|---|
| `secrets[0]` | for KPb: HPKE to Bob's init key Ib, with `joiner_secret` and the `path_secret` Bob needs |
| `GroupInfo` | group id G, epoch 1, the tree [Alice, Bob], Marmot group data ("Lunch", admins), signed by Alice's MLS key S |

### 3.3 Which values come from where

| Value | Comes from | Call |
|---|---|---|
| Group id G | MC1, random (`MlsGroup::new`, `group_lifecycle.rs:678`) | — |
| Epoch-0 secrets | MC1, random | — |
| ps0 and the founding commit's path | MC1, random. MDK uses `add_members`, which always includes a path (`group_lifecycle.rs:777`) | — |
| Alice's new leaf key in the path | [open] random in OpenMLS today; from the RS in the HD-seed design | — |
| Signatures on commit and GroupInfo | **RS**, key S | `mls_sign` |
| Seal encryption and signature | **RS**, Alice's Nostr key | `nip44_encrypt`, `sign_event` |
| Epoch-1 secrets | MC1, derived from the epoch-0 secrets and ps0 | — |

Everything that defines the group (G, epoch-0 secrets, ps0) is **local randomness on MC1**. The RS only signs.

## 4. Device 2 updates its state

### 4.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    MC1->>Relay: EVENT kind 1059 {p = bob_npub}
    MC2->>Relay: REQ kind 1059, #p = alice_npub
    Relay-->>MC2: nothing new: the wrap is for Bob
    MC2->>Relay: REQ kind 445 for its known groups
    Relay-->>MC2: nothing for G: MC2 doesn't know G's transport id, and no commit was published
    Note over MC2: ❌ MC2 doesn't know group G exists
    Note over RS2: not called
```

### 4.2 The message

There is no message for MC2:

- The gift wrap is encrypted to **Bob's** Nostr key. RS2 can't open it, and the `p` tag isn't Alice's.
- No kind-445 commit was published. Even if one were (older MDK, or a later commit in G), it is wrapped with the
  epoch-0 exporter key, which only MC1 has, and tagged with G's transport id, which MC2 doesn't know.
- Inside, it would be a commit from Alice's own leaf, with no path secret for her (0007).

### 4.3 How the values are restored

| Value MC2 needs | Can it get it? | Why not |
|---|---|---|
| That G exists, its id | ❌ | random on MC1, never published to Alice |
| Epoch-0 secrets | ❌ | random on MC1, never sent |
| Epoch-1 secrets, tree | ❌ | only in Bob's Welcome, encrypted to **Bob's** init key |
| Alice's new leaf key | ⚠️ from the RS in the HD-seed design, but useless without the rest | — |

**This is worse than 0001:** there MC2 had a signal to read (the key package on the relay). Here it has **no signal
at all**. The HD-seed design moves the long-term keys to the RS, but the **group secrets** (group id, epoch-0 secrets,
path secrets) stay random and local.

### 4.4 Ways to fix

| Fix | Idea | Cost |
|---|---|---|
| 1. Welcome to the own seat | MC1 adds a second gift wrap, to **alice_npub**, with a Welcome encrypted to one of Alice's RS-held init keys. MC2 reads it like any invite (0003), the RS opens it, MC2 gets G, epoch 1 and the tree | OpenMLS makes Welcomes only for leaves being **added**; a Welcome for a leaf already in the tree needs a patch on both sides [analysis]. One extra gift wrap per group |
| 2. Self-path-secret blob | Publish the founding commit with the `SelfPathSecret` from [0007-fix](0007-fix-self-path-secret.md). Doesn't help alone: MC2 still lacks G, the epoch-0 secrets and the outer key to even find and open the commit | Needs fix 1 or 3 anyway |
| 3. Group secrets from the RS | Group id and epoch-0 secrets derived on KeyMaster from (account, group counter). MC2 can compute epoch 0, find the commit, and with 0007-fix follow to epoch 1 | New RS method; the relay must say which counter values are in use (as with HPKE indexes in 0001) [analysis] |

For comparison: MDK's own multi-device mode solves this with **sibling Welcomes**. Each device is a separate leaf,
and at creation the creator also adds its account's other devices and sends them Welcomes inside a private "device
group" (MDK `cgka-engine/src/group_lifecycle.rs:693-711`, `own_account_devices.rs:18-23`). That is fix 1 for a
two-seat account.

## 5. How it is today

The same as section 4: MC2 never hears of the group. Today there is one more gap: Alice's leaf key and init keys are
random on MC1 too (0001 section 5), so even fix 1 wouldn't work until the HD-seed design is in place.

| | Today (M1) | HD-seed design | HD-seed + fix 1 or 3 |
|---|---|---|---|
| MC2 knows G | ❌ | ❌ | ✅ [analysis] |

## 6. Order

Nothing to order between MC1 and MC2, because MC2 sees nothing. With fix 1, the own-seat Welcome must reach MC2
before MC2 tries to read G's kind-445 events; with fix 3, MC2 must process G's commits in order from epoch 0.

## 7. Result

| Today (M1) | HD-seed design |
|---|---|
| ❌ MC2 never hears of the group | ❌ same: the design fixes keys, not group secrets |

## 8. Test cases

1. MC1 creates G with Bob: check the relay. Expect exactly one kind-1059 event (`p` = Bob) and no kind 445.
2. MC2 online the whole time: G never appears on MC2.
3. Bob sends a message in G: MC2 receives a kind-445 event it can't place (unknown `h` tag) [analysis: only if MC2
   subscribes to all kind 445, which it doesn't].
4. With fix 1: MC2 joins G from the own-seat Welcome, same exporter secret as MC1 and Bob.

## 9. Code references

Checked 16 Dec 2026 against MDK [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c:

| What | Path |
|---|---|
| Founding creation publishes only Welcomes | `crates/cgka-engine/AGENTS.md` "Design deviations" 2; `crates/traits/src/engine.rs` `SendResult` |
| `MlsGroup::new`, `add_members` at creation | `crates/cgka-engine/src/group_lifecycle.rs:668-688`, :777-781 |
| Sibling Welcomes (MDK multi-device) | `crates/cgka-engine/src/group_lifecycle.rs:693-711`, `crates/cgka-engine/src/own_account_devices.rs` |
