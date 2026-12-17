# 0003 Bob invites Alice

## 1. What this is

Bob has a group G and adds Alice. Alice is logged in on both devices (0001): key packages KP0 (init key I0) and KP1
(init key I1) are on the relay. Bob picks one of them, KP0 here. This file shows how the invite reaches Alice, which
values the RS supplies to open it, and how **both** MCs compute the same group state from the one invite, without
talking to each other.

This file describes how it **should** work (the HD-seed design). Today's code is in section 5.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

### What a Welcome is

Joining an MLS group takes two messages from the member who adds you (RFC 9420 §12.4.3):

- A **commit** with an `Add` proposal, sent to the group. It moves the group from epoch N-1 to epoch N and puts the
  new member's leaf (from the key package) into the tree. The new member can't read it: it isn't in the group yet.
- A **Welcome**, sent only to the new member. It carries the secret the new member needs to compute epoch N
  (`joiner_secret`), encrypted to the **init key** of the key package it was added with, plus the group's public state
  (`GroupInfo`: group id, epoch, the tree, the adder's signature).

So the init key exists for one purpose: to open one Welcome. Whoever can use the init key's private part joins.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, a NIP-46 remote signer. Holds no user keys: it forwards every request to KeyMaster on Alice's phone. Both reach the **same** KeyMaster |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS). Builds and holds Alice's MLS state |
| **Relay** | Nostr relay(s), including Alice's inbox relay |
| **Bob** | Bob's MC (his RS is not drawn) |
| **I0** | the init key in KP0. Public part in KP0; private part behind the RS, HPKE index 0 (0001) |
| **E0** | the leaf encryption key in KP0. Becomes Alice's leaf key in G |

Every arrow is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in the MC).

## 3. One device: MC1 joins

### 3.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    participant Bob
    Bob->>Relay: REQ kind 30443, author alice_npub
    Relay-->>Bob: KP0 (init key I0)
    Bob->>Bob: MLS: commit Add(Alice) on epoch N-1, Welcome encrypted to I0
    Bob->>Relay: EVENT kind 445 commit (to the group, Alice can't read it)
    Bob->>Relay: EVENT kind 1059 gift wrap {p = alice_npub}
    MC1->>Relay: REQ kind 1059, #p = alice_npub
    Relay-->>MC1: gift wrap
    MC1->>RS1: NIP-46 nip44_decrypt(wrap pubkey, wrap content)
    RS1-->>MC1: seal (kind 13, signed by Bob)
    MC1->>MC1: Nostr: verify seal signature = Bob
    MC1->>RS1: NIP-46 nip44_decrypt(bob_npub, seal content)
    RS1-->>MC1: rumor kind 444 {e = KP0 event id, base64 Welcome}
    MC1->>MC1: MLS: Welcome entry for KP0's KeyPackageRef
    MC1->>RS1: NIP-46 mls_hpke_decap(I0, kem_output)
    RS1-->>MC1: DH shared secret
    MC1->>MC1: MLS: finish HPKE, GroupSecrets {joiner_secret, path_secret}
    MC1->>MC1: MLS: decrypt GroupInfo, verify Bob's signature, load tree
    MC1->>MC1: MLS: find own leaf (Alice, from KP0), derive node keys from path_secret
    MC1->>MC1: MLS: epoch N secrets from joiner_secret, check confirmation tag
    Note over MC1: state: group G, epoch N, every sender's chain at generation 0
```

### 3.2 The messages

**Nostr layers** (NIP-59, Marmot; MDK `transport-nostr-peeler/src/peeler.rs`, its `AGENTS.md` "Wire invariants"):

| Layer | Kind | Signed by | Content | Tags |
|---|---|---|---|---|
| Gift wrap | 1059 | a throwaway key | NIP-44, throwaway key → alice_npub, of the seal | `p` = alice_npub (the relay delivers it to Alice) |
| Seal | 13 | **Bob's** Nostr key | NIP-44, bob_npub → alice_npub, of the rumor | none |
| Rumor | 444 | not signed | base64 of the MLS Welcome | `e` = KP0's event id, `relays` = where the group's events are |

The relay sees only "something for alice_npub". Only Alice's Nostr key opens the wrap, and the seal shows that Bob
sent it.

**MLS `Welcome`** (RFC 9420 §12.4.3.1):

| Field | Value | Why |
|---|---|---|
| `cipher_suite` | `0x0001` | |
| `secrets[]` | one entry per new member: `new_member` = KP0's KeyPackageRef (a hash), `encrypted_group_secrets` = HPKE to I0 | the joiner finds its entry by its key package |
| `encrypted_group_info` | AEAD with a key from `joiner_secret` | only someone who opened `secrets` can read the group state |

Inside the HPKE ciphertext, **`GroupSecrets`**:

| Field | Value | Why |
|---|---|---|
| `joiner_secret` | from epoch N-1's `init_secret` and the commit secret | with the GroupContext it gives epoch N's `epoch_secret`, and from that every key of epoch N (§8) |
| `path_secret` | the secret of the lowest tree node above both Bob and Alice | lets Alice derive the private keys of the parent nodes she shares with others (§12.4.3.1) |
| `psks` | empty | |

Inside the AEAD, **`GroupInfo`**:

| Field | Value |
|---|---|
| `group_context` | group id G, epoch N, tree hash, transcript hash, extensions (Marmot group data) |
| `extensions` | `ratchet_tree`: the whole public tree. MDK always includes it (`cgka-engine/src/wire_format.rs:82`, `group_lifecycle.rs:661`) |
| `confirmation_tag` | MAC that proves the sender had the same epoch N secrets |
| `signer`, `signature` | Bob's leaf, Ed25519 by Bob's MLS key |

### 3.3 Which values come from where

| Value | Comes from | Call |
|---|---|---|
| Seal and rumor | **RS**, Alice's Nostr key | `nip44_decrypt` ×2 |
| HPKE shared secret for I0 | **RS**, HPKE index 0 | `mls_hpke_decap` (whitenoise-doc `signing-agent/mls-signer-api.md:153-165`) |
| `joiner_secret`, `path_secret` | the Welcome, opened with the shared secret | — |
| Tree, group id, epoch | the Welcome (`GroupInfo`) | — |
| Epoch N secrets, sender chains | MC, derived from `joiner_secret` | — |
| Private key of E0 (Alice's leaf) | [open] the design has an `enc` index for it (`mls_hpke_pubkey_at`, whitenoise-doc `key-management/key-management-overview.md:242`). Not needed to join, needed for Bob's later commits (0008) | — |

The RS returns the **DH result**, not the init key: the private key never leaves KeyMaster. The MC finishes HPKE
(key schedule and AEAD) itself.

## 4. Device 2 updates its state

MC2 reads the same inbox. There is one invite, wrapped to alice_npub, so both MCs get the same gift wrap.

### 4.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    Note over MC1: joined G in epoch N (section 3)
    MC2->>Relay: REQ kind 1059, #p = alice_npub
    Relay-->>MC2: the same gift wrap
    MC2->>RS2: NIP-46 nip44_decrypt ×2 (wrap, then seal)
    RS2-->>MC2: rumor kind 444 {e = KP0 event id}
    MC2->>MC2: MLS: KP0 was published by MC1, not by me
    MC2->>Relay: REQ event id = KP0
    Relay-->>MC2: KP0 (I0 = HPKE index 0)
    MC2->>MC2: MLS: KP0 record with the private part "behind the RS, index 0"
    MC2->>RS2: NIP-46 mls_hpke_decap(I0, kem_output)
    RS2-->>MC2: the same DH shared secret
    MC2->>MC2: MLS: same GroupSecrets, same GroupInfo, same tree
    Note over MC2: state: group G, epoch N, same secrets as MC1
```

### 4.2 The message

The same gift wrap, byte for byte. Nothing is sent to MC2 separately, and MC1 does nothing for MC2. The rumor's `e`
tag tells MC2 which key package Bob used; MC2 fetches it from the relay because it never had it locally.

### 4.3 How the values are restored

| Value MC2 needs | How it gets it | RS? |
|---|---|---|
| The invite | the gift wrap to alice_npub, on the relay | `nip44_decrypt` ×2 |
| KP0 (to match `new_member`) | from the relay, by the `e` tag | no |
| HPKE shared secret for I0 | same index, same KeyMaster | `mls_hpke_decap` |
| `joiner_secret`, tree, epoch N | the Welcome | no |
| Private key of E0 | [open] from the RS too, if E0 is derived there (see 3.3) | [open] |

**Both MCs compute the state from Bob's message.** Neither copies it from the other. This is the first scenario
where one seat clearly works: the same signal read twice gives the same state.

[open] OpenMLS looks up the joining key package in **local storage** (`KeyPackageBundle`). MC2 never created KP0,
so MDK needs a way to store a key package record it fetched, with its private parts as RS handles. KP0 can't be
rebuilt from the tree alone: the tree holds Alice's leaf node, but not the init key.

[analysis] Key packages are single-use (RFC 9420 §16.8). MC1 may mark KP0 used or delete it from the relay after
joining. MC2 must still be able to fetch it, or get the same data from the Welcome's tree plus the init key from the
RS. Deleting KP0 from the relay must wait until both devices have joined, or not happen at all for a seat.

## 5. How it is today

Today only the signature key comes from the RS. I0's private part is random on MC1, so only MC1 can open the Welcome.

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    Relay-->>MC1: gift wrap
    MC1->>RS1: NIP-46 nip44_decrypt ×2
    MC1->>MC1: MLS: open the Welcome with I0 (local private key) ✅ joins
    Relay-->>MC2: the same gift wrap
    MC2->>RS2: NIP-46 nip44_decrypt ×2 ✅ (the Nostr key is on the phone)
    MC2->>MC2: MLS: no key package record for KP0, no private I0 ❌
    Note over MC2: sees an invite it can't accept
```

If Bob had picked KP1 (made by MC2), it would be the other way round. Today the two devices are **two seats** even
before a group exists (0001 section 5).

| | Today (M1) | HD-seed design |
|---|---|---|
| MC2 opens the gift wrap | ✅ | ✅ |
| MC2 opens the Welcome | ❌ only the device that made the key package | ✅ |
| Same state on both | ❌ | ✅ |

## 6. Order

- Both devices start at the same point: epoch N, every sender's chain at generation 0. Nothing to order yet.
- The Welcome can arrive at MC1 and MC2 at different times, even days apart (0010). It stays on the inbox relay
  until it expires, so a late MC2 still joins. It then has to read the group's kind-445 events from epoch N on.
- If Bob commits again before MC2 joins, MC2 joins at epoch N and must then process that commit too (0008).
  MDK keeps 5 past epochs for late messages (`DEFAULT_MAX_PAST_EPOCHS`, `cgka-engine/src/wire_format.rs:46`,
  `canonicalization.rs:21`).

## 7. Result

| Today (M1) | HD-seed design |
|---|---|
| ❌ only the device that made the key package joins | ✅ both join from the same Welcome, independently |

## 8. Test cases

1. MC1 and MC2 both online, Bob invites: both reach epoch N with the same exporter secret (compare hashes).
2. MC2 offline during the invite, online a day later: still joins (the gift wrap stays on the inbox relay).
3. Bob uses KP1 (published by MC2): MC1 still joins.
4. MC1 joins and deletes KP0 from the relay, then MC2 comes online: does MC2 still join? (shows the single-use
   question in 4.3)
5. Count RS requests per join: 2 × `nip44_decrypt` + 1 × `mls_hpke_decap` per device.

## 9. Code references

Checked 16 Dec 2026 against MDK [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c:

| What | Path |
|---|---|
| Gift wrap, rumor kind 444 and its `e` / `relays` tags | `crates/transport-nostr-peeler/src/peeler.rs`, `crates/transport-nostr-peeler/AGENTS.md` |
| Ratchet tree in every Welcome | `crates/cgka-engine/src/wire_format.rs:82`, `crates/cgka-engine/src/group_lifecycle.rs:661` |
| 5 past epochs | `crates/cgka-engine/src/wire_format.rs:46`, `crates/cgka-engine/src/canonicalization.rs:21` |

RS methods: [`../../signing-agent/mls-signer-api.md`](../../signing-agent/mls-signer-api.md),
[`../../key-management/key-management-overview.md`](../../key-management/key-management-overview.md).
