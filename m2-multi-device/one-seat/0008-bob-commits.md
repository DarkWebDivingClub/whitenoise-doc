# 0008 Bob changes the group (new epoch from another member)

## 1. What this is

Alice is in group G with Bob, in epoch N, on both devices. Bob adds Carol, or refreshes his own key. That is a
commit: epoch N → N+1. This file shows how Alice's MCs follow Bob's commit, which value the RS supplies, and why this
works for both devices, unlike Alice's own commits (0007).

This file describes how it **should** work (the HD-seed design). Today's code is in section 5.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

### What a commit does for the other members

A commit with an **UpdatePath** gives the group fresh secrets (RFC 9420 §7.4-7.6, §12.4.2). The committer picks a
random path secret for each node on its way up the tree, and encrypts each one to the members **on the other side**
of that node. Each member can decrypt exactly one of them, derive the ones above it, and get the same `commit_secret`.
From `commit_secret` and the old epoch's `init_secret` everyone computes the new epoch (§8):

```
joiner_secret = ExpandWithLabel(Extract(init_secret_N, commit_secret), "joiner", GroupContext_N+1)
epoch_secret  → encryption secret, exporter secret (next kind-445 key), init_secret_N+1, ...
```

Example with two members:

```
        1 (root)
      /    \
  0 Alice  2 Bob
```

Bob's way up is node 1. The other side of node 1 is Alice's leaf, so Bob encrypts the root's path secret to **Alice's
leaf encryption key**. In bigger groups the ciphertext can also be for a parent node above Alice, whose private key
Alice derived from an earlier commit.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s) |
| **Bob** | Bob's MC (his RS is not drawn) |
| **E** | Alice's leaf encryption key in G (E0 from her key package in 0003, or a newer one from her own commits) |

Every arrow is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in the MC).

## 3. One device: MC1 follows Bob's commit

### 3.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    participant Bob
    Note over MC1,Bob: epoch N
    Bob->>Bob: MLS: commit {Add(Carol)} + UpdatePath, signed by Bob
    Bob->>Relay: EVENT kind 445 (outer key of epoch N)
    Bob->>Relay: EVENT kind 1059 Welcome for Carol
    Relay-->>MC1: kind 445
    MC1->>MC1: Nostr: ChaCha20 decrypt with the epoch N transport key
    MC1->>MC1: MLS: PublicMessage: verify Bob's signature and membership tag
    MC1->>MC1: MLS: UpdatePath entry for my side: HPKE ciphertext to E
    MC1->>RS1: NIP-46 mls_hpke_dh(E, kem_output)
    RS1-->>MC1: DH shared secret
    MC1->>MC1: MLS: finish HPKE: path secret of node 1
    MC1->>MC1: MLS: derive node keys, commit_secret, epoch N+1
    MC1->>MC1: MLS: check confirmation tag, merge
    Note over MC1: epoch N+1, tree [Alice, Bob, Carol], every chain at generation 0
```

### 3.2 The message

**Nostr kind 445:** the same envelope as in 0004 section 3.2, wrapped with the **epoch N** transport key (the epoch the
commit starts from).

**MLS `PublicMessage`** (RFC 9420 §6.2). MDK sends commits and proposals unencrypted at the MLS level; only
application messages are `PrivateMessage` (MDK `cgka-engine/src/wire_format.rs:5-29`). The kind-445 layer is the only
encryption around it.

| Field | Value | Why |
|---|---|---|
| `group_id`, `epoch` | G, N | |
| `sender` | member, Bob's leaf | |
| `authenticated_data` | empty today | 0007-fix uses it |
| `content` | `Commit {proposals: [Add(Carol)], path: UpdatePath}` | |
| `signature` | by Bob's MLS key | anyone in the group can check it was Bob |
| `confirmation_tag` | MAC with the epoch N+1 confirmation key | proves Bob computed the same epoch N+1 |
| `membership_tag` | MAC with the epoch N membership key | proves the sender is a member of epoch N |

**`UpdatePath`** (§7.6):

| Field | Value |
|---|---|
| `leaf_node` | Bob's new leaf: new encryption key, signed by Bob |
| `nodes[]` | for each node on Bob's way up: its new public key, and the path secret encrypted to every member on the other side (one HPKE ciphertext per key in the "resolution" of that side) |

New members added in the same commit (Carol) are skipped: they get their path secret in the Welcome.

### 3.3 Which values come from where

| Value | Comes from | Call |
|---|---|---|
| Transport key of epoch N | MC1's epoch N state | — |
| Bob's signature check | Bob's public key in the tree | — |
| DH for the ciphertext to E | **RS**, if E is Alice's leaf key and E is RS-held | `mls_hpke_dh` (whitenoise-doc `key-management/key-management-overview.md:243`, :267) |
| Ciphertext to a parent node above Alice | MC1, with the node's private key it derived from an earlier path secret | — |
| `commit_secret`, epoch N+1 | MC1, derived | — |

[open] Whether E is RS-held: the design lists an `enc` derivation index (`mls_hpke_pubkey_at`,
`key-management-overview.md:242`), but the leaf key in a key package is random in OpenMLS today (0001, table "leaf
node", `encryption_key`).

## 4. Device 2 updates its state

### 4.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    Note over MC1,MC2: both: epoch N, same tree, same node keys
    Relay-->>MC1: kind 445 commit from Bob
    Relay-->>MC2: the same kind 445
    MC1->>RS1: NIP-46 mls_hpke_dh(E, kem_output)
    MC2->>RS2: NIP-46 mls_hpke_dh(E, kem_output)
    RS1-->>MC1: DH shared secret
    RS2-->>MC2: the same DH shared secret
    MC1->>MC1: MLS: path secret, commit_secret, epoch N+1
    MC2->>MC2: MLS: path secret, commit_secret, epoch N+1
    Note over MC1,MC2: both: epoch N+1, same exporter secret
```

### 4.2 The message

The same kind-445 event. Bob encrypted to Alice's **leaf**, and both MCs are that leaf, so the one ciphertext serves
both. Nothing is sent to MC2 separately.

### 4.3 How the values are restored

| Value MC2 needs | How | RS? |
|---|---|---|
| Epoch N state (transport key, tree, `init_secret_N`) | its own, if it followed every earlier commit | no |
| Path secret, if encrypted to E | the same DH as MC1 | `mls_hpke_dh` |
| Path secret, if encrypted to a parent node | the node's private key, derived from an earlier path secret both MCs got | no |
| Epoch N+1 | derived | no |

**A commit from another member is just a message both devices read.** It works as long as both MCs were in the
same state at epoch N. That depends on 0003 (both joined) and 0007 (both followed Alice's own commits). One own
commit that MC2 missed breaks this scenario too: MC2 lacks `init_secret_N` and the new parent node keys.

## 5. How it is today

E's private key is random, on the device that made the key package (0001, 0003). Bob's ciphertext to E can only be
opened there.

```mermaid
sequenceDiagram
    participant MC1
    participant MC2
    participant Relay
    Relay-->>MC1: kind 445 commit from Bob
    MC1->>MC1: MLS: decrypt with local E ✅ epoch N+1
    Relay-->>MC2: the same commit
    MC2->>MC2: MLS: no private key for E ❌
    Note over MC2: (only if MC2 was in G at all: today it can't join, 0003)
```

| | Today (M1) | HD-seed design, E RS-held |
|---|---|---|
| MC2 follows Bob's commit | ❌ | ✅ if MC2 was in sync at epoch N |

## 6. Order

- **The commit splits the stream.** Messages of epoch N are read with epoch N keys, later ones with N+1. A message of
  epoch N that arrives after the commit is still readable: MDK keeps 5 past epochs (`DEFAULT_MAX_PAST_EPOCHS`,
  `cgka-engine/src/wire_format.rs:46`).
- **Competing commits.** If Bob and Carol both commit on epoch N, the group splits until every member picks the same
  one. MDK has a deterministic rule for this, "branch selection": the longer valid branch wins; between equals, an
  ordering key of (source epoch, privileged before ordinary commits, committer identity, digest) decides (MDK
  `cgka-engine/AGENTS.md` "Fork resolution and branch-relative peel", `cgka-engine/src/convergence.rs`). Messages sent
  on the losing branch are kept as invalidated entries (`storage-sqlite/src/app/timeline.rs:2873-2876`).
- **For one seat** [analysis]: MC1 and MC2 run the same rule on the same stored events, so they pick the same winner,
  **if** they have the same events. A device that missed one of the competing commits may choose differently until
  it fetches it.

## 7. Result

| Today (M1) | HD-seed design |
|---|---|
| ❌ only the device holding E follows | ✅ if E is RS-held and both MCs were in sync at epoch N |

## 8. Test cases

1. Bob commits: MC1 and MC2 reach N+1 with the same exporter secret (compare hashes).
2. Bob and Carol commit on N within a second: MC1 and MC2 pick the same winner.
3. Bob sends a message in epoch N, then commits; the relay delivers the commit first: the message is still readable
   on both devices.
4. Count RS requests per commit received: 1 × `mls_hpke_dh` per device when the ciphertext is for Alice's leaf, 0 when
   it is for a parent node.
5. MC2 misses one of Alice's own commits (0007), then Bob commits: MC2 can't follow.

## 9. Code references

Checked 16 Dec 2026 against MDK [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c:

| What | Path |
|---|---|
| Commits as `PublicMessage`, app messages as `PrivateMessage` | `crates/cgka-engine/src/wire_format.rs:5-29`, :91 |
| 5 past epochs | `crates/cgka-engine/src/wire_format.rs:46` |
| Branch selection | `crates/cgka-engine/AGENTS.md` "Fork resolution and branch-relative peel", `crates/cgka-engine/src/convergence.rs` |
| Invalidated messages kept | `crates/storage-sqlite/src/app/timeline.rs:2873-2876` |

RS methods: [`../../key-management/key-management-overview.md`](../../key-management/key-management-overview.md).
