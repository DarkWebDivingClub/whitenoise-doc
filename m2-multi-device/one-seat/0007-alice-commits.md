# 0007 Alice changes the group from device 1 (her own commit)

## 1. What this is

Alice is in group G with Bob, in epoch N, on both devices. On device 1 she adds Carol (the same applies when she
removes someone or refreshes her own key). That is a commit from **Alice's own leaf**: epoch N → N+1. Bob and Carol
follow. This file shows why device 2 can't, what that means for the group, and which fixes exist.

This is the hardest one-seat scenario, and it is common: every invite, removal and key refresh from either device.
A proposed fix is in [`0007-fix-self-path-secret.md`](0007-fix-self-path-secret.md).

This file describes the HD-seed design. Today's code is in section 5.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

### Why the committer is never encrypted to

In a commit with an UpdatePath (0008 section 1), the committer makes fresh random path secrets and encrypts each one
to the members on the **other** side of each node. Its own leaf is never on that list: MLS assumes one leaf has one
holder, and the holder made the secrets itself (RFC 9420 §7.6, §12.4.2). That is also what gives a commit its
**post-compromise security** (§16.6): fresh secrets that someone with a stolen copy of the old state can't compute.

In one seat, MC2 is a second holder of the same leaf. Nothing in the commit is encrypted for it.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s) |
| **Bob, Carol** | their MCs (RSs not drawn) |
| **ps0** | the first path secret of Alice's commit: random, made by MC1. Every other path secret and `commit_secret` follow from it |
| **L'** | Alice's new leaf encryption key in the commit |

Every arrow is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in the MC).

## 3. One device: MC1 adds Carol

### 3.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    participant Bob
    Note over MC1,Bob: epoch N
    MC1->>Relay: REQ kind 30443, author carol_npub
    Relay-->>MC1: Carol's key package
    MC1->>MC1: MLS: commit {Add(Carol)} + UpdatePath: ps0 random, new leaf key L'
    MC1->>MC1: MLS: ps0 → ps1 → commit_secret, each encrypted to the other side
    MC1->>RS1: NIP-46 mls_sign(commit)
    RS1-->>MC1: signature (Ed25519, S)
    MC1->>MC1: MLS: Welcome for Carol, GroupInfo
    MC1->>RS1: NIP-46 mls_sign(GroupInfo)
    RS1-->>MC1: signature
    MC1->>Relay: EVENT kind 445 commit (epoch N transport key)
    Relay-->>MC1: OK
    MC1->>MC1: MLS: merge after publish: epoch N+1
    MC1->>RS1: NIP-46 nip44_encrypt + sign_event (seal for Carol)
    MC1->>Relay: EVENT kind 1059 {p = carol_npub}
    Relay-->>Bob: kind 445 commit
    Bob->>Bob: decrypt his path secret, epoch N+1 (as in 0008)
```

MDK publishes the commit first and merges only after the relay accepts it ("publish-before-apply", MDK
`cgka-engine/AGENTS.md` "Publish-before-apply"), so a failed publish doesn't move MC1 ahead of the group.

### 3.2 The messages

The commit is a `PublicMessage` in a kind-445 event, with the same fields as Bob's commit in 0008 section 3.2, but
`sender` = Alice's leaf. Carol's Welcome is a gift wrap as in 0002 section 3.2.

Where the path secrets go, for Alice (leaf 0), Bob (leaf 1) and the new Carol (leaf 2):

```
              3 (root)
           /          \
        1               5
      /   \           /   \
  0 Alice  2 Bob   4 Carol  6 (empty)
```

| Node | Secret | Encrypted to |
|---|---|---|
| 1 | ps0 | Bob's leaf key |
| 3 | ps1 = DeriveSecret(ps0, "path") | nobody: only Carol is on the other side, and she gets ps1 in her Welcome |
| Alice's leaf | — | never: she made the secrets herself |

(Numbers are node positions. The derivation is in OpenMLS `treesync/diff.rs:307-320` (`derive_path`), the encryption
in `treesync/treekem.rs:45-80` (`encrypt_path`).)

[code] Upstream OpenMLS can already take ps0 from outside instead of making it at random: `derive_path` has a
`path_secret_override` parameter, added for the virtual-clients draft (`treesync/diff.rs:301-315`, used at :367-379).
That is a possible hook for the sending side of every fix below that needs MC1 to know or choose ps0.

### 3.3 Which values come from where

| Value | Comes from | Call |
|---|---|---|
| ps0, and so every path secret and `commit_secret` | **MC1, random** | — |
| New leaf key L' | random in OpenMLS; from the RS in the HD-seed design (next HPKE index, as in 0001) | [open] which RS method |
| Signatures on commit and GroupInfo | **RS**, key S | `mls_sign` |
| Carol's seal | **RS**, Alice's Nostr key | `nip44_encrypt`, `sign_event` |

## 4. Device 2 updates its state

### 4.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    participant Bob
    Note over MC1,MC2: both: epoch N
    MC1->>Relay: EVENT kind 445 commit, from Alice's leaf
    Relay-->>Bob: ✅ epoch N+1
    Relay-->>MC2: the same commit
    MC2->>MC2: Nostr: outer decrypt ✅ (epoch N transport key)
    MC2->>MC2: MLS: sender = my own leaf, but not my pending commit
    MC2->>MC2: MLS: OwnCommitMismatch, the commit is refused
    Note over MC2: even without that check: no ciphertext for my leaf
    Note over MC2: ❌ stuck in epoch N in this group
    Bob->>Relay: message in epoch N+1
    Relay-->>MC2: can't open: needs the epoch N+1 transport key
    Note over RS2: nothing to ask: no ciphertext exists that the RS could open
```

### 4.2 The message

The same commit Bob got. MC2 can read all of its public part: the proposals (Add Carol), the new public keys, the new
tree. What it can't get is `commit_secret`.

Upstream OpenMLS (the rev MDK uses) refuses an own commit that carries a path and doesn't match the device's own
pending commit, with `OwnCommitMismatch`. Its comment gives the reason: "we cannot decrypt a path we encrypted to the
other members" (OpenMLS `openmls/src/group/mls_group/processing.rs:1108-1117`). An own commit **without** a path is
accepted and processed normally.

[open] Whether MDK hands MC2 such a commit to OpenMLS at all, or handles a commit from its own leaf that this device
didn't make somewhere earlier (MDK keeps own commits as checkpoints, `cgka-engine/AGENTS.md` "Fork resolution").

### 4.3 How the values are restored

| Value MC2 needs | Today (M1) | HD-seed design |
|---|---|---|
| Proposals, new public tree | ✅ in the commit | ✅ |
| New leaf private key L' | ❌ random on MC1 | ✅ from the RS |
| ps0 → node keys → `commit_secret` → epoch N+1 | ❌ | ❌ random on MC1, encrypted only to others |

Without epoch N+1, MC2 also can't follow any **later** commit, even Bob's: the next epoch needs `init_secret_N+1`.
MC2 is out of this group for good, until it re-joins.

### 4.4 What else goes wrong while MC2 is stuck [analysis]

- **Wrong member list.** MC2 still shows the group without Carol. If Alice had removed Eve on MC1, MC2 would still
  show Eve.
- **Old keys kept.** MC2 keeps epoch N's secrets instead of deleting them (§9.2). A later theft of device 2 exposes
  epoch N.
- **Sending in an old epoch.** If Alice writes from MC2, the message uses epoch N keys. Carol can't read it (she joined
  in N+1). Bob may still read it (5 past epochs). **A member removed by the commit, like Eve, can read it too**: she
  still has epoch N. Rule needed in every variant: an MC must never send in an epoch it knows is behind.

### 4.5 Ways to fix

| Fix | Idea | Main cost |
|---|---|---|
| **Self-sent path secret** ([0007-fix](0007-fix-self-path-secret.md)) | MC1 encrypts ps0 to a seat key held by KeyMaster and puts it in the commit's `authenticated_data`. MC2 opens it through its RS | OpenMLS patch on both sides, a Marmot spec change; every client sends the blob so one seat is not detectable |
| Commits without a path | RFC 9420 §12.4 allows a commit without a path if it has only `add`, `psk` or `reinit` proposals. Upstream OpenMLS accepts such an own commit (above). MDK always adds a path today: `add_members` sets `force_self_update` (MDK `group_lifecycle.rs:778`, OpenMLS `membership.rs:59`, :180); `add_members_without_update` exists (`membership.rs:145`) | Only for invites. Removes and key refreshes must have a path. An invite then gives no post-compromise security |
| Path secret derived on KeyMaster | ps0 from (seat, group, epoch), so MC2 can ask for the same one | ps0 no longer random: anyone with the seed can compute every one. Both devices committing on one epoch get the same ps0 |
| Welcome to the own seat | after each commit, MC1 also sends a Welcome for N+1 to Alice's own key (as in 0002, fix 1) | Welcome for an existing leaf needs an OpenMLS patch; one extra event per commit |
| `virtual-clients-draft` (upstream OpenMLS, IETF draft) | siblings derive the path from a shared hidden "emulation group"; an encrypted `DerivationInfo` in the new leaf tells siblings how (OpenMLS `components/vc_derivation_info.rs:400-419`) | A second MLS group between the devices; draft status (temporary component id `0x667A`, `vc_derivation_info.rs:37`); off in MDK |

## 5. How it is today

The same as section 4, plus L' is random on MC1. In today's code MC2 is not in the same seat in the first place
(0001, 0003), so the question doesn't come up yet.

| | Today (M1) | HD-seed design | HD-seed + self-sent path secret |
|---|---|---|---|
| MC2 follows Alice's commit | ❌ | ❌ | ✅ [analysis] |

## 6. Order

- **Competing commits.** If MC1 and Bob both commit on epoch N, every device must pick the same one. MDK's branch
  selection decides deterministically (0008 section 6). MC1 and MC2 commit as the same identity, so between them the
  digest decides. The losing commit is re-issued on the new epoch (MDK `cgka-engine/src/own_commit_intent.rs`).
- **Both devices commit on the same epoch.** A single client never does that, so it is visible to other members
  (0007-fix section 4). With a fixed ps0 (the KeyMaster-derived fix) both commits would even share secrets.
- **Messages around the commit.** Messages of epoch N that arrive after the commit stay readable for 5 epochs
  (`DEFAULT_MAX_PAST_EPOCHS`, MDK `cgka-engine/src/wire_format.rs:46`).

## 7. Result

| Today (M1) | HD-seed design | HD-seed + a fix from 4.5 |
|---|---|---|
| ❌ | ❌ **MC2 is stuck after any commit from its own seat** | ✅ [analysis, untested] |

## 8. Test cases

1. MC1 adds Carol: Bob and Carol reach N+1; MC2 does not (shows the problem).
2. Same, check MC2's error: `OwnCommitMismatch`, or where MDK stops it earlier.
3. MC1 adds Carol without a path (`add_members_without_update`): does MC2 reach N+1 on upstream OpenMLS?
4. MC1 removes Eve, then Alice sends from MC2 (still in epoch N): can Eve read it?
5. With the self-sent path secret: MC2 reaches N+1, same exporter secret as MC1 (compare hashes).
6. MC1 and Bob commit on N at the same time: all devices pick the same winner.

## 9. Code references

Checked 16 Dec 2026:

| What | Repo and commit | Path |
|---|---|---|
| `OwnCommitMismatch`, path-less own commits accepted | [openmls/openmls](https://github.com/openmls/openmls) 6100df3f | `openmls/src/group/mls_group/processing.rs:1108-1117` |
| `add_members` with a path, `add_members_without_update` | same | `openmls/src/group/mls_group/membership.rs:50-61`, :145-156, :180 |
| Virtual clients `DerivationInfo` | same | `openmls/src/components/vc_derivation_info.rs:37`, :400-419 |
| Path derivation (`derive_path`, `path_secret_override`), path encryption | same | `openmls/src/treesync/diff.rs:301-320`, :367-379, `openmls/src/treesync/treekem.rs:45-80` |
| MDK invites use `add_members` | [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c | `crates/cgka-engine/src/group_lifecycle.rs:778` |
| Publish-before-apply, own commit re-issue | same | `crates/cgka-engine/AGENTS.md`, `crates/cgka-engine/src/own_commit_intent.rs` |

The DWDC OpenMLS fork (bbeaf6ec) refuses the same commit with a different error, `OwnCommit`
(`openmls/src/group/mls_group/staged_commit.rs:167`).
