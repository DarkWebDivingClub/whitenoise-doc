# 0007 fix, option D: KeyMaster stores a random ps0

**Status: proposal, nothing here is built or tested.** All KeyMaster methods named here are [proposed]. This file
compares option D with option A of [0007-fix](0007-fix-self-path-secret.md) and explains why D is preferred.
The wider list of alternatives is in [0007-fix-alternatives](0007-fix-alternatives.md).

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known
yet. [proposed] a new method or format, does not exist yet.

## 1. What this is

**The problem (from [0007](0007-alice-commits.md)):** when MC1 commits for Alice's seat, MLS encrypts the new path
secrets to every member **except** Alice's own leaf. MC2 holds the same leaf, gets nothing it can open, and is stuck in
epoch N. The one value MC2 lacks is **ps0**, the first path secret of the commit (plus Alice's new leaf key L').
Everything else follows from ps0 by hashing.

**Both A and D let KeyMaster hand ps0 to MC2.** They differ in where ps0 comes from:

| | Option A | Option D |
|---|---|---|
| ps0 and L' | **computed** from a seat secret derived from Alice's seed | **drawn at random** on KeyMaster, then **stored** |
| MC2 gets them by | asking KeyMaster to compute the same value | asking KeyMaster for the stored value |
| KeyMaster keeps | only the seat generation g | one small entry per own commit, for a limited time |

**Recommendation: D.** It keeps the strengths of A (the commit is standard MLS, nothing for other clients to adopt,
not detectable) and removes A's main weakness: in A, whoever has the seed can compute every ps0 ever used.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | Remote signer on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | Marmot client on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s) |
| **Bob, David** | other members, one device each |
| **ps0** | the first path secret of a commit; every other path secret and `commit_secret` follow from it |
| **L'** | Alice's new leaf encryption key pair in the commit |
| **GroupContext[N]** | the public summary of epoch N that every member holds: `group_id`, `epoch`, `tree_hash` (members and their keys), `confirmed_transcript_hash` (every commit so far), extensions (RFC 9420 §8.1) |
| **index** | `H(GroupContext[N]) || H(proposals)`: the label a stored ps0 is kept under |
| **entry** | what KeyMaster stores per own commit: index, ps0, L' |

## 3. Background

### 3.1 Why ps0 is enough

In a commit, MC1 draws ps0 and derives a chain: `ps1 = DeriveSecret(ps0, "path")`, `ps2 = DeriveSecret(ps1, "path")`,
up to `commit_secret`. Each path secret also gives a node key pair. Each ps is encrypted to the members below the
**other** side of its node, never to Alice's own leaf (RFC 9420 §7.4, §7.5). The new epoch is
`epoch_secret[N+1] = mix(init_secret[N], commit_secret)`. MC2 already has `init_secret[N]`, so ps0 is the only gap.

### 3.2 Why "computed from the seed" (A) is a problem

Kind-445 events stay on the relays. In A, whoever gets Alice's seed can compute ps0 for every commit Alice ever made.
With any starting state (a stolen device, an old backup, a Welcome opened with a seed-derived key), they can then
follow the group forward through the whole relay archive, past every one of Alice's own commits. In standard MLS,
Alice's own commit is exactly what locks such an attacker out again (post-compromise security, RFC 9420 §16.6). A turns
the seed into a key to the group's entire history [analysis].

D keeps ps0 random. A stored ps0 is deleted once it is no longer needed, so the seed alone computes nothing, and a
later compromise of the phone exposes only the entries still stored.

## 4. One device: MC1 commits

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    participant Bob
    participant David
    Note over MC1,David: epoch N
    MC1->>MC1: MLS: fix the proposals, compute the index from GroupContext[N] and the proposals
    MC1->>RS1: NIP-46 mls_commit_secrets_create(index) [proposed]
    RS1->>RS1: KeyMaster: entry for index exists? no, draw ps0 and L' at random, store
    RS1-->>MC1: ps0, L'
    MC1->>MC1: MLS: UpdatePath from ps0 (path_secret_override), ps0 to Bob, ps1 to David
    MC1->>RS1: NIP-46 mls_sign(commit)
    RS1-->>MC1: signature (S)
    MC1->>Relay: EVENT kind 445 commit (epoch N transport key)
    MC1->>MC1: MLS: merge after publish, epoch N+1
    Relay-->>Bob: commit, ps0, epoch N+1 ✅
    Relay-->>David: commit, ps1, epoch N+1 ✅
```

**The commit is unchanged:** the same message as in [0007](0007-alice-commits.md) section 3.2. Bob and David can't tell
that ps0 came from KeyMaster instead of MC1's own random generator.

**Get-or-create:** if an entry for the index already exists (a retry, or MC2 committing the same proposals on the same
state at the same moment), KeyMaster returns the stored entry instead of drawing a new one. The same proposals on the
same state give the same tree, so each path secret goes to exactly the same members: nobody learns anything new
[analysis].

### 4.1 What MC1 sends and gets

| Field | Value | Note |
|---|---|---|
| `mls_pubkey` | Alice's MLS signature key S | which seat |
| `index` | `H(GroupContext[N]) || H(proposals)`, 64 bytes | `H(proposals)` is the hash of the `proposals` field as serialized in the commit (the `ProposalOrRef` vector) |
| returned `ps0` | 32 random bytes | from the phone's OS random generator |
| returned `L'` | an HPKE key pair (X25519 for the default Marmot ciphersuite) | the private key leaves KeyMaster, as the epoch keys already live on the device |

## 5. Second device: MC2 follows

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    Note over MC2: epoch N
    Relay-->>MC2: kind 445 commit, from Alice's leaf
    MC2->>MC2: Nostr: outer decrypt ✅ (epoch N transport key)
    MC2->>MC2: MLS: sender = own leaf, not my pending commit
    MC2->>MC2: MLS: check the signature (S) first
    MC2->>MC2: compute the index from its own GroupContext[N] and the commit's proposals
    MC2->>RS2: NIP-46 mls_commit_secrets_get(index) [proposed]
    RS2->>RS2: KeyMaster: look up the entry, mark it fetched by device 2
    RS2-->>MC2: ps0, L' (the values MC1 got)
    MC2->>MC2: MLS: check L'.pub = the new leaf in the commit
    MC2->>MC2: MLS: ps0, ps1, commit_secret, node keys
    MC2->>MC2: MLS: check derived public keys = UpdatePath keys
    MC2->>MC2: MLS: epoch N+1, check confirmation_tag ✅
```

**Get only, never create:** MC2 uses a separate read-only method. If MC2 could also create, a missing entry (deleted,
or a commit MC2 has on the wrong branch) would silently produce a new random ps0 that matches nothing. With get-only,
a missing entry is a clear error: "not found, rejoin".

**Signature first:** the signature by S covers the group context, the proposals and the UpdatePath, so MC2 only asks
KeyMaster about commits Alice's seat really signed.

**The key check:** MC2 compares the public keys it derives with the UpdatePath's `encryption_key`s (as every receiver
does, OpenMLS ValSem204), then the `confirmation_tag`. A mismatch means a wrong branch, a tampered commit, or a broken
sibling: MC2 refuses the commit and reports it.

**On the wrong branch:** if MC2 is on a different branch of epoch N, its GroupContext differs, the index differs, and
the lookup fails. MC2 must first switch to the commit's branch, as any member would (MDK branch selection,
`cgka-engine/AGENTS.md` "Fork resolution and branch-relative peel") [code].

## 6. The KeyMaster side

### 6.1 Methods [proposed]

| Method | Called by | Does |
|---|---|---|
| `mls_commit_secrets_create(mls_pubkey, index)` | the committing device | returns the entry for index; creates it with fresh random ps0 and L' if none exists |
| `mls_commit_secrets_get(mls_pubkey, index)` | a following device | returns the entry, or "not found"; never creates |

Both answer only devices that are still allowed for the seat (section 6.4). Both also go into the dev vault and the
signing-agent API spec, with test vectors.

### 6.2 The entry

| Field | Size | Why |
|---|---|---|
| index | 64 bytes | the lookup key |
| ps0 | 32 bytes | the value |
| L' private key | 32 bytes | MC2 needs it to decrypt later commits to Alice's leaf |
| created_at | 8 bytes | for the time limit |
| fetched by | one bit per allowed device | for deletion |

About 140 bytes per own commit. A group with one own commit a day stores well under a kilobyte per week.

### 6.3 When an entry is deleted

An entry is deleted at the **first** of:

1. **Every allowed device has fetched it.** Nobody else needs it.
2. **A time limit**, matched to how long a device can be away and still catch up: relays keep kind-445 events only
   for a while, and MDK accepts messages only from the last 5 epochs (`DEFAULT_MAX_PAST_EPOCHS`, MDK
   `cgka-engine/src/wire_format.rs:46`) [code]. A device offline longer than that needs a rejoin in any case.
   The exact limit is [open].

Deleting is what gives D its forward secrecy: once the entry is gone, nobody can get ps0 again, not even with the
phone or the seed.

### 6.4 Locking out a lost device

A stolen device holds the same leaf as MC2, so whatever lets MC2 follow lets the thief follow too.

1. **Remove the device from the seat's allowed list on KeyMaster.** It gets no more `get`, `create` or `mls_sign`.
2. **Commit from an allowed device.** That commit's ps0 is random and stored only for allowed devices, so the stolen
   copy can't follow it.

Unlike A there is no seat generation to raise: nothing on KeyMaster can be used to compute future values. Until step
2, the thief reads the current epoch, as with any stolen MLS state.

## 7. A and D side by side

| | A: computed | D: random, stored |
|---|---|---|
| Commit on the wire | standard MLS | standard MLS |
| Marmot spec change | none | none |
| Other clients must adopt something | no | no |
| Detectable from the commit | no | no |
| **Seed + relay archive** | ❌ the seed computes every ps0 ever used | ✅ the seed computes nothing |
| **Phone compromised later** | ❌ all past and future ps0 | ⚠️ only entries not yet deleted |
| Forward secrecy on KeyMaster | none: always recomputable | yes, once the entry is deleted |
| Fork safety | needs `H(GroupContext[N])` in the input | the same index, so the same fix is built in |
| State on KeyMaster | seat generation g | about 140 bytes per own commit, short-lived |
| Phone reset or restored from the seed | MC2 can still recompute | entries lost: devices that haven't fetched must rejoin |
| Lock-out | refuse the device and raise g | refuse the device |
| New key derivation branch in KeyVault | yes (role 2 `PATH`) | no |
| OpenMLS changes | inject ps0 and L' (send), accept own-leaf commit (receive) | the same |
| MDK changes | ask the RS on commit and on receive | the same |

## 8. Why D

1. **It removes A's biggest risk.** In A, the seed is a master key to the group's archive, against MLS's own design
   (post-compromise security). In D, ps0 is as random as in standard MLS.
2. **It adds forward secrecy on KeyMaster.** Deleted entries are gone for good.
3. **It needs no new key derivation.** No role-2 branch, no seat generation, no questions about which `<alg>` value it
   sits under ([0007-fix](0007-fix-self-path-secret.md) section 8).
4. **Everything else costs the same as A.** The OpenMLS and MDK work is identical. The extra work is a small store on
   KeyMaster.
5. **Simpler lock-out.** Refusing a device is enough; there is nothing to rotate.

## 9. Strong points

- **Standard MLS on the wire:** Bob, David and any other Marmot client process Alice's commits unchanged.
- **Not detectable from the commit:** no extra field, no size difference, no extra event.
- **Fresh randomness**, as RFC 9420 §7.4 expects for path secrets.
- **Fork-safe by construction:** the index contains the GroupContext, so two branches of epoch N never share a ps0.
- **Idempotent:** retries and simultaneous commits of the same change get the same entry, harmlessly.
- **Clear errors:** a missing entry says "rejoin" instead of producing wrong keys.

## 10. Risks and mitigations

| # | Risk | Effect | Mitigation |
|---|---|---|---|
| 1 | Phone reset or KeyMaster restored from the seed before every device fetched an entry | MC2 is stuck in epoch N | MC2 detects "not found" and rejoins (a new Welcome, as in 0002 and 0003). Fetch promptly: MC2 asks right after seeing the commit |
| 2 | A device offline longer than the time limit | entry deleted, MC2 can't follow | the same rejoin. It would need one anyway past MDK's 5-epoch limit |
| 3 | The phone itself is compromised | the attacker reads stored entries | entries are short-lived and deleted after every device fetched them. Store them in KeyMaster's protected storage, as its keys are |
| 4 | Backing up the entries | a backup encrypted with a seed-derived key brings back A's seed risk | don't back up entries. They are short-lived, and losing them costs only a rejoin |
| 5 | KeyMaster unreachable when MC2 sees the commit | MC2 waits | the same as today for signing: MC2 retries when the phone is back. MC1 can't commit without KeyMaster either |
| 6 | Storage filling up (many groups, many commits, a device that never fetches) | KeyMaster runs out of space | the time limit; a cap per group; dropping a device that never fetches from the allowed list |
| 7 | MC2 on another branch of epoch N | lookup fails | correct behaviour: MC2 must first switch branch (section 5) |
| 8 | Two different commits on the same state, from MC1 and MC2 at once | two entries, two ps0 values | correct: different proposals, different index, different ps0. Branch selection picks one; the other entry expires |
| 9 | Timing: MC2's NIP-46 call right after each own commit | whoever sees both the relay and the NIP-46 traffic can link them | the same in A. Add a random delay to MC2's fetch if needed [open] |
| 10 | A weak random generator on the phone | predictable ps0 | use the OS's cryptographic random generator, as KeyMaster already must for keys |

## 11. Work needed

1. **KeyMaster:** the two methods, the entry store in protected storage, the allowed-device list, deletion. Also the
   dev vault and the signing-agent API spec, with test vectors.
2. **km-bunker (RS):** forward the two NIP-46 methods.
3. **OpenMLS, sending side:** take ps0 and L' from outside instead of random. Upstream already has the hook:
   `derive_path(..., path_secret_override)`, added for the virtual-clients draft (upstream OpenMLS
   `openmls/src/treesync/diff.rs:301-315`, used at :367-379) [code]. It needs a public API for this use.
4. **OpenMLS, receiving side:** accept a commit from the own leaf that is not the device's pending commit (today
   `OwnCommitMismatch`, upstream OpenMLS `openmls/src/group/mls_group/processing.rs:1108-1117`) [code], with ps0 and
   L' given from outside, and run the key check. This is the largest and riskiest change.
5. **MDK:** on commit, compute the index and call `create` after the proposals are fixed; on receive, detect an
   own-leaf commit, call `get`, process; handle "not found" with a rejoin; fit it into branch selection and the
   re-issue of superseded own commits (MDK `cgka-engine/src/own_commit_intent.rs`) [code].
6. **Marmot spec:** nothing.

**Order:** 4 and 3 first, as a prototype with a stand-in for KeyMaster. If that works, 1, 2 and 5 are ordinary
engineering.

**Prerequisite:** today MC2 is not in Alice's seat at all ([0001](0001-alice-logs-in.md),
[0003](0003-bob-invites-alice.md)). The HD-seed design that puts both devices on one leaf has to work first.

## 12. Test cases

### 12.1 OpenMLS prototype (stand-in KeyMaster: an in-memory map with get-or-create and get)

1. MC1 commits `Add(Carol)` with ps0 from the stand-in. Bob, Carol and MC2 reach N+1 with the same exporter secret
   (compare hashes).
2. MC1 commits `Remove(Carol)`. Bob, David and MC2 reach N+1; Carol does not.
3. MC1 commits a self-update (empty proposals). MC2 reaches N+1.
4. A tampered commit (one bit of an UpdatePath key flipped): MC2's key check fails, it stays in N and reports it.
5. Bob on stock OpenMLS processes MC1's commits normally.
6. **Fork:** epoch N on branch X (Eve added) and on branch Y (no Eve). Alice commits the same proposals on both. The
   index differs, so ps0 and the UpdatePath keys differ, and Eve's secrets from X match nothing on Y.
7. **Same commit twice:** MC1 and MC2 commit the same proposals on the same state. `create` returns the same entry
   both times.
8. **Different commits at once:** MC1 `Add(Carol)`, MC2 `Remove(Eve)` on the same epoch. Two entries, two different
   ps0; whichever wins, the other side follows.

### 12.2 KeyMaster

9. `create` twice with the same index returns the same entry; with another index, a new random one.
10. `get` with an unknown index returns "not found" and creates nothing.
11. A removed device gets no answer from `create`, `get` or `mls_sign`.
12. An entry is deleted after every allowed device fetched it, and after the time limit.
13. After a reset, `get` returns "not found".

### 12.3 End to end (two devices + Bob, White Noise on test relays)

14. MC1 adds Carol, MC2 sends a message in N+1, Bob and Carol read it.
15. MC2 offline for one own commit, back within the time limit: it catches up.
16. MC2 offline past the time limit: "not found", it rejoins.
17. Lock-out: device 2 removed on KeyMaster, MC1 commits, device 2 stays in N; a new device 3 follows.
18. **Detectability:** a commit from a one-seat device and one from a stock client have the same structure and size
    distribution.

### 12.4 Security

19. With the seed only (no stored entries), no past ps0 can be computed: there is no derivation to run.
20. Entries are not present in any backup or export of KeyMaster's data.

## 13. Open questions

- **The time limit** for entries, and whether it should depend on the group's activity [open].
- **Where entries live on the phone** (KeyMaster's protected storage) and their exact format [open].
- **L' private key:** returned with ps0 (simple), or kept on KeyMaster with later commits opened through `mls_hpke_dh`
  (stricter, but then `mls_hpke_dh` must find L' by index, not by counter) [open].
- **A random delay** for MC2's fetch against timing correlation [open].
- **Branch selection after an own commit on the losing branch** in MDK, which decides how often the fork case occurs
  ([0007-fix-alternatives](0007-fix-alternatives.md) section 4.2) [open].
