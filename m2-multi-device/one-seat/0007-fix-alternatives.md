# 0007 fix: alternatives and a review of option A

**Status: analysis, nothing here is built or tested.** This file reviews option A of
[0007-fix](0007-fix-self-path-secret.md) and compares it with other ways to let device 2 follow Alice's own commits.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known
yet. [proposed] a new method or format, does not exist yet.

## 1. What this is

**The problem (from [0007](0007-alice-commits.md)):** when MC1 commits for Alice's seat, the commit carries the new
path secrets encrypted to everyone **except** Alice's own leaf. MC2 holds the same leaf, gets nothing it can open, and
stays in epoch N.

**What every fix must do:** give MC2 the first path secret ps0 (and the new leaf key L') of Alice's commit, or avoid
that Alice's devices commit at all.

**What this file adds:**

1. A review of option A: the input `group_id || epoch || H(proposals)` can repeat on two branches of a fork (section 4).
   Fix: hash in the previous state, `H(GroupContext[N])`.
2. Three alternatives not yet in 0007 or 0007-fix (section 5), and a comparison with A and B (section 6).
3. A test plan (section 8).

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | Remote signer on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | Marmot client on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s) |
| **Bob, David** | other members, one device each |
| **Eve** | a member on one branch of a fork only (section 4) |
| **ps0** | the first path secret of a commit; every other path secret and `commit_secret` follow from it |
| **L'** | Alice's new leaf encryption key in the commit |
| **GroupContext[N]** | the public summary of epoch N that every member holds: `group_id`, `epoch`, `tree_hash` (the members and their keys), `confirmed_transcript_hash` (every commit so far), extensions (RFC 9420 §8.1) |

## 3. What a good fix needs

| # | Requirement | Why |
|---|---|---|
| R1 | MC2 reaches the same epoch N+1 as MC1 and Bob | the goal |
| R2 | Not detectable: other members and relays can't tell a seat has two devices | the one-seat design goal |
| R3 | No path secret is ever used for two commits that different members can read | otherwise a member of one commit learns secrets of the other |
| R4 | A lost device can be locked out | MLS's post-compromise security (RFC 9420 §16.6) must not be lost for good |
| R5 | No new requirements on other clients (Bob on stock MDK keeps working) | Marmot interoperability |
| R6 | Small change set | OpenMLS, MDK, KeyMaster, the Marmot spec are four separate projects |

## 4. Review of option A: the input can repeat on a fork

### 4.1 The issue

Option A derives `ps0 = HKDF(seat_secret[g], "marmot one-seat ps0" || group_id || epoch N || H(proposals))`.

`group_id` and the epoch **number** do not say **which** epoch N is meant. MDK resolves competing commits by branch
selection, so for a time two branches of the same group can both have an epoch N, with different members:

```
                 epoch N-1
               /           \
   Bob: Add(Eve)            David: Update
         |                        |
   epoch N, branch X         epoch N, branch Y
   (Alice, Bob, David, Eve)  (Alice, Bob, David)
         |                        |
   Alice: Remove(Frank)      Alice: Remove(Frank)    ← same group_id, same N, same proposals
```

If Alice commits the same proposals on both branches, option A gives **the same ps0, the same path secrets and the
same node keys** on both. Eve is a member on X only, decrypts a path secret from Alice's commit on X, and so knows
secrets that are also used on Y, where she is not a member [analysis].

What Eve **can't** do: compute epoch N+1 on Y. That needs `init_secret[N]` of branch Y, which she never had [analysis].
So the epoch secrets stay safe. What leaks are tree secrets on Y: node private keys that Bob or David may later
encrypt to, for as long as Alice's path nodes keep them.

This breaks R3. RFC 9420 does not phrase it as one rule. §16.7 makes every tree key unique **within** one tree
(checked when a path is applied), and the security analysis assumes a path secret is fresh for each commit. A shared
ps0 across branches falls between the two: no check catches it.

### 4.2 Can it happen in MDK?

| Step | Possible? | Where |
|---|---|---|
| Two branches of the same epoch with different members | yes: forks are expected and resolved by branch selection | MDK `cgka-engine/AGENTS.md` "Fork resolution and branch-relative peel"; `src/distributed_convergence.rs` [code] |
| Alice's commit on the losing branch is re-issued | yes: a superseded own commit is re-queued; a removal is re-queued "for the targets that are still members", regenerated against the canonical state | MDK `cgka-engine/src/own_commit_intent.rs:1-23`, `Engine::reissue_superseded_own_commit` (:115), at most `MAX_OWN_COMMIT_REISSUE_ATTEMPTS` = 2 (:39) [code] |
| The re-issue lands on the **same epoch number** with the same proposals | only if the fork happened **one epoch earlier** (as in the picture), and branch Y wins | [analysis] |
| Branch Y wins although X is one commit deeper | unclear: "valid branch depth outranks" the ordering key, so X with Alice's commit is preferred unless Y grows too | MDK `cgka-engine/AGENTS.md:165`, :168 [code]; the full rule [open] |

So the case is **rare but not excluded**. Other Marmot clients may resolve forks differently, and the fix costs
nothing.

### 4.3 Fix: hash in the previous state

```
c   = H(GroupContext[N]) || H(proposals)
ps0 = HKDF(seat_secret[g], "marmot one-seat ps0"  || c)
L'  = DeriveKeyPair(HKDF(seat_secret[g], "marmot one-seat leaf" || c))
```

| | `group_id || epoch` | `H(GroupContext[N])` |
|---|---|---|
| Different groups | different | different (contains `group_id`) |
| Different epochs | different | different (contains `epoch`) |
| Same epoch number, different branch | **the same** | different (`tree_hash` and `confirmed_transcript_hash` differ) |
| MC2 can rebuild it | from the commit header | from its own state for epoch N |

If MC2 is on another branch than the commit, its GroupContext differs, the derived keys don't match the UpdatePath,
and the commit is refused. That is correct: MC2 must first switch to the commit's branch, as any member would.

The KeyMaster method becomes `mls_derive_commit_secrets(mls_pubkey, group_context_hash, proposals_hash)` [proposed].

**A lighter alternative:** `group_id || epoch || confirmed_transcript_hash[N] || H(proposals)`. The transcript hash
already differs per branch. The full GroupContext is cleaner because it also covers the member list.

## 5. Alternatives

### 5.1 Alternative D: KeyMaster stores a random ps0

**Idea.** ps0 stays random, as in standard MLS. MC1 asks KeyMaster for a fresh ps0 and L'. KeyMaster draws them at
random, stores them under the index `c = H(GroupContext[N]) || H(proposals)`, and returns the same value to any
allowed device asking for the same index. MC2 rebuilds `c` from the commit and fetches it.

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    participant Bob
    Note over MC1,MC2: epoch N
    MC1->>MC1: MLS: fix the proposals, c = H(GroupContext[N]) || H(proposals)
    MC1->>RS1: NIP-46 mls_commit_secrets(c) [proposed]
    RS1-->>MC1: ps0, L' (random, stored on KeyMaster under c)
    MC1->>MC1: MLS: UpdatePath from ps0 (path_secret_override)
    MC1->>RS1: NIP-46 mls_sign(commit)
    RS1-->>MC1: signature (S)
    MC1->>Relay: EVENT kind 445 commit
    Relay-->>Bob: commit → ps0 → epoch N+1 ✅
    Relay-->>MC2: commit, from Alice's leaf
    MC2->>MC2: MLS: check the signature (S), rebuild c
    MC2->>RS2: NIP-46 mls_commit_secrets(c) [proposed]
    RS2-->>MC2: the same ps0, L'
    MC2->>MC2: MLS: check derived keys = UpdatePath, confirmation_tag ✅ epoch N+1
```

**Compared with A:**

| | A: derived from the seed | D: random, stored |
|---|---|---|
| Seed + relay archive | the seed computes every ps0 ever used ([0007-fix](0007-fix-self-path-secret.md) section 8) | the seed alone computes nothing: old ps0 values were random |
| State on KeyMaster | only the seat generation g | one entry (about 64 bytes) per own commit, until every device has fetched it |
| Phone reset or KeyMaster restored from the seed | MC2 still recomputes ps0 | stored values are lost; a device that has not fetched them yet is stuck and must rejoin |
| Lock-out (R4) | refuse the device, raise g | refuse the device; nothing to rotate |
| Same index twice (same proposals, same state) | the same ps0, harmless | the same stored ps0, harmless |
| Detectable (R2) | no | no |

**When to delete an entry** [open]: after every allowed device fetched it, or after a time limit (relays keep kind-445
events for a limited time, and MDK keeps 5 past epochs, `cgka-engine/src/wire_format.rs:46`). A device offline longer
than that needs a rejoin anyway.

**Verdict:** the best security of all options, at the cost of storage on the phone and a hard dependency on that
storage. A good candidate if the seed-archive trade-off of A is judged too high.

### 5.2 Alternative E: Alice's devices only propose, others commit

**Idea.** The problem exists only because Alice's own commit leaves her leaf out. If **another member** commits,
the path secret is encrypted to Alice's leaf like to everyone else, and both MC1 and MC2 open it through their RS.
So Alice's devices never commit: they send **proposals** (Add, Remove, Update with an L' from the RS), and another
member's client commits them.

**What standard MLS gives:** proposals by any member, committed by any member (RFC 9420 §12.1, §12.4) [RFC]. Nothing
new in OpenMLS or KeyMaster.

**What MDK does today [code]:**

| Rule | Where | Effect on E |
|---|---|---|
| Non-admins may only commit a self-update, SelfRemove-only, or same-account commits; everything else needs an active admin | `cgka-engine/src/commit_class.rs:1-16`, `CommitClass::requires_admin` (:59) | Alice's Add or Remove must be committed by an **admin**, not by any member |
| A membership change by a non-admin outside a same-account commit is rejected as a proposal | `commit_class.rs:107-110`, `CommitAuthorityError::Proposal` | if Alice is not admin, her Add/Remove proposals are refused anyway |
| Only SelfRemove proposals are committed automatically; "Update, PreSharedKey, … require user- or engine-level commit decisions that we don't automate yet" | `cgka-engine/src/auto_committer.rs:1-12` | nobody would commit Alice's proposals without a new auto-commit rule |

**Costs:**
- **Admin dependency:** if Alice is the only admin (she created the group, 0002), nobody else may commit her
  Add/Remove. E fails exactly for groups Alice runs.
- **Delay:** Alice's change waits until an admin's client is online and commits.
- **MDK change:** an auto-commit rule for other members' proposals, which every client must adopt (breaks R5).
- **Detectable (R2):** a member who always proposes and never commits stands out.
- **No PCS for Alice's own refresh** while nobody commits her Update.

**Verdict:** interesting because it needs no cryptographic change, but MDK's admin rules make it fail for the common
case. Useful only as a partial fix: for Alice's **self-updates**, which any member may commit.

### 5.3 Alternative F: direct sync between Alice's own devices

**Idea.** After each own commit, MC1 sends ps0 and L' (or the whole new epoch state) straight to MC2, not through a
relay: over the local network, Bluetooth, or through the phone that both devices already talk to.

| | |
|---|---|
| Detectable (R2) | not on relays at all |
| Changes | no MLS or Marmot change on the sending side; MC2 still needs OpenMLS to accept the own-leaf commit (0007-fix section 4.6, item 3) |
| Availability (R1) | only works when MC2 is reachable at the time; a device away from home misses the commit and stays stuck |
| Security | a new channel between the devices that must be paired and encrypted; the phone route makes KeyMaster a message relay |

**Compared with the existing pairing:** MDK already links devices with a code exchange (`crates/marmot-pairing`), but
for setting up a device, not for an ongoing channel [code].

**Verdict:** fine as an extra fast path, not as the main fix, because it fails exactly when a device is offline (0010).
Through the phone it turns into alternative D.

### 5.4 Already covered elsewhere

| Option | Where | Short verdict |
|---|---|---|
| A: ps0 derived on KeyMaster | [0007-fix](0007-fix-self-path-secret.md) section 4 | recommended there; needs the fix in section 4.3 above |
| B: ps0 encrypted in `authenticated_data` | 0007-fix section 5 | detectable until every client sends a blob |
| C: ps0 in a separate Nostr event | 0007-fix section 6 | visible gift wrap per commit; rejected |
| Commits without a path | [0007](0007-alice-commits.md) section 4.5 | invites only; no PCS |
| Welcome to the own seat | 0007 section 4.5, 0002 | an extra event per commit; OpenMLS patch |
| Virtual-clients draft | 0007 section 4.5, 0007-fix section 4.7 | a second MLS group; draft status |
| Separate leaves (MDK account-devices) | 0002, MDK `own_account_devices.rs` | built today, but each device is a visible member: not one seat |

## 6. Comparison

| | A (with 4.3) | B | D | E | F |
|---|---|---|---|---|---|
| R1 MC2 follows | ✅ | ✅ | ✅ while stored | ⚠️ only if an admin commits | ⚠️ only if reachable |
| R2 not detectable | ✅ | ❌ until all clients send blobs | ✅ | ⚠️ "never commits" pattern | ✅ |
| R3 no shared path secret | ✅ with 4.3, ⚠️ without | ✅ | ✅ | ✅ | ✅ |
| R4 lock-out | ✅ raise g | ✅ raise g | ✅ refuse | ✅ | ✅ unpair |
| R5 nothing for other clients | ✅ | ❌ spec change | ✅ | ❌ auto-commit rule | ✅ |
| R6 changes | KeyMaster method, OpenMLS send + receive | spec, OpenMLS send + receive | KeyMaster method + storage, OpenMLS send + receive | MDK only | pairing channel, OpenMLS receive |
| Seed + relay archive | ❌ seed computes every ps0 | ❌ if the seat key is seed-derived | ✅ | ✅ | ✅ |

All options except E need the same OpenMLS change on the receiving side: accept a commit from the own leaf that is not
the device's pending commit (today `OwnCommitMismatch`, upstream OpenMLS `group/mls_group/processing.rs:1108-1117`)
[code].

## 7. Recommendation

1. **Keep A as the main line, with `H(GroupContext[N])` in the input** (section 4.3). It costs nothing and removes the
   fork case.
2. **Keep D as the option to compare against A.** The only real difference is the seed trade-off against state on
   the phone. A decision needs an answer to: is "whoever has the seed can read the group's archive past Alice's own
   commits" acceptable for the threat model?
3. **E and F are not main fixes.** E could cover Alice's self-updates, F could be a fast path. Neither is worth
   building before A or D works.

## 8. Test plan

A local OpenMLS test, with a stand-in for KeyMaster that derives ps0 the same way, to check whether option A reuses
path secrets when epoch N forks, and whether hashing in the GroupContext prevents it.

1. **Stand-in KeyMaster:** a function `ps0 = HKDF(FIXED_SEAT_SECRET, label || input)`, fed into OpenMLS through
   `derive_path(..., path_secret_override)` (OpenMLS `treesync/diff.rs:301-315`).
2. **Fork:** a group at epoch N-1 with Alice, Bob, David. Branch X: Bob commits `Add(Eve)`. Branch Y: David commits
   an `Update`. Both reach epoch N.
3. **Alice commits** the same proposals on X and on Y, with ps0 from the stand-in.
4. **Checks, input `group_id || epoch`:**
   - the parent-node public keys in both UpdatePaths are equal (reuse confirmed);
   - Eve, with what she decrypted on X, can derive a private key of Y's tree (leak confirmed; note that adding Eve can
     change the tree size, so equal secrets may sit on different nodes);
   - Eve can't compute Y's epoch N+1.
5. **Checks, input `H(GroupContext[N])`:** the UpdatePath keys differ on X and Y; Eve's secrets match nothing on Y.
6. **MDK check (reading, no test):** whether branch selection can actually pick Y after Alice's commit on X
   (section 4.2, last row).

The result moves section 4 from [analysis] to [tested].

## 9. Open questions

- **Branch selection after an own commit** on the losing branch: can the shallower branch win (section 4.2) [open].
- **D: when to delete stored ps0 entries** and what happens on a phone reset [open].
- **D: the KeyMaster storage limit** for groups with many commits [open].
- **E: Marmot admin rules** in groups Alice did not create, and whether an auto-commit rule for others' Update
  proposals is acceptable to the Marmot spec [open].
- **All options:** the timing of MC2's NIP-46 call right after each own commit is visible to whoever sees both the
  relay and the NIP-46 traffic [analysis].

## 10. Code references

| Claim | Where |
|---|---|
| Who may commit what (self-update, SelfRemove-only, same-account, admin-required) | MDK `crates/cgka-engine/src/commit_class.rs:1-16`, :45-72 |
| Proposal rejected for a non-admin membership change | MDK `commit_class.rs:104-117` (`CommitAuthorityError`) |
| Only SelfRemove is auto-committed | MDK `crates/cgka-engine/src/auto_committer.rs:1-12` |
| Superseded own commits are re-issued against the canonical state | MDK `crates/cgka-engine/src/own_commit_intent.rs:1-23`, :39, :115 |
| Branch depth outranks the ordering key | MDK `crates/cgka-engine/AGENTS.md:165-168` |
| Past epochs kept | MDK `crates/cgka-engine/src/wire_format.rs:46` (`DEFAULT_MAX_PAST_EPOCHS` = 5) |
| Path secret override hook | upstream OpenMLS `openmls/src/treesync/diff.rs:301-315`, used at :367-379 |
| Own commit that is not the pending one | upstream OpenMLS `openmls/src/group/mls_group/processing.rs:1108-1117` (`OwnCommitMismatch`) |
| Unique keys within a tree | RFC 9420 §16.7 |
| Forward secrecy and post-compromise security | RFC 9420 §16.6 |
