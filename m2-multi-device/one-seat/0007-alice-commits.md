# 0007 Alice changes the group from D1 (new epoch)

**Headline:** Alice, on D1, adds Carol (or removes someone, or refreshes her key). This makes a commit: epoch N → N+1.

The HD-seed design: `group-creation-example-hdseed.md` steps 8-9 ("Every commit includes an UpdatePath", "path secrets
encrypted to co-path nodes as usual").

## 1. One device

```mermaid
sequenceDiagram
    participant D1
    participant Phone
    participant Relay
    participant Bob
    Note over D1: epoch N
    D1->>D1: commit: Add(Carol) + UpdatePath
    Note over D1: UpdatePath: path secrets random on D1, each encrypted to the OTHER side of the tree
    Note over D1: Alice's new leaf key: HD = from the phone (next HPKE index), M1 = random
    D1->>Phone: mls_sign(commit)
    D1->>Relay: commit, kind 445, outer key of epoch N
    Note over D1: merge after publish: epoch N+1 (publish-before-apply, RD 8c)
    Relay-->>Bob: commit
    Bob->>Bob: decrypt his path secret, compute epoch N+1
    D1->>Relay: Welcome for Carol
```

## 2. Two devices

```mermaid
sequenceDiagram
    participant D1
    participant D2
    participant Relay
    participant Bob
    D1->>Relay: commit N to N+1, from Alice's leaf
    Relay-->>Bob: ✅ epoch N+1
    Relay-->>D2: commit
    D2->>D2: outer decrypt ✅ (epoch N key)
    Note over D2: OpenMLS: commit from my own leaf, refused (OwnCommit, staged_commit.rs:164-169)
    Note over D2: Even without that check: no path secret was encrypted to Alice's own leaf
    Note over D2: ❌ D2 can't compute epoch N+1. Stuck in epoch N in this group
    Bob->>Relay: message in epoch N+1
    Relay-->>D2: can't open (needs epoch N+1 key)
```

### What D2 rebuilds

| Value | M1 | HD | HD+F |
|---|---|---|---|
| The proposals (Add Carol), the new tree's public part | ✅ | ✅ | ✅ (in the commit) |
| Alice's new leaf private key | ❌ | ✅ phone | ✅ phone |
| Path secrets → commit secret → epoch N+1 | ❌ | ❌ | ❌ random on D1, encrypted to others |

**bbeaf6ec doesn't help:** it covers application messages, not commits. [code, `../m2-d1-reading.md` 5.3]

This is the **hardest scenario**, and it happens often: every invite, removal and key refresh from either device.

## 3. Order

Before order even matters, D2 can't follow. Once it can (fixes below), two more rules are needed:
- **Competing commits.** D1 and Bob (or D1 and D2) can both commit on epoch N. Only one may win, and every device must
  pick the same one. Marmot's rule, from memory: earliest `created_at`, tie → lowest event id [open: check MDK]. The
  loser re-does its change on N+1.
- **Messages around a commit.** Messages of epoch N that arrive after the commit must still be readable: OpenMLS keeps a
  few past epochs (`max_past_epochs`) [open: MDK's value].

## 4. Result

❌ in all variants. **D2 is stuck after any commit from its own seat.**

## 5. Ways to fix (for discussion)

| Fix | Idea | Problem |
|---|---|---|
| 1. Path secret from the phone | D1 asks the phone for the first path secret, derived from (group, epoch). D2 asks for the same one and computes the whole path itself | MLS wants it random. Security then depends on the phone path, not on fresh randomness. Phone needs a new function. Works for every kind of commit [analysis] |
| 2. Commits without a path | An Add-only commit may skip the UpdatePath, then the commit secret is zero and D2 can compute N+1 from the commit alone (needs the OwnCommit check removed) | RFC 9420 requires a path for Remove and Update. So only for invites. RD says "every commit includes an UpdatePath" [RFC 12.4, check] |
| 3. Welcome to own seat after each commit | D1 sends a Welcome for epoch N+1 to Alice herself (0002 fix 1) | State copy through the relay; OpenMLS patch; one extra event per commit |
| 4. `virtual-clients-draft` (upstream OpenMLS) | Siblings derive the commit secrets from a shared hidden group | Unfinished, off in MDK, needs the hidden group to be in sync (`../m2-d1-reading.md` 5.5) |
| 5. Only one device ever commits | e.g. only D1 commits; D2 asks D1 to do it | Doesn't help: D2 still can't follow D1's commit |
| 6. Self-send the path secret | D1 puts ps0, encrypted to a seat key on the phone, in the commit's `authenticated_data`; D2 opens it with `mls_hpke_decap`. See [0007-fix-self-path-secret.md](0007-fix-self-path-secret.md) | OpenMLS patch on both sides; Marmot format for the blob |

Fix 1 fits the HD-seed model best: like the init keys in 0001, the secret comes from the phone and the relay tells D2 which
one. **This is the key open question.**

## 6. Test cases

1. D1 adds Carol: Bob and Carol reach N+1; D2 does not (shows the problem).
2. With fix 1: D2 reaches N+1, same exporter secret as D1 (compare hashes).
3. D1 and Bob commit on N at the same time: all devices pick the same winner.
