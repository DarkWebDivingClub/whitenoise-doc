# 0002 Alice creates a group with Bob

**Headline:** Alice, on D1, creates a group "Lunch" and adds Bob.

The HD-seed design for this step: `whitenoise-doc/examples/group-creation-example-hdseed.md` steps 6-11 (RD below), and
`protocol/mdk-key-flow.md` section 4 (MKF).

## 1. One device

```mermaid
sequenceDiagram
    participant D1
    participant Phone
    participant Relay
    participant Bob
    D1->>D1: new group: random group id G, epoch 0, tree [Alice]
    Note over D1: epoch-0 secrets random, outer key K0 = exporter(epoch 0). Nothing published (RD 6)
    D1->>Relay: fetch Bob's key package (RD 7)
    D1->>D1: commit: Add(Bob) + UpdatePath
    Note over D1: UpdatePath: random path secrets, Alice's new leaf key (RD: from the phone, index +1)
    D1->>Phone: mls_sign(commit)
    D1->>Relay: commit, kind 445, h = G's transport id, outer encryption with K0 (RD 9)
    Note over D1: merge after publish: epoch 1, tree [Alice, Bob], Alice's generation 0
    D1->>Relay: Welcome for Bob, gift-wrapped to Bob (kind 1059, RD 10)
    Relay-->>Bob: Welcome
    Note over Bob: phone opens it (mls_hpke_decap), epoch 1, same secrets as D1 (RD 11)
```

**MLS state after this step (D1):** group G, epoch 1, tree [Alice, Bob], epoch-1 secrets, outer key K1, Alice's sender
ratchet at generation 0, Bob's at generation 0. Epoch-0 secrets deleted.

The commit **is** published (MKF section 4, RD 9), but RD 9 says its outer key K0 is one "only Alice has".

## 2. Two devices

```mermaid
sequenceDiagram
    participant D1
    participant D2
    participant Phone
    participant Relay
    participant Bob
    D1->>D1: group G, epoch 0, random secrets
    D1->>Relay: commit (kind 445, h = G's id, encrypted with K0)
    D1->>Relay: Welcome gift-wrapped to Bob
    D2->>Relay: read Alice's events
    Note over D2: The Welcome is wrapped to Bob: D2 can't open it
    Note over D2: The commit is tagged with G's id: D2 doesn't know that id, so it never asks for it
    Note over D2: Even if it found it: K0 is random on D1, so D2 can't open it
    Note over D2: ❌ D2 doesn't know group G exists
```

### What D2 can rebuild from signals

| Value | D2 gets it? | Why |
|---|---|---|
| That G exists, its id | ❌ | random on D1 (RD 6); nothing addressed to Alice is published |
| Epoch-0 secrets, K0 | ❌ | random on D1, never sent |
| The commit | ❌ | outer layer needs K0. Inside: it is Alice's own commit, OpenMLS refuses it (`OwnCommit`), and the path secrets are encrypted to Bob, not to Alice's own leaf [code + RFC, `../m2-d1-reading.md` 5.3] |
| Epoch-1 secrets, tree | ❌ | only in Bob's Welcome, encrypted to **Bob's** init key |
| Alice's new leaf key | ⚠️ | in the HD-seed design it comes from the phone, so D2 could get the private part. But without the rest it is no use |

**Stronger problem than 0001:** creating a group is a purely local act. D2 gets **no signal it can read**, so it can't
even start to rebuild. The HD-seed design moves the **long-term keys** to the phone, but the **group secrets** (group id,
epoch secrets, path secrets) are still random on D1.

## 3. Order

Nothing to order between D1 and D2, because D2 sees nothing.

## 4. Result

| | |
|---|---|
| Today (M1) | ❌ D2 never hears of the group |
| HD-seed design | ❌ same: it fixes keys, not group secrets |

## 5. Ways to fix (for discussion)

1. **A Welcome to Alice's own seat.** D1 also sends a Welcome gift-wrapped to Alice herself, encrypted to one of Alice's
   phone-derived init keys (0001). D2 reads it like any other invite, the phone opens it, and D2 gets G, epoch 1 and the
   tree. [analysis] This is "D1 sends its state", but as a normal relay signal, which fits the one-seat model.
   - [open] OpenMLS makes a Welcome only for members being added. A Welcome for a leaf already in the tree (Alice's own)
     probably needs a patch on both sides.
2. **Derive the group secrets from the phone** (group id and epoch-0 secrets from a phone path + group number). D2 could
   compute epoch 0 and K0, then find and open the commit. But the commit's path secrets are still random and encrypted to
   Bob only (→ 0007). Would need the path secrets from the phone too: deterministic commits. [analysis] Bigger change.

## 6. Questions

- [open] Which fix for group creation: 1, 2 or another? KMD:128 says "any device
  can rejoin groups", but no document shows how.
