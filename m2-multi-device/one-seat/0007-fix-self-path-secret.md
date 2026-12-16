# 0007 fix: Alice sends the path secret to her own seat

**Problem (from [0007](0007-alice-commits.md)):** when Alice commits from D1, D2 can't follow. Nothing in the commit
is encrypted to a key D2 holds, so D2 can't compute epoch N+1 and is stuck in epoch N for that group.

**Proposal:** D1 puts the first path secret, encrypted to a key only Alice's seat can open, into the commit's
`authenticated_data`. D2 opens it with the phone and computes epoch N+1 itself. Other members change nothing.

**Every Marmot client sends it on every commit**, also single-device users. Otherwise the blob itself would show that
a seat has more than one device (section 4).

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

## 1. Why D2 is stuck

The new epoch's keys come from two inputs:

```
joiner_secret = ExpandWithLabel(Extract(init_secret_N, commit_secret), "joiner", GroupContext_N+1)
epoch_secret  → encryption secret, exporter secret (next kind-445 key), init_secret_N+1, ...
```

D2 has `init_secret_N` (it is in epoch N) and can read the whole public part of the commit. It lacks `commit_secret`.

Example: Alice (leaf 0) and Bob (leaf 1) are in a group. Alice, on D1, adds Carol (leaf 2).

```
              3 (root)
           /          \
        1               5
      /   \           /   \
  0 Alice  2 Bob   4 Carol  6 (empty)
```

Numbers are node positions. Alice's direct path is 1, 3. Her copath (the other side at each step) is Bob (2) and the
subtree under 5.

D1 builds the UpdatePath [code: OpenMLS `treesync/diff.rs:290-304`, `treesync/node/parent_node.rs:117`]:

```
ps0 = 32 random bytes                    secret for node 1
ps1 = DeriveSecret(ps0, "path")          secret for node 3 (root)
commit_secret = DeriveSecret(ps1, "path")
node key pair  = DeriveKeyPair(DeriveSecret(ps, "node"))   for each node
```

Alice's new leaf key L' is separate: random in OpenMLS, from the phone in the HD design. It is not linked to ps0.

Each path secret is encrypted to the members on the other side of its node [code: `treesync/treekem.rs:45-80`]:

| Node | Secret | Encrypted to |
|---|---|---|
| 1 | ps0 | Bob's leaf key |
| 3 | ps1 | nobody: only Carol is on the other side, and she gets ps1 in her Welcome |
| Alice's leaf | — | never: she made the secrets herself |

MLS assumes one leaf has one holder, so the committer never encrypts to itself. In the one-seat design, D2 is a second
holder of the same leaf. OpenMLS also refuses the commit outright: a commit from your own leaf is rejected as
`OwnCommit` [code: `group/mls_group/staged_commit.rs:164-169`]. Even without that, `decrypt_path` looks for the entry
for D2's leaf and finds none (`MissingOwnLeaf`).

Commits from Bob are not a problem: he encrypts to Alice's leaf key, which D2 holds in the HD design (see 0008).

## 2. Why not just add a ciphertext to the UpdatePath

The ciphertexts in each `UpdatePathNode` are matched by position to the members on the other side of that node.
Alice's leaf is never on that list, so there is no slot for her. An extra entry is outside the standard, and other
clients may reject the commit [RFC 7.6, 12.4.2, check]. Changing that rule would change MLS for every member.

## 3. The proposal: put it in `authenticated_data`

Every MLS message has an `authenticated_data` field that the sender fills. It is covered by the sender's signature, but
not encrypted at the MLS level. OpenMLS sets it with `MlsGroup::set_aad` [code: `group/mls_group/mod.rs:285`]. MDK
leaves it empty today [code: MDK `cgka-engine/src/wire_format.rs:99`].

The commit then looks like this:

```
kind 445 event (pubkey: one-time key, tag h: nostr group id)
└─ content: ChaCha20-Poly1305 with the epoch N key, MLS-Exporter("marmot", "group-event", 32)
   └─ MLSMessage (PublicMessage; MDK sends commits as PublicMessage, cgka-engine/src/wire_format.rs:5)
      └─ FramedContent {
           group_id, epoch: N, sender: member(leaf 0),
           authenticated_data: SelfPathSecret {                         ← new
               kem_output: HPKE encapsulation to Alice's seat key K
               ciphertext: AEAD(ps0 || L' slot), fixed length
           },
           content_type: commit,
           content: Commit { proposals: [Add(Carol)], path: UpdatePath }   ← unchanged
         }
         + signature by S (covers authenticated_data)
         + confirmation_tag, membership_tag
```

HPKE `info`/context should bind the group id and epoch N, so the blob can't be moved to another commit [analysis].

There is no key index or key id in the blob: that would show which key it is for. D2 knows its own seat key and just
tries it.

### What to send

**ps0.** From it D2 derives ps1, `commit_secret` and the private keys of nodes 1 and 3. It needs the node keys later to
read commits from Bob and Carol, so `commit_secret` alone is not enough.

D2 also needs Alice's new leaf private key L'. In the HD design it gets L' from the phone (next HPKE index, as in 0001).
In M1 L' is random, so D1 would have to put it in the blob too.

### Which key to encrypt to

| Key | D2 opens it with | Cost |
|---|---|---|
| A **seat HPKE key that stays on the phone** (fixed index K on the MLS HPKE path) | `mls_hpke_decap`, already in the signing-agent API | One phone round trip per own commit. Stolen device state is not enough to open it |
| Alice's **old leaf key** L (D2 holds it in HD) | Local HPKE, no phone call | Weakens post-compromise security: whoever stole Alice's old device state can read her new epoch, so her own commit no longer locks a thief out |

**Recommended: the phone-held seat key.** No new KeyMaster method is needed.

### Why it must be encrypted again

The outer kind-445 layer uses the epoch N key. Every member of epoch N can open it, **including a member this commit
removes**. Without its own encryption, a removed member would read ps0 and follow the group into epoch N+1.

## 4. Always send it, from every client

A seat with two devices must not be visible to the other members or to the relay. If only multi-device seats sent the
blob, its presence alone would give them away. So the Marmot spec makes it **mandatory on every commit, from every
client**:

| Rule | Why |
|---|---|
| Every commit carries a `SelfPathSecret`, single-device or not | Its presence tells nothing |
| Always the same length: ps0 plus a fixed slot for L' (zero-filled when L' comes from the phone) | Its size tells nothing |
| No key id, no index, no flag in clear | Its content tells nothing |
| Encrypted to the committer's own seat key, real HPKE also for single-device users | Looks the same as a real one, and keeps the option of adding a device later |
| A commit without an UpdatePath still carries a blob of the same size (random key, random content) | Commit type tells nothing extra |
| Receivers never answer, acknowledge or react to the blob | Nothing on the relay shows that someone opened it |

Other members can't tell whether anyone opens the blob, because opening it publishes nothing. The phone call
(`mls_hpke_decap`) goes over the device's own NIP-46 channel, not to the group.

Cost: one HPKE encryption (~80 bytes plus the secret) per commit for everyone, and a commit is rare compared with chat
messages.

**This hides the blob, not the seat.** Other signs of two devices on one leaf must be hidden separately (see 0006, 0009,
0010):
- two commits from the same leaf on the same epoch (D1 and D2 at once), which a single client never does;
- two messages with the same sender-ratchet generation from the same leaf;
- key package publishing patterns (0001), and two devices on different IP addresses talking to the relays.

## 5. What each reader does

```mermaid
sequenceDiagram
    participant D1
    participant Phone
    participant Relay
    participant Bob
    participant D2
    Note over D1,D2: epoch N
    D1->>D1: commit: Add(Carol) + UpdatePath (ps0 random)
    D1->>D1: SelfPathSecret = HPKE(seat key K, ps0), put in authenticated_data
    D1->>Phone: mls_sign(commit)
    D1->>Relay: kind 445, epoch N key
    Note over D1: merge: epoch N+1
    Relay-->>Bob: commit
    Bob->>Bob: ignore authenticated_data, decrypt ps0 from the path ✅ N+1
    Relay-->>D2: commit
    D2->>D2: outer decrypt ✅ (epoch N key), sender = own leaf
    D2->>Phone: mls_hpke_decap(K, kem_output)
    Phone-->>D2: shared secret
    D2->>D2: open ps0, derive ps1, node keys, commit_secret
    D2->>D2: check derived public keys = UpdatePath keys
    Note over D2: ✅ epoch N+1, same exporter secret as D1
```

| Reader | Change needed |
|---|---|
| **Bob, Carol** (any other client) | None. They ignore `authenticated_data` |
| **A member being removed** | None. Can open the outer layer, not `SelfPathSecret` |
| **D2** | Accept own-leaf commit, take ps0 from `authenticated_data`, verify, merge |

**The free check:** after deriving everything from ps0, D2 compares its public keys with the `encryption_key`s in the
UpdatePath (the same check as OpenMLS ValSem204). If they match, ps0 is the real one and D2 is in the same epoch as
Bob. If they don't, D2 rejects the commit and stays in N (and should raise an error: that means its sibling is broken
or the blob was tampered with).

## 6. Work needed

1. **Marmot spec.** Define `SelfPathSecret`, its fixed size, and where it sits in `authenticated_data`. Make it
   **mandatory on every commit** for every client (section 4), and make receivers ignore it unless the commit is from
   their own leaf. Use the SafeAAD framing from
   the MLS extensions draft (component id per user), so it doesn't clash with other uses of the field. MDK already
   mentions SafeAAD [code: MDK `cgka-engine/src/app_components.rs:2536`] [open: check status].
2. **OpenMLS patch, sending side.** Hand ps0 back from commit creation (today it stays inside `derive_path`), so MDK can
   build the blob before `set_aad`. Note: `authenticated_data` is signed, so the blob must be ready before signing.
3. **OpenMLS patch, receiving side.** Remove the `OwnCommit` refusal when a `SelfPathSecret` is present, and a variant of
   `decrypt_path` that takes ps0 from outside instead of decrypting it.
4. **KeyMaster.** A fixed HPKE index K per seat for this. `mls_hpke_pubkey_at` / `mls_hpke_decap` already exist
   [open: decide K, and whether it's per group or per account].
5. **MDK.** Build the blob on every commit, also on single-device accounts; on receive, detect own-leaf commit, call
   the phone, process.

## 7. Compared with fix 1 (phone derives ps0)

| | Fix 1: derived ps0 | This fix: self-send ps0 |
|---|---|---|
| ps0 | Deterministic from (group, epoch) | Stays random, as MLS intends |
| Extra data | None | One HPKE ciphertext in every commit, from every client |
| Detectable from outside | No | No, if every client sends it (section 4) |
| Phone | New derive function | Existing `mls_hpke_decap` |
| OpenMLS patch on D2 | Yes | Yes |
| D1 and D2 commit on the same epoch | Both get the **same** ps0, a collision risk | Each commit has its own secret |
| Other clients | Unchanged | Unchanged |

**Recommendation:** this fix over fix 1. It keeps MLS's fresh randomness, uses an existing phone call, and stays safe
when both devices commit on the same epoch.

## 8. Open questions

- Does any Marmot or MLS client reject a commit with non-empty `authenticated_data`? [open]
- Competing commits (D1 and Bob on the same epoch): the losing commit's blob is simply thrown away with it. D1 redoes
  its change on N+1 with a new ps0 [analysis].
- D2 offline for a long time: it must process commits in order, and the phone must still answer for K. The blob adds
  no new ordering need beyond the commit itself [analysis].
- M1 (random L'): sending L' in the blob works, but then the seat's leaf key lives in an event. Better to wait for the
  HD leaf key [analysis].
- Until all Marmot clients send the blob, a commit **with** one marks a White Noise one-seat user. Roll out the
  sending side to every client first, and turn on multi-device only after that [analysis].
- Which seat key does a client without KeyMaster use (local nsec, other signers)? Any HPKE key of its own is fine,
  nobody else can check [open: what to specify].

## 9. Test cases

1. D1 adds Carol with the blob: Bob, Carol and D2 reach N+1, with the same exporter secret (compare hashes).
2. D1 removes Bob with the blob: Bob can open the kind-445 event but not the blob, and does not reach N+1.
3. Tampered blob (one bit flipped): D2's key check fails, D2 stays in N and reports it.
4. A client without the patch receives the commit: it ignores `authenticated_data` and reaches N+1.
5. D1 and D2 commit on the same epoch: both blobs are valid, all devices pick the same winning commit.
6. Single-device commit and one-seat commit, side by side: same blob size, same fields, nothing in clear that differs.
7. A commit without an UpdatePath still carries a blob of the standard size.
