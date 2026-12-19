# 0007 fix: getting ps0 to Alice's own seat

## 1. What this is

**Problem (from [0007](0007-alice-commits.md)):** when Alice commits from device 1, device 2 can't follow. MLS
encrypts each path secret only to the members on the **other** side of each node, and never to the committer's own
leaf. In one seat, MC2 is a second holder of that leaf, so nothing in the commit is for it, and it is stuck in epoch N.

**The missing link is one value: ps0**, the first path secret of the commit. Everything else follows from it by
hashing: ps1, …, the root, `commit_secret`, and so epoch N+1. If MC2 has ps0 (and Alice's new leaf key L', which the
HD-seed design already takes from the RS), it is in the same position as Bob and follows like him.

There are three ways to give MC2 ps0:

| | Option | Idea |
|---|---|---|
| **A** | **ps0 derived on KeyMaster** (recommended) | KeyMaster computes ps0 from a seat secret and the commit's public data. MC2 asks for the same value |
| B | ps0 sent in the commit | MC1 encrypts ps0 to a seat key and puts it in the commit's `authenticated_data` |
| C | ps0 sent in a separate Nostr event | MC1 sends ps0 to Alice's own Nostr key, e.g. as a gift wrap |

**Recommendation: A.** The commit stays plain, standard MLS: no extra data, no Marmot spec change, nothing other
clients must adopt, and nothing that shows a seat has more than one device. B is the fallback. C is rejected.

This file describes the HD-seed design. Today's code is in section 9.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.
[proposed] a new method or format, does not exist yet.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s) |
| **Bob, David** | other members, normal one-device users |
| **ps0** | the first path secret of a commit. Random in standard MLS. Every other path secret and `commit_secret` follow from it |
| **L'** | Alice's new leaf encryption key in the commit. In option A also from the seat secret |
| **seat secret** | a secret on KeyMaster, derived from Alice's seed, used only for option A [proposed] |
| **g** | the seat generation: a counter KeyMaster raises when a device is cut off (section 7) |

## 3. Background: why ps0 is enough

Example: Alice removes Carol. Before, the tree is Alice, Bob, Carol, David. Carol's leaf and every node above it are
emptied, because Carol knew their keys:

```
              3 (root)          ← ps1, new
           /          \
   ps0 → 1             5        ← emptied (Carol knew it), stays empty
      /   \           /   \
  0 Alice  2 Bob  4 (empty) 6 David
```

```
ps0 = random (standard MLS)                 node 1
ps1 = DeriveSecret(ps0, "path")             node 3, root
commit_secret = DeriveSecret(ps1, "path")
node key pair = DeriveKeyPair(DeriveSecret(ps, "node"))
```

`DeriveSecret` is HKDF-Expand with SHA-256: one-way, so ps1 gives nothing about ps0. All values are 32 bytes.

| Who | Receives | Computes |
|---|---|---|
| Bob | ps0, encrypted to his leaf key | ps1, node 1 and root keys, `commit_secret` |
| David | ps1, encrypted to his leaf key (node 5 is empty, so MC1 encrypts to what is below it) | root key, `commit_secret` |
| Carol | nothing she can open | — removed |
| **MC2** | **nothing** | ❌ |

Then every member mixes in the previous epoch:
`epoch_secret[N+1] = mix(init_secret[N], commit_secret)`. MC2 has `init_secret[N]`. ps0 is the only thing it lacks.

## 4. Option A: ps0 derived on KeyMaster (recommended)

### 4.1 Idea

Neither ps0 nor Alice's new leaf key L' is drawn at random on MC1. KeyMaster computes both from a seat secret and
data that is already in the signed commit:

```
c   = group_id || epoch N || H(proposals)
ps0 = HKDF(seat_secret[g], "marmot one-seat ps0"  || c)
L'  = DeriveKeyPair(HKDF(seat_secret[g], "marmot one-seat leaf" || c))
```

| Input | Why | MC2 gets it from |
|---|---|---|
| `seat_secret[g]` | only Alice's seat can compute ps0 and L' | its RS (KeyMaster) |
| `group_id`, epoch N | different values per group and per epoch | the commit header (`FramedContent`) |
| `H(proposals)` | different commits on the same epoch get different values (section 4.2) | the commit's `proposals` field |

Every input except the seat secret is **in the public part of the commit**, so MC2 can rebuild the exact request. The
UpdatePath itself can't be an input (it is made from ps0), so `H(proposals)` stands in for "this commit".
`H(proposals)` is the hash of the `proposals` field exactly as serialized in the commit (the `ProposalOrRef` vector),
so inline proposals and proposal references both work.

ps0 and L' still look random to everyone without the seat secret, Bob included. To the group the commit is ordinary
MLS.

### 4.2 Why `H(proposals)` must be in the input

The rule from MLS: a path secret must never be shared between two **different** commits. A second commit on the same
group and epoch happens when both devices commit at once, when a publish fails and Alice does something else, or
when a retry has to include a new proposal.

With `c = group_id || epoch` only, take MC1 committing `Add(Carol)` and MC2 committing `Remove(Eve)`, both on epoch N:

- `Add(Carol)` is encrypted to every member, Eve included. Eve decrypts a path secret from it.
- `Remove(Eve)` wins, but would use the **same** path secrets and `commit_secret`.
- Eve has `init_secret[N]`, so she computes epoch N+1. The removal fails.

With `H(proposals)` in `c`:

| Second commit on (G, N) | Result |
|---|---|
| Different proposals | different ps0: what Eve learns from one tells nothing about the other |
| The same proposals (retry, or both devices) | the same ps0 and L'. Harmless: the same proposals give the same tree, so each path secret goes to exactly the same members, and nobody learns anything new. The commits are not byte-identical (HPKE encryption uses a fresh ephemeral key each time) |
| A different epoch | different ps0 anyway |

No counter is needed, and KeyMaster keeps no state for this except g. A counter `G:N:count` on KeyMaster would also be
safe, but needs state per group and epoch, and MC2 would have to try the issued counts to find the right one.

### 4.3 The seat secret on KeyVault

```
seat_secret[g] = m / 44' / 1242' / mangle(email)' / <alg>|0|PATH(2)' / 0|g'      [proposed]
```

| Level | Value | Means |
|---|---|---|
| Coin type | 1242 | MLS (KeyVault's protocol number; Nostr is 1237) |
| Account | `mangle(email)` | Alice's identity |
| Role 0 `SIGN` | index 0 | signature key S (exists) |
| Role 1 `HPKE` | counter 0, 1, 2, … | key package init keys (exists) |
| **Role 2 `PATH`** | g, the seat generation | **seat secret**, never leaves KeyVault [proposed] |

- **Hardened** (`'`): a leaked child value can't reveal the parent or its siblings.
- **Its own branch**: never also used as a signing or HPKE key.
- **HKDF inside KeyVault**: the device gets only ps0 and L', and learns nothing about the seat secret. KeyVault's
  export function makes this a standard operation.
- **Never export the seat secret.** A device holding it could compute every future ps0 itself, and lock-out (section
  7) would not work.

**Role 1 and role 2 need no syncing.** Role 1 is a counter, used only for key package init keys, which are published
and must be new each time; the counter lives on KeyMaster, so both devices can't take the same index. Role 2 has no
counter: its values come from the commit. Today's API also derives tree encryption keys from the HPKE counter
(`key_type: "enc"`); for own commits, L' moves to role 2, so MC2 finds it from the commit without knowing an index.

The KeyMaster side is written up as a requirement: method `mls_derive_commit_secrets(mls_pubkey, group_id, epoch,
proposals_hash)` returning ps0 and L' [proposed].

### 4.4 One device: MC1 commits

```mermaid
sequenceDiagram
    participant RS1
    participant RS1
    participant MC1
    participant Relay
    participant Bob
    participant David
    Note over MC1,David: epoch N
    MC1->>MC1: MLS: fix the proposals, H(proposals)
    MC1->>RS1: NIP-46 mls_derive_commit_secrets(group, N, H(proposals)) [proposed]
    RS1-->>MC1: ps0, L'
    MC1->>MC1: MLS: UpdatePath from ps0 (path_secret_override), encrypt ps0 to Bob, ps1 to David
    MC1->>RS1: NIP-46 mls_sign(commit)
    RS1-->>MC1: signature (S)
    MC1->>Relay: EVENT kind 445 commit (epoch N transport key)
    MC1->>MC1: MLS: merge after publish: epoch N+1
    Relay-->>Bob: commit → ps0 → epoch N+1 ✅
    Relay-->>David: commit → ps1 → epoch N+1 ✅
```

The message is the commit of 0007 section 3.2, unchanged. Nothing is added.

### 4.5 Device 2 updates its state

```mermaid
sequenceDiagram
    participant RS2
    participant MC2
    participant Relay
    Note over MC2: epoch N
    Relay-->>MC2: kind 445 commit, from Alice's leaf
    MC2->>MC2: Nostr: outer decrypt ✅ (epoch N transport key)
    MC2->>MC2: MLS: sender = own leaf, not my pending commit
    MC2->>MC2: MLS: check the signature (S) first
    MC2->>MC2: read group_id, N, H(proposals) from the commit
    MC2->>RS2: NIP-46 mls_derive_commit_secrets(same inputs) [proposed]
    RS2-->>MC2: ps0, L' (the same as MC1 got)
    MC2->>MC2: MLS: check L'.pub = the new leaf in the commit
    MC2->>MC2: MLS: ps0 → ps1 → commit_secret, node keys
    MC2->>MC2: MLS: check derived public keys = UpdatePath keys
    MC2->>MC2: MLS: epoch N+1, check confirmation_tag ✅
```

**Signature first:** the signature by S covers group id, epoch, proposals and the UpdatePath, so the inputs MC2 sends
to KeyMaster are exactly what Alice's seat signed. MC2 checks it before asking KeyMaster, so it never computes
secrets for a commit someone else forged "from Alice's leaf".

**The check:** MC2 compares the public keys it derives with the `encryption_key`s in the UpdatePath (as OpenMLS
ValSem204 does for any receiver), and then the `confirmation_tag`. If both match, MC2 has the same epoch as MC1 and
Bob. If not, it refuses the commit and reports it: a broken sibling or a tampered commit.

### 4.6 Work needed

1. **KeyVault and KeyMaster:** role 2 on a hardened branch, `mls_derive_commit_secrets` returning ps0 and L', the seat
   generation g [proposed]. It answers only devices that are still allowed (section 7). Also in the dev vault
   (`sa-daemon`) and the signing-agent API spec, with test vectors.
2. **OpenMLS, sending side:** take ps0 and L' from outside instead of random. Upstream already has the hook:
   `derive_path(..., path_secret_override)`, added for the virtual-clients draft (OpenMLS `treesync/diff.rs:301-315`,
   used at :367-379) [code]. It needs a public API for this use, not only the virtual-clients one.
3. **OpenMLS, receiving side:** accept a commit from the own leaf that is not the device's own pending commit (today
   `OwnCommitMismatch`, see 0007 section 4.2), with ps0 and L' given from outside, and run the key check.
4. **MDK:** on commit, ask the RS for ps0 and L' after fixing the proposals; on receive, detect an own-leaf commit, ask the RS, process.
5. **Marmot spec:** nothing. Other clients see standard MLS.

### 4.7 Relation to the virtual-clients draft

The IETF virtual-clients draft does the same thing with a different source: siblings derive the "Path Generation"
secret and the leaf "Encryption Key" from a shared **emulation group** (OpenMLS `components/vc_derivation_info.rs`).
Option A uses **KeyMaster** as that shared source instead of a second MLS group.

One difference: the draft carries an encrypted `DerivationInfo` in the new leaf (component `0x667A`), so siblings know
which secret was used. A leaf with that component shows a virtual client. Option A needs no such field, because MC2
rebuilds the inputs from the public commit.

## 5. Option B: ps0 sent in the commit (fallback)

### 5.1 Idea

ps0 stays random. MC1 adds it, encrypted to a seat key held by KeyMaster, to the commit's `authenticated_data`: a
standard MLS field the sender fills, covered by the signature, not encrypted by MLS (set with `MlsGroup::set_aad`,
OpenMLS `group/mls_group/mod.rs:285`; MDK leaves it empty today, MDK `cgka-engine/src/wire_format.rs:99`) [code].

```
kind 445 event
└─ content: encrypted with the epoch N transport key
   └─ MLSMessage (PublicMessage)
      └─ FramedContent {
           group_id, epoch: N, sender: member(Alice's leaf),
           authenticated_data: SelfPathSecret {                          ← new
               kem_output: HPKE encapsulation to the seat key K[g]
               ciphertext: AEAD(ps0 || L' slot), fixed length
           },
           content: Commit { proposals, path: UpdatePath }              ← unchanged
         }
         + signature by S (covers authenticated_data)
```

MC2 opens it with `mls_hpke_decap` on its RS (already in the signing-agent API), then continues as in 4.3.

The blob must be encrypted on its own: the outer kind-445 layer uses the epoch N key, which a member **removed by
this commit** still has. No key id in clear: MC2 just tries its seat key.

### 5.2 Why it is only the fallback

A blob that only multi-device seats send shows exactly that. To hide it, the Marmot spec would have to make it
**mandatory on every commit from every client**, single-device ones included, always the same size, with random
content when there is no path. Until every client does that, a commit with a blob marks a one-seat White Noise user.

| | A: derived | B: blob |
|---|---|---|
| Extra data in the commit | none | one HPKE ciphertext |
| Marmot spec change | none | format, and "every client always sends" |
| Detectable | no | only hidden once **all** clients send blobs |
| KeyMaster | new method `mls_derive_commit_secrets` | existing `mls_hpke_decap` |
| OpenMLS patch | inject ps0 (hook exists) + receive own commit | return ps0 + receive own commit |
| ps0 | deterministic from the seat secret | fresh random |
| Lock out a lost device | KeyMaster refuses; raise g | KeyMaster refuses; raise g; or a random blob |

B keeps MLS's fresh randomness for ps0. That advantage is small in practice: if the seat key is derived from the seed
too, whoever has the seed can open every blob, just as they could compute every ps0 in A (section 8).

## 6. Option C: ps0 in a separate Nostr event (rejected)

MC1 sends ps0 to Alice's own Nostr key (NIP-44, e.g. as a gift wrap) next to the commit. MC2 opens it with
`nip44_decrypt` on its RS.

- **Visible:** a kind-1059 gift wrap carries a `p` tag with the recipient. The relay sees "Alice receives something
  every time this group gets a commit". Hiding that needs every client to send itself one after every commit.
- **Two events:** either can arrive first, or not at all. MC2 must wait and match them. The epoch can't be tagged in
  clear (it would tie the event to the group).
- **Retention:** relays may keep gift wraps for a different time than kind 445.

Its only advantage: no OpenMLS change on the **sending** side. Usable as a quick prototype, not as the design.

## 7. Locking out a lost device

A stolen device holds the same leaf as MC2. Whatever lets MC2 follow Alice's commits would let a thief follow them
too. MLS normally locks out a stolen copy with the victim's **own** commit: its fresh ps0 is encrypted to nobody on
the victim's side (post-compromise security, RFC 9420 §16.6). A and B deliberately give that ps0 to the own side, so
the lock-out has to come from KeyMaster:

1. **Cut the device off at KeyMaster.** KeyMaster stops answering it: no `mls_derive_commit_secrets` (A), no
   `mls_hpke_decap` (B), no `mls_sign`. The thief can no longer sign as Alice.
2. **Raise the seat generation g.** New ps0 (A) or blobs (B) use `seat_secret[g+1]` / `K[g+1]`, which KeyMaster gives
   only to the devices still allowed.
3. **Commit from an allowed device.** From that epoch on, the thief's copy can't follow: the commit's ps0 is computed
   from (or encrypted to) generation g+1.

Until step 3, the thief reads whatever is sent in the current epoch, like any stolen MLS state. A commit is needed
anyway: cutting the device off at KeyMaster stops new calls, but the epoch keys already on the device stay valid.

Option B allows one more variant: a blob with random content that nobody can open. It locks out **every** other
device on the seat, the legitimate ones too, so they must rejoin the seat.

**Not allowed:** encrypting the blob (B) to Alice's **old leaf key**. The thief holds that key, so no commit could
ever lock it out.

## 8. Open questions

- **The seed and the relay archive.** Kind-445 events stay on the relays. Whoever has Alice's seed can compute every
  ps0 (A) or open every blob (B, with a seed-derived seat key). With a starting state (a stolen device, or a Welcome
  opened with a seed-derived init key) they can follow the group forward through the whole archive, past Alice's own
  commits. In standard MLS her own commit would lock them out. This is the HD-seed trade-off of
  `key-management/keyvault-mls-design.md` ("the mnemonic is a single point of compromise"), now also for MLS
  post-compromise security [analysis].
- **Seat secret per account or per group?** Per group limits the damage of one leaked secret; per account is simpler
  [open].
- **L' private key:** KeyMaster returns it with ps0 (simple), or keeps it and MC2 uses `mls_hpke_dh` on later
  commits (stricter; then `mls_hpke_dh` must find a role-2 key from the commit inputs, not from a counter) [open].
- **Which `<alg>` value role 2 sits under:** the existing roles are curve keys, the seat secret is a raw 32-byte
  value [open].
- **Where g lives and how MC2 learns it changed.** Option A needs no field, but MC2 must ask KeyMaster with the right
  g. KeyMaster can answer with the current g [open].
- **Other signs of one seat** that this fix does not hide: two commits from the same leaf on the same epoch, sender
  ratchet reuse (0006, 0009), the timing of MC2's NIP-46 calls right after each Alice commit, two IP addresses [analysis].
- **Commits without a path** (an Add-only commit can omit it, RFC 9420 §12.4): nothing to derive, MC2 follows from the
  commit alone. MDK always adds a path today (0007 section 4.5).

## 9. How it is today

| | Today (M1) | HD-seed design | HD-seed + option A |
|---|---|---|---|
| ps0 | random on MC1 | random on MC1 | from KeyMaster |
| L' | random on MC1 | from the RS (HPKE counter) | from KeyMaster, seat secret (role 2) |
| MC2 follows Alice's commit | ❌ | ❌ | ✅ [analysis] |

In today's code MC2 is not in the same seat in the first place (0001, 0003), so the question doesn't come up yet.

## 10. Test cases

1. MC1 adds Carol (option A): Bob, Carol and MC2 reach N+1, with the same exporter secret (compare hashes).
2. MC1 removes Carol: Bob and David reach N+1, MC2 reaches N+1, Carol does not.
3. A tampered commit (one bit of an UpdatePath key flipped): MC2's key check fails, it stays in N and reports it.
4. A client without the change (Bob on stock MDK) processes Alice's commits normally.
5. MC1 and MC2 commit **different** changes on the same epoch (add Carol, remove Eve): different ps0. If the removal
   wins, Eve can't compute N+1, though she could read the other commit.
6. MC1 and MC2 commit the **same** change on the same epoch: the same ps0 and L', all devices pick the same winner.
7. Lock-out: device 2 is cut off and g raised; MC1 commits; device 2's copy stays in N, a new device 3 follows.
8. A commit from a one-seat device and one from a single-device client: no field or size that tells them apart.
