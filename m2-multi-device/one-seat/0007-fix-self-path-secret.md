# 0007 fix: getting ps0 to Alice's own seat

## 1. What this is

**Problem (from [0007](0007-alice-commits.md)):** when Alice commits from device 1, device 2 can't follow. MLS
encrypts each path secret only to the members on the **other** side of each node, and never to the committer's own
leaf. In one seat, MC2 is a second holder of that leaf, so nothing in the commit is for it, and it is stuck in epoch N.

**The missing link is one value: ps0**, the first path secret of the commit. Everything else follows from it by
hashing: ps1, …, the root, `commit_secret`, and so epoch N+1. If MC2 has ps0 (and Alice's new leaf key L', which the
HD-seed design already takes from the RS), it is in the same position as Bob and follows like him.

There are four ways to give MC2 ps0:

| | Option | Idea |
|---|---|---|
| **A** | **ps0 derived on KeyMaster** (recommended) | KeyMaster derives ps0 from Alice's seed and the commit's signed public data. MC2 asks for the same value |
| B | ps0 sent in the commit | MC1 encrypts ps0 to a seat key and puts it in the commit's `authenticated_data` |
| C | ps0 sent in a separate Nostr event | MC1 sends ps0 to Alice's own Nostr key, e.g. as a gift wrap |
| D | ps0 random, stored on KeyMaster | KeyMaster draws ps0 at random and keeps it until every device fetched it ([0007-fix-option-d](0007-fix-option-d.md)) |

**Recommendation: A.** The commit stays plain, standard MLS: no extra data, no Marmot spec change, nothing other
clients must adopt, and nothing that shows a seat has more than one device. B is the fallback. C is rejected. D keeps
those strengths and trades restore-from-seed for forward secrecy against seed theft; see section 8 and
[0007-fix-alternatives](0007-fix-alternatives.md) for the comparison.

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
| **L'** | Alice's new leaf encryption key in the commit. In option A derived on KeyMaster, private key stays there |
| **GroupContext[N]** | the public summary of epoch N every member holds: group id, epoch, tree hash, transcript hash, extensions (RFC 9420 §8.1) |
| **h** | the commit hash: `SHA-256("KeyMaster MLS one-seat v1" ‖ GroupContext[N] ‖ H(proposals))`, the index of ps0 and L' (option A) |
| **g** | the seat generation: a public counter on KeyMaster, raised when a device is cut off (section 7) |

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

This section matches the KeyMaster MLS key spec (draft, KeyMaster project), which owns the derivation. White Noise
states the requirement; KeyMaster decides how keys are derived and what may leave the vault.

### 4.1 Idea

Neither ps0 nor Alice's new leaf key L' is drawn at random on MC1. KeyMaster derives both from Alice's seed and
public data that Alice's signature on the commit already covers:

```
proposals_hash = Hash_suite( proposals )                 the ProposalOrRef vector, TLS-serialized as in the Commit
h   = SHA-256( "KeyMaster MLS one-seat v1" || GroupContext[N] || proposals_hash )
h_1 … h_8 = the first 248 bits of h, as 8 big-endian 31-bit indices

L'  : m/44'/1242'/mangle(id)'/2'/g'/h_1'/…/h_8'          X25519 key pair, never leaves the vault
ps0 : m/44'/1242'/mangle(id)'/3'/g'/h_1'/…/h_8'          32 raw bytes, the only value exported
```

| Input | Why | MC2 gets it from |
|---|---|---|
| Alice's seed | only Alice's seat can compute ps0 and L' | its RS (KeyMaster) |
| g, the seat generation | lock-out (section 7) | KeyMaster (public, in its metadata) |
| `GroupContext[N]` | the exact group, epoch, tree and history the commit is made on (section 4.2) | its own state for epoch N |
| `proposals_hash` | different commits on the same state get different values (section 4.2) | the commit's `proposals` field |

`GroupContext[N]` is the TLS-serialized group context of the epoch being committed **from** (RFC 9420 §8.1):
`protocol_version`, `cipher_suite`, `group_id`, `epoch`, `tree_hash`, `confirmed_transcript_hash`, `extensions`. For a
member sender, the commit's signature covers exactly this value (RFC 9420 `FramedContentTBS`; OpenMLS
`framing/mls_content.rs`, `FramedContentTbs::with_context`) [code]. MDK gets it with `MlsGroup::export_group_context()`
and `tls_serialize_detached()` (OpenMLS `group/mls_group/mod.rs:791`, `group/group_context.rs:43`) [code]. It must be
taken **before** the commit is created (MC1) or merged (MC2); afterwards it is already epoch N+1.

ps0 and L' look random to everyone without the seed, Bob included. To the group the commit is ordinary MLS.

### 4.2 Why the GroupContext and `H(proposals)` are in the input

The rule from MLS: a path secret must never be shared between two commits whose recipients differ. Every weaker
input broke it:

| Input | Breaks when | Example |
|---|---|---|
| `group_id ‖ epoch` | two different commits on the same epoch | MC1 commits `Add(Carol)`, MC2 `Remove(Eve)`. Eve decrypts a path secret from the add; the removal uses the same secrets, so Eve follows into N+1 |
| `+ H(proposals)` | two **branches** of the same epoch N (MDK resolves forks by branch selection and re-issues a superseded own commit) | Eve is a member on branch X only. Alice commits the same proposals on X and Y; Eve learns tree secrets of Y ([0007-fix-alternatives](0007-fix-alternatives.md) section 4) |
| same, any group | whoever **creates** a group chooses its `group_id` | Eve, removed from G, creates G' with the same `group_id`, steers it to the same epoch and waits for Alice to self-update (empty proposals) in both |
| path levels holding 31-bit truncations | an attacker can search 2³¹ candidates in minutes | Eve grinds a `group_id` whose truncation matches one of Alice's groups |

With the full `GroupContext[N]`: `tree_hash` fixes the members and their keys, `confirmed_transcript_hash` fixes the
history, and `proposals_hash` fixes the change. So equal `h` means the same tree and the same proposals, so every path
secret goes to exactly the same public keys: harmless. Any other group, branch or epoch gives a different `h`. 248
bits of `h` in the path keep that collision-resistant.

| Second commit on the same `GroupContext[N]` | Result |
|---|---|
| Different proposals | different ps0 |
| The same proposals (retry, or both devices) | the same ps0 and L', harmless. The commits are not byte-identical (HPKE uses a fresh ephemeral key each time) |

No counter is needed, and KeyMaster keeps no state for this except g (and the init index for role 1).

### 4.3 The keys on KeyVault

All MLS keys live on Alice's 1242 tree (MLS's KeyVault protocol number; Nostr is 1237):

| Role | Path | Key | Leaves the vault |
|---|---|---|---|
| 0 sign | `m/44'/1242'/mangle(id)'/0'/0'` | Ed25519 signature key S (unchanged) | public key only |
| 1 init | `m/44'/1242'/mangle(id)'/1'/index'` | X25519 key package init keys | public key, DH results |
| **2 leaf** | `…/2'/g'/h_1'/…/h_8'` | **L'**, X25519, depth 13 [proposed] | public key, DH results |
| **3 path** | `…/3'/g'/h_1'/…/h_8'` | **ps0**, 32 raw bytes, depth 13 [proposed] | **ps0**: the only export |

- **X25519 keys** come from the standard SLIP-10 curve25519 root. Today's init keys are converted from Ed25519; moving
  them changes every init public key, so **all KeyPackages must be republished** (one breaking KeyVault release
  together with roles 2 and 3) [proposed].
- **ps0** comes from a raw root of KeyVault's own, derived like SLIP-10. Export is allowed only on role 3 and only at
  full depth, so nothing above a single ps0 can leave the vault.
- **Hardened** (`'`) on every level: a leaked ps0 reveals nothing about its parent or siblings.
- **Init keys:** KeyMaster records the issued index per identity and never issues one twice.
- **Limits** for White Noise: g and the init index below 2²⁴; cipher suites with SHA-256 and X25519 only (0x0001,
  0x0003; Marmot uses 0x0001). KeyMaster refuses other suites, and a `group_context` whose cipher suite differs
  from `suite`. 0x0002 (P-256) would need the NIST P-256 root at the same paths [open].

**Roles 1, 2 and 3 need no syncing between the devices.** Role 1 is a counter on KeyMaster. Roles 2 and 3 have no
counter: their indices come from the commit.

### 4.4 Methods [proposed]

| # | Method | Returns |
|---|---|---|
| 12 | `mls_derive_commit_secrets(mls_pubkey, suite, group_context, proposals_hash)` | `generation` (g), `commit_hash` (h), `path_secret` (ps0), `leaf_hpke_pub` (L'.pub) |
| 13 | `mls_leaf_decap(mls_pubkey, generation, commit_hash, enc)` | the DHKEM `shared_secret` for a ciphertext sent to L' |

KeyMaster computes `h` itself, parses `group_context` and checks that its `cipher_suite` equals `suite`. For method
13 the vault does the X25519 DH with L'; ExtractAndExpand runs on KeyMaster. **L' private never leaves the vault**,
like the init keys (no MLS private keys in the White Noise process).

**In MDK** this fits the existing vault crypto provider (MDK `cgka-engine/src/vault_crypto.rs`) [code]: leaf keys are
already stored in OpenMLS as a marker in place of the private key (`vault:enc/<n>`), and `hpke_open` routes a marker to
the vault. The seat leaf gets the marker `vault:seat/<g>/<hex h>`, routed to method 13. OpenMLS stores the marker with
the leaf key, so the inputs method 13 needs are kept exactly as long as the leaf is current; no new table.

### 4.5 One device: MC1 commits

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    participant Bob
    participant David
    Note over MC1,David: epoch N
    MC1->>MC1: MLS: fix the proposals; take GroupContext[N]
    MC1->>RS1: NIP-46 mls_derive_commit_secrets(suite, GroupContext[N], H(proposals)) [proposed]
    RS1-->>MC1: g, h, ps0, L'.pub
    MC1->>MC1: MLS: leaf key = L'.pub (marker vault:seat/g/h); UpdatePath from ps0; ps0 to Bob, ps1 to David
    MC1->>RS1: NIP-46 mls_sign(commit)
    RS1-->>MC1: signature (S)
    MC1->>Relay: EVENT kind 445 commit (epoch N transport key)
    MC1->>MC1: MLS: merge after publish: epoch N+1
    Relay-->>Bob: commit → ps0 → epoch N+1 ✅
    Relay-->>David: commit → ps1 → epoch N+1 ✅
```

The message is the commit of 0007 section 3.2, unchanged. Nothing is added.

### 4.6 Device 2 updates its state

```mermaid
sequenceDiagram
    participant RS2
    participant MC2
    participant Relay
    Note over MC2: epoch N
    Relay-->>MC2: kind 445 commit, from Alice's leaf
    MC2->>MC2: Nostr: outer decrypt ✅ (epoch N transport key)
    MC2->>MC2: MLS: sender = own leaf, not my pending commit
    MC2->>MC2: MLS: check the signature (S) first, over its own GroupContext[N]
    MC2->>RS2: NIP-46 mls_derive_commit_secrets(suite, GroupContext[N], H(proposals)) [proposed]
    RS2-->>MC2: g, h, ps0, L'.pub (the same as MC1 got)
    MC2->>MC2: MLS: check L'.pub = the new leaf in the commit
    MC2->>MC2: MLS: ps0 → ps1 → commit_secret, node keys
    MC2->>MC2: MLS: check derived public keys = UpdatePath keys
    MC2->>MC2: MLS: epoch N+1, check confirmation_tag ✅; leaf key = marker vault:seat/g/h
```

**Signature first:** the signature by S covers `GroupContext[N]`, the proposals and the UpdatePath. If it verifies,
MC2 holds byte for byte the GroupContext MC1 used. A MC2 that is behind or on another branch fails here and must first
switch to the commit's branch, as any member would (MDK `cgka-engine/AGENTS.md`, "Fork resolution and branch-relative
peel") [code]. MC2 never asks KeyMaster about a commit Alice's seat did not sign.

**The check:** MC2 compares the public keys it derives with the `encryption_key`s in the UpdatePath (as OpenMLS
ValSem204 does for any receiver), and then the `confirmation_tag`. If both match, MC2 has the same epoch as MC1 and
Bob. If not, it refuses the commit and reports it: a broken sibling or a tampered commit.

**Later commits by others** (Bob, David) encrypt to L'. Both devices open them through method 13 via the marker.

### 4.7 Work needed

1. **KeyVault and KeyMaster:** roles 2 and 3, the curve25519 and raw roots, the move of init keys, methods 12 and 13,
   g in KeyMaster's identity metadata, answering only allowed devices (section 7). Also the dev vault (`sa-daemon`)
   and the signing-agent API spec, with test vectors [proposed].
2. **OpenMLS, sending side:** take ps0 from outside instead of random. Upstream already has the hook:
   `derive_path(..., path_secret_override)`, added for the virtual-clients draft (OpenMLS `treesync/diff.rs:301-315`,
   used at :367-379) [code]. It needs a public API for this use. **Also the leaf key:** OpenMLS draws the committer's
   new leaf key itself (`LeafNode::new_with_parent_hash`, `EncryptionKeyPair::random`, `treesync/node/leaf_node.rs:276`)
   [code]; it must take L'.pub and the seat marker for this one commit.
3. **OpenMLS, receiving side:** accept a commit from the own leaf that is not the device's own pending commit (today
   `OwnCommitMismatch`, see 0007 section 4.2), with ps0 and the seat leaf given from outside, and run the key check.
   The largest and riskiest change.
4. **MDK:** on commit, take `GroupContext[N]` and ask the RS after fixing the proposals; on receive, detect an
   own-leaf commit, ask the RS, process; the `vault:seat` marker in the vault crypto provider; republish KeyPackages
   after the init-key move.
5. **Marmot spec:** nothing. Other clients see standard MLS.

### 4.8 Relation to the virtual-clients draft

The IETF virtual-clients draft does the same thing with a different source: siblings derive the "Path Generation"
secret and the leaf "Encryption Key" from a shared **emulation group** (OpenMLS `components/vc_derivation_info.rs`).
Option A uses **KeyMaster** as that shared source instead of a second MLS group.

One difference: the draft carries an encrypted `DerivationInfo` in the new leaf (component `0x667A`), so siblings know
which secret was used. A leaf with that component shows a virtual client. Option A needs no such field, because MC2
rebuilds the inputs from its own state and the signed commit.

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

MC2 opens it with `mls_hpke_decap` on its RS (already in the signing-agent API), then continues as in 4.6.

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
| ps0 | deterministic from the seed and the commit | fresh random |
| Lock out a lost device | KeyMaster refuses; raise g | KeyMaster refuses; raise g; or a random blob |

B keeps MLS's fresh randomness for ps0. That advantage is small in practice: if the seat key is derived from the seed
too, whoever has the seed can open every blob, just as they can compute every ps0 in A (section 8).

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

1. **Cut the device off at KeyMaster.** KeyMaster stops answering it: no `mls_derive_commit_secrets` or
   `mls_leaf_decap` (A), no `mls_hpke_decap` (B), no `mls_sign`. The thief can no longer sign as Alice, and can no
   longer open anything sent to the seat's leaf.
2. **Raise the seat generation g.** New ps0 and L' (A) come from the `g+1` branch, blobs (B) from `K[g+1]`. KeyMaster
   answers only the devices still allowed. g is never lowered.
3. **Commit from an allowed device.** From that epoch on, the thief's copy can't follow: the commit's ps0 is derived
   from (or encrypted to) generation g+1.

Until step 3, the thief reads whatever is sent in the current epoch, like any stolen MLS state. A commit is needed
anyway: cutting the device off at KeyMaster stops new calls, but the epoch keys already on the device stay valid.

Option B allows one more variant: a blob with random content that nobody can open. It locks out **every** other
device on the seat, the legitimate ones too, so they must rejoin the seat.

**Not allowed:** encrypting the blob (B) to Alice's **old leaf key**. The thief holds that key, so no commit could
ever lock it out.

## 8. Decisions and open questions

**Decided for option A:**

- **Restore from the seed.** Every MLS secret depends only on the seed and public inputs, so a KeyMaster restored from
  its seed carries on the seats it served; no rejoin.
- **Accepted limitation: the seed and the relay archive.** Kind-445 events stay on the relays. Whoever has Alice's
  seed can compute every ps0, and with a starting state (a stolen device, or a Welcome opened with a seed-derived init
  key) follow the group's history through the archive, past Alice's own commits. In standard MLS her own commit would
  lock them out. This is the HD-seed trade-off of `key-management/keyvault-mls-design.md` ("the mnemonic is a single
  point of compromise"), now also for MLS post-compromise security [analysis]. Init keys already allow this through
  Welcomes. If forward secrecy against seed theft is needed later, it gets a new role alongside the init keys, and
  nothing existing changes. Option D ([0007-fix-option-d](0007-fix-option-d.md)) is the design that avoids it, at the
  cost of state on KeyMaster and a rejoin after a restore.
- **Per account, not per group:** `GroupContext[N]` already separates groups. One lock-out raises g for every group.
- **g lives in KeyMaster's identity metadata.** Both devices talk to the same KeyMaster, which is the single source of
  truth; method 12 returns the current g.
- **L' private stays in the vault** (method 13).

**Open:**

- **Other signs of one seat** that this fix does not hide: two commits from the same leaf on the same epoch, sender
  ratchet reuse (0006, 0009), the timing of MC2's NIP-46 calls right after each Alice commit, two IP addresses [analysis].
- **Commits without a path** (an Add-only commit can omit it, RFC 9420 §12.4): nothing to derive, MC2 follows from the
  commit alone. MDK always adds a path today (0007 section 4.5).
- **Option A or D:** the choice between restore-from-seed and forward secrecy against seed theft [open].

## 9. How it is today

| | Today (M1) | HD-seed design | HD-seed + option A |
|---|---|---|---|
| ps0 | random on MC1 | random on MC1 | from KeyMaster |
| L' | random on MC1 | from the RS (HPKE counter) | from KeyMaster (role 2), private key stays there |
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
7. **Fork:** epoch N on branch X (Eve added) and on branch Y (no Eve). Alice commits the same proposals on both: `h`,
   ps0 and the UpdatePath keys differ; Eve's secrets from X match nothing on Y.
8. **Same `group_id`:** Eve creates a group with the same `group_id` as one of Alice's and brings it to the same epoch.
   Alice self-updates in both: `h` differs, so ps0 and L' differ.
9. After the commit, Bob commits: both MC1 and MC2 open the path secret sent to L' through `mls_leaf_decap`.
10. Lock-out: device 2 is cut off and g raised; MC1 commits; device 2's copy stays in N, a new device 3 follows.
11. KeyMaster restored from the seed: MC2 asks for a commit made before the restore and gets the same ps0.
12. A commit from a one-seat device and one from a single-device client: no field or size that tells them apart.
