# 0007 fix: requirements per protocol

**Status: proposal, nothing here is built.** The requirements for option A of
[0007-fix](0007-fix-self-path-secret.md) (ps0 and L' derived on KeyMaster), sorted by protocol and split into **ps0**
and **HPKE**. The exact derivation is in [raw-key-generation](../../key-management/raw-key-generation.md) section 11.
Where option D ([0007-fix-option-d](0007-fix-option-d.md)) would differ, section 8 says so.

**Marks:** [code] read in source. [RFC] RFC 9420 or RFC 9180. [proposed] new, does not exist yet. [open] not decided.

## 1. What this is

Option A needs changes in four places. This file lists **what** each must do, not how, so each part can be built
and tested on its own:

| Protocol | Between | Built in |
|---|---|---|
| **MLS** | MC1, MC2 and the other members | OpenMLS, MDK |
| **NIP-46** | MC and KeyMaster, through the RS | km-bunker (RS), KeyMaster, MDK's signer client |
| **Nostr** | MC and the relays | MDK's Nostr transport |
| **KeyMaster / KeyVault** | inside the phone | KeyMaster, KeyVault, the dev vault (`sa-daemon`) |

Each protocol has three groups:

- **G (general):** needed for both values.
- **PS (ps0):** the first path secret of Alice's own commit, the only new secret that leaves KeyMaster.
- **HP (HPKE):** the X25519 keys: the new leaf key L' (role 2) and the key package init keys (role 1).

**IDs** read `<protocol>-<group>-<n>`, for example `MLS-PS-2`. **Must** means the fix doesn't work or isn't safe
without it; **should** means it is strongly recommended.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | Remote signer on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | Marmot client on device 1 and 2: White Noise (MDK + OpenMLS) |
| **ps0** | the first path secret of Alice's commit; every other path secret and `commit_secret` follow from it |
| **L'** | Alice's new leaf encryption key (X25519) in her commit |
| **GroupContext[N]** | the TLS-serialized group context of the epoch a commit is made from (RFC 9420 §8.1) |
| **h** | the commit hash `SHA-256("KeyMaster MLS one-seat v1" ‖ GroupContext[N] ‖ H(proposals))` |
| **g** | the seat generation, raised on a lock-out |
| **Method 12** | `mls_derive_commit_secrets`: returns g, h, ps0, L'.pub [proposed] |
| **Method 13** | `mls_leaf_decap`: the DHKEM shared secret for a ciphertext sent to L' [proposed] |

## 3. Overview

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    participant Bob
    Note over MC1,MC2: epoch N
    MC1->>RS1: NIP-46 method 12 (GroupContext[N], H(proposals))
    RS1-->>MC1: g, h, ps0, L'.pub
    MC1->>MC1: MLS: commit with ps0 and L'.pub, signed by S
    MC1->>Relay: Nostr: kind 445 commit, unchanged format
    Relay-->>Bob: commit, epoch N+1
    Relay-->>MC2: commit from Alice's own leaf
    MC2->>MC2: MLS: check the signature over its own GroupContext[N]
    MC2->>RS2: NIP-46 method 12 (same inputs)
    RS2-->>MC2: the same g, h, ps0, L'.pub
    MC2->>MC2: MLS: check the keys and confirmation_tag, epoch N+1
    Bob->>Relay: Nostr: a later commit, path secret encrypted to L'
    Relay-->>MC2: Bob's commit
    MC2->>RS2: NIP-46 method 13 (g, h, enc)
    RS2-->>MC2: shared_secret
```

Which requirement covers which arrow: MLS section 4, NIP-46 section 5, Nostr section 6, KeyMaster section 7.

## 4. MLS (OpenMLS, MDK)

### 4.1 General

| ID | | Requirement | Why |
|---|---|---|---|
| MLS-G-1 | must | Take `GroupContext[N]` **before** creating (MC1) or merging (MC2) the commit, TLS-serialized (`MlsGroup::export_group_context`, forked OpenMLS `group/mls_group/mod.rs:791`; upstream :1430) [code] | afterwards it is already epoch N+1, and h would differ between the devices |
| MLS-G-2 | must | Compute `H(proposals)` over the `ProposalOrRef` vector exactly as serialized in the Commit, with the suite hash (SHA-256) | MC1 and MC2 must send the same bytes |
| MLS-G-3 | must | Accept a commit from the **own leaf** that is not the device's pending commit, when ps0 and the seat leaf are given from outside. Today it fails with `OwnCommitMismatch` (upstream OpenMLS `group/mls_group/processing.rs:1116`) [code] | the core of the fix: MC2 must process MC1's commit |
| MLS-G-4 | must | On such a commit, verify the signature by S over the device's own `GroupContext[N]` **before** calling method 12 | KeyMaster is only asked about commits Alice's seat signed; a device on another branch fails here |
| MLS-G-5 | must | After deriving the path, check every derived public key against the UpdatePath's `encryption_key`s, then the `confirmation_tag`; refuse and report on any mismatch | catches a tampered commit, a wrong branch or a broken sibling |
| MLS-G-6 | must | Use only cipher suites 0x0001 or 0x0003 for one-seat groups | KeyMaster refuses others (KM-G-3) |
| MLS-G-7 | must | Keep the commit's wire format unchanged: no extra field, no `authenticated_data` | other clients must see standard MLS (NOS-G-1) |
| MLS-G-8 | should | Fit own-leaf commits into MDK's branch selection and the re-issue of superseded own commits (MDK `cgka-engine/src/own_commit_intent.rs`) [code] | forks are resolved the same way on both devices |

### 4.2 ps0

| ID | | Requirement | Why |
|---|---|---|---|
| MLS-PS-1 | must | **Sending:** build the UpdatePath from a ps0 given from outside instead of a random one. Upstream OpenMLS has the hook `derive_path(..., path_secret_override)` (`treesync/diff.rs:301-315`, used at :367-379) [code]; it needs a public API for this use | MC1's commit must use KeyMaster's ps0 |
| MLS-PS-2 | must | **Receiving:** derive ps1 … `commit_secret` and the node keys from a ps0 given from outside, for an own-leaf commit | MC2 has no ciphertext to open |
| MLS-PS-3 | must | Call method 12 only after the proposals of the commit are fixed | `H(proposals)` is part of h |
| MLS-PS-4 | must | Never store ps0 beyond processing the commit, and never log it | like any path secret (RFC 9420 §9.2, deletion) |
| MLS-PS-5 | must | Use the same ps0 for a retry of the same proposals on the same state (method 12 returns it anyway) | harmless and keeps both devices in step |

### 4.3 HPKE

| ID | | Requirement | Why |
|---|---|---|---|
| MLS-HP-1 | must | **Sending:** use L'.pub from method 12 as the committer's new leaf `encryption_key`, instead of a random key pair. Today OpenMLS draws it itself (`EncryptionKeyPair::random`, forked OpenMLS `treesync/node/leaf_node.rs:276`) [code] | MC2 must end up with the same leaf |
| MLS-HP-2 | must | **Receiving:** check that L'.pub from method 12 equals the new leaf key in the commit | otherwise the commit was not made with KeyMaster's values |
| MLS-HP-3 | must | Store the seat leaf with a marker instead of a private key, `vault:seat/<g>/<hex h>`, and route its decryption to method 13 (as MDK's vault crypto provider does for `vault:enc/<n>`, `cgka-engine/src/vault_crypto.rs`, a newer MDK than the one checked here) | the L' private key never exists in White Noise |
| MLS-HP-4 | must | Keep the marker exactly as long as the leaf is Alice's current leaf | later commits by Bob or David are encrypted to L' |
| MLS-HP-5 | must | After the init-key move to the curve25519 root (KM-HP-1), republish all KeyPackages once | old KeyPackages carry init keys KeyMaster no longer derives |

## 5. NIP-46 (MC ↔ RS ↔ KeyMaster)

### 5.1 General

| ID | | Requirement | Why |
|---|---|---|---|
| N46-G-1 | must | Carry methods 12 and 13 over the existing NIP-46 channel, NIP-44 encrypted | ps0 and DH results are secrets; they must not cross the relay in clear |
| N46-G-2 | must | Encode byte fields as the existing 11 methods do; one encoding (hex or base64) for all 13 [open] (`signing-agent-api.md`, "Wire encoding note") | km-bunker and KeyMaster must agree |
| N46-G-3 | must | km-bunker forwards methods 12 and 13 unchanged and never logs or stores their parameters or results | the RS sees ps0 and shared secrets in transit |
| N46-G-4 | must | KeyMaster answers only devices still allowed for the identity; a removed device gets an error for **every** method, including `mls_sign` | lock-out (0007-fix section 7) |
| N46-G-5 | should | Add a random delay before MC2's method-12 call after it sees an own-leaf commit [open] | the call right after each commit links the two devices for anyone who sees both the relay and the NIP-46 traffic |

### 5.2 ps0: method 12 `mls_derive_commit_secrets`

| ID | | Requirement | Why |
|---|---|---|---|
| N46-PS-1 | must | Parameters: `mls_pubkey` (32 bytes), `suite` (uint16), `group_context` (bytes), `proposals_hash` (32 bytes) | raw-key-generation 11.5 |
| N46-PS-2 | must | Results: `generation` (uint32), `commit_hash` (32 bytes), `path_secret` (32 bytes), `leaf_hpke_pub` (32 bytes) | MC2 needs g and h for the marker (MLS-HP-3) |
| N46-PS-3 | must | KeyMaster computes h itself; the device never sends h or a path | a device can't choose which ps0 it gets |
| N46-PS-4 | must | Errors for: a bad `suite`, a `group_context` that doesn't parse or has another `cipher_suite`, a `proposals_hash` of the wrong length, a removed device | raw-key-generation 11.6 |
| N46-PS-5 | must | The same inputs always give the same results, on every device and after a restore from the seed | MC1 and MC2 must agree; no rejoin after a restore (0007-fix section 8) |

### 5.3 HPKE: method 13 `mls_leaf_decap`, and the init keys

| ID | | Requirement | Why |
|---|---|---|---|
| N46-HP-1 | must | Method 13 parameters: `mls_pubkey` (32 bytes), `generation` (uint32), `commit_hash` (32 bytes), `enc` (32 bytes) | raw-key-generation 11.5 |
| N46-HP-2 | must | Method 13 returns the DHKEM `shared_secret` of RFC 9180 §4.1 (32 bytes), never the raw DH and never the L' private key | KeyMaster runs ExtractAndExpand (0007-fix section 4.4) |
| N46-HP-3 | must | Method 13 accepts any `generation` up to the current g | a leaf made before a lock-out stays current until Alice's next commit |
| N46-HP-4 | must | Method 13 refuses an `enc` that gives an all-zero DH result | RFC 7748 §6.1 |
| N46-HP-5 | must | `mls_next_hpke_init_key` never returns the same init index twice, on any device | key package init keys are single-use (RFC 9420 §16.8) |

## 6. Nostr (MC ↔ relays)

### 6.1 General

| ID | | Requirement | Why |
|---|---|---|---|
| NOS-G-1 | must | No new event kind, tag or field: Alice's commits stay ordinary kind-445 events | one seat must not be detectable |
| NOS-G-2 | must | Commits from a one-seat device have the same structure and size distribution as from a stock client | 0007-fix test 12 |
| NOS-G-3 | must | MC2 fetches and processes kind-445 events as today; nothing is sent to the relay for MC2 to follow a commit | the fix lives in MLS and NIP-46 only |

### 6.2 ps0

| ID | | Requirement | Why |
|---|---|---|---|
| NOS-PS-1 | must | ps0 never appears in any Nostr event, encrypted or not (except inside NIP-46, N46-G-1) | option C (a separate event) is rejected |

### 6.3 HPKE

| ID | | Requirement | Why |
|---|---|---|---|
| NOS-HP-1 | must | Republish every kind-30443 KeyPackage once after the init-key move (MLS-HP-5) and delete the old ones | Welcomes to old init keys would fail |
| NOS-HP-2 | should | Spread the republishing over time | a burst of new KeyPackages from one account at once is visible |

## 7. KeyMaster and KeyVault (on the phone)

The exact derivation, paths and test vectors are in [raw-key-generation](../../key-management/raw-key-generation.md)
section 11; its requirements KG-1 to KG-12 map to these.

### 7.1 General

| ID | | Requirement | Why | KG |
|---|---|---|---|---|
| KM-G-1 | must | Keep every level of the 1242 tree hardened | a leaked value reveals nothing above it | KG-3 |
| KM-G-2 | must | Keep signing, init, leaf and path keys on separate roles 0-3 | no key serves two purposes | KG-4 |
| KM-G-3 | must | Accept only suites 0x0001 and 0x0003 | other suites need other hashes or curves | KG-8 |
| KM-G-4 | must | Keep g in the identity metadata; never lower it; raise it on a lock-out | lock-out | KG-10 |
| KM-G-5 | must | Publish test vectors for every role (seed, path, value, public key) | MDK, km-bunker and the dev vault check they agree | KG-2 |
| KM-G-6 | must | Implement the same in the dev vault (`sa-daemon`) and the signing-agent API spec | tests run without a phone | |

### 7.2 ps0

| ID | | Requirement | Why | KG |
|---|---|---|---|---|
| KM-PS-1 | must | Derive ps0 on a raw root with a master string of its own (proposed `"KeyMaster raw seed"`), path `…/3'/g'/h_1'/…/h_8'` | keeps raw secrets apart from every key tree | KG-1, KG-6 |
| KM-PS-2 | must | Compute h and its 8 indices exactly as in raw-key-generation 11.3 | MC1 and MC2 get the same value | KG-7 |
| KM-PS-3 | must | Export a value only from a full-depth role-3 node | nothing above a single ps0 leaves the vault | KG-6 |

### 7.3 HPKE

| ID | | Requirement | Why | KG |
|---|---|---|---|---|
| KM-HP-1 | must | Derive X25519 keys on the SLIP-0010 `"curve25519 seed"` root: init keys at `…/1'/index'`, L' at `…/2'/g'/h_1'/…/h_8'`; one breaking release with the KeyPackage republish | the standard derivation, instead of converting Ed25519 keys | KG-5 |
| KM-HP-2 | must | Never export a private key of roles 0, 1 or 2; only public keys, signatures and DH-based results | no MLS private key in White Noise | KG-9 |
| KM-HP-3 | must | Record the issued init index per identity | single-use init keys (N46-HP-5) | |
| KM-HP-4 | must | Keep `index` and g below 2²⁴ | the agreed limits (0007-fix section 4.3) | |

## 8. Where option D differs

Option D ([0007-fix-option-d](0007-fix-option-d.md)) keeps everything above except:

| Requirement | Option D instead |
|---|---|
| KM-PS-1, KM-PS-2, KM-PS-3 | ps0 drawn from the OS random generator, stored under h until every allowed device fetched it, then deleted (KG-12) |
| N46-PS-5 | not true after a restore: entries are lost, and a device that hasn't fetched must rejoin |
| Method 12 | split into `create` (MC1) and a read-only `get` (MC2) |
| HPKE | unchanged: L' can stay derived as in KM-HP-1 |

## 9. Tests

The test numbers refer to [0007-fix](0007-fix-self-path-secret.md) section 10 (T1-T12) and to the vectors of
raw-key-generation 11.7 (V).

| Test | What it proves | Requirements |
|---|---|---|
| V | method 12 and 13 values match the vectors, on KeyMaster, the dev vault and any client-side check | KM-PS-1, KM-PS-2, KM-HP-1, N46-PS-1, N46-PS-2, N46-HP-1, N46-HP-2 |
| T1, T2 | MC2 follows an add and a remove; Bob, Carol and David agree | MLS-G-1 – MLS-G-5, MLS-PS-1, MLS-PS-2, MLS-HP-1, MLS-HP-2 |
| T3 | a tampered commit is refused and reported | MLS-G-5 |
| T4 | Bob on stock MDK processes Alice's commits | MLS-G-7, NOS-G-1 |
| T5, T6 | different and equal changes on the same epoch from both devices | MLS-PS-3, MLS-PS-5, MLS-G-8 |
| T7 | fork: different h on two branches | MLS-G-1, MLS-G-4, KM-PS-2 |
| T8 | same `group_id` in another group: different h | KM-PS-2 |
| T9 | Bob commits after Alice: both devices open it through method 13 | MLS-HP-3, MLS-HP-4, N46-HP-2 |
| T10 | lock-out: a removed device stays in N, a new device follows | N46-G-4, KM-G-4, N46-HP-3 |
| T11 | restore from the seed: the same ps0 | N46-PS-5 |
| T12 | no field or size tells a one-seat commit apart | NOS-G-1, NOS-G-2 |
| new: T13 | km-bunker logs: no ps0 or shared secret appears | N46-G-3, MLS-PS-4 |
| new: T14 | KeyPackages republished after the release; a Welcome to a new init key works, to an old one is refused | MLS-HP-5, NOS-HP-1, KM-HP-1 |
| new: T15 | `mls_next_hpke_init_key` from both devices in turn never repeats an index | N46-HP-5, KM-HP-3 |
| new: T16 | method 13 with an `enc` giving an all-zero DH result is refused | N46-HP-4 |
| new: T17 | method 12 with a wrong suite, a bad `group_context` or a short `proposals_hash` is refused | N46-PS-4, KM-G-3 |

## 10. Open questions

- One byte encoding for all 13 methods (N46-G-2) [open].
- The random delay of N46-G-5: whether it is needed and how long [open].
- The master string of the raw root and whether the role level stays `alg|variant|role` or becomes a plain number
  (raw-key-generation section 13) [open].
- `vault_crypto.rs` and its `vault:enc/<n>` markers are in a newer MDK than the version read for this file; MLS-HP-3
  follows 0007-fix section 4.4 [open: check against that MDK].
- Commits without a path (RFC 9420 §12.4): MDK always adds one today; if that changes, an Add-only commit needs none
  of the ps0 requirements.
