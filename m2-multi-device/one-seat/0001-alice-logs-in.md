# 0001 Alice publishes a key package

**Goal:** Alice logs in to her MC (White Noise) with her KeyMaster. Logging in, for MLS, means one thing:
the MC publishes a **key package** so that others can add Alice to groups. First on device 1, later on device 2.

This file describes how it **should** work (the HD-seed design). Today's code (M1) is at the end, as a reference.

Sources: [`examples/group-creation-example-hdseed.md`](../../examples/group-creation-example-hdseed.md) steps 2-4 (RD),
[`key-management/keyvault-mls-design.md`](../../key-management/keyvault-mls-design.md):109-132, :296-317 (KMD), and the
MDK code under `crates/` (paths as in [`../m2-d1-reading.md`](../m2-d1-reading.md)).

## The columns

| Column | What |
|---|---|
| **RS1** | **Remote signer** on device 1: km-bunker, a NIP-46 remote signer ("bunker"). Holds no user keys: it forwards every call to KeyMaster, the keystore on Alice's phone (km-bunker → km-nostr-sa → avatar → KeyMaster) |
| **MC1** | **Marmot client** on device 1: White Noise (MDK + OpenMLS). Builds and holds Alice's MLS state |
| **Relay** | Nostr relay(s) |

Device 2 has the same pair, RS2 and MC2. Both RSs reach the **same** KeyMaster, which is why both devices
get the same keys. The MC only ever talks to its RS, so the text says "the RS" for wherever a key is derived or used.

The rest of this file uses only the short names RS and MC.

## Three kinds of call

Every arrow in the diagrams is one of these. The label says which.

| Kind | Arrow | What it is |
|---|---|---|
| **NIP-46** | MC → RS | A request to the RS. The MC sends it as a NIP-46 message (kind 24133, NIP-44 encrypted) through a relay to the RS, which forwards it to KeyMaster. Standard methods: `sign_event`, `nip44_encrypt`, `nip44_decrypt`. MLS methods: `get_mls_pubkey`, `mls_sign` (the MC asks for these grants only for remote-MLS sessions, MDK `marmot-app/src/nip46.rs:37-56`). The relay hop is not drawn |
| **Nostr** | MC → Relay | `REQ` reads events, `EVENT` publishes one. Nothing is signed here: an event is signed by a NIP-46 call first |
| **MLS** | MC → MC | Local work in OpenMLS or MDK: building, serializing, checking. No keys leave the device, and no private key is used |

## What a key package is

A key package is Alice's **business card for MLS**. Someone who wants to add Alice to a group fetches it from a relay
and uses it to (1) put Alice into the group's tree and (2) encrypt the Welcome to her. It is defined in RFC 9420
section 10. It carries only **public** keys; whoever holds the matching private keys is Alice.

### The MLS part (RFC 9420 `KeyPackage`)

| Field | Alice's value | Comes from | Call |
|---|---|---|---|
| `version` | MLS 1.0 | fixed | — |
| `cipher_suite` | `0x0001` = X25519, AES-128-GCM, SHA-256, Ed25519 (MDK `cgka-engine/src/engine.rs:55`) | fixed | — |
| `init_key` | **I0**, X25519 public key. The Welcome is encrypted to it | RS, HPKE index 0 | `mls_next_hpke_init_key(null)` |
| `leaf_node` | see below: this becomes Alice's leaf in every group she joins with this package | | |
| `extensions` | optional; MDK can mark a package `last_resort` (reusable) | MC | — |
| `signature` | Ed25519 over all of the above, by **S** | RS | `mls_sign` |

The `leaf_node` inside it:

| Field | Alice's value | Comes from | Call |
|---|---|---|---|
| `signature_key` | **S**, Ed25519 public key. Signs everything Alice does in MLS | RS, path `.../SIGN'/0\|0'` | `get_mls_pubkey` |
| `encryption_key` | **E0**, X25519 public key. Path secrets of later commits are encrypted to it (0008) | [open] RD doesn't say. OpenMLS makes it random and local, which breaks one seat (0008) | — |
| `credential` | `BasicCredential`, identity = Alice's 32-byte Nostr public key (MDK `cgka-engine/src/identity.rs:145`, :290-297) | Alice's Nostr key | `get_public_key` (at login) |
| `capabilities` | ciphersuites, MLS extensions, proposals and Marmot app components the MC supports | MC | — |
| `leaf_node_source` | `key_package`, with a lifetime of 30 days (MDK `cgka-engine/src/key_package.rs:54`) | MC | — |
| `extensions` | the **account identity proof** (component `0x8009`, 104 bytes) and the list of app components | proof: RS | `sign_event` (kind 450) |
| `signature` | Ed25519 over the leaf node, by **S** | RS | `mls_sign` |

**The account identity proof** binds the two keys: "Nostr key alice_npub vouches for MLS key S". The MC builds a kind-450
Nostr event with tags `d`, `component` = `0x8009`, `ciphersuite`, `signature_scheme` and `mls_signature_key` = S, and has
it signed with Alice's **Nostr** key. The event is never published; its signature goes into the leaf node
(MDK `cgka-engine/src/account_identity_proof.rs`, test at :794). RD step 3d describes the older format (`0xF2F1`).

### The Nostr part (kind 30443 event)

The key package travels in a Nostr event (MDK `transport-nostr-adapter/src/key_package.rs`):

| Field | Value |
|---|---|
| `kind` | 30443, addressable: a new event with the same `d` replaces the old one |
| `pubkey` | alice_npub. Must equal the credential identity, readers reject it otherwise (MDK `nostr-directory/src/published_records.rs:1139-1142`) |
| `content` | base64 of the serialized key package |
| tag `d` | the slot: a random id. One slot per key package |
| tag `i` | the KeyPackageRef (a hash of the key package), hex |
| tag `mls_protocol_version` | `1.0` |
| tag `mls_ciphersuite` | `0x0001` |
| tags `mls_extensions`, `mls_proposals`, `app_components` | copies of the leaf node's capabilities, so a reader can filter without decoding |
| tag `client` | optional, the app's name |
| `sig` | Schnorr, by Alice's **Nostr** key, via `sign_event` (kind 30443) |

Two keys sign two layers: **S** (Ed25519) signs the MLS key package, **alice_npub** (secp256k1) signs the Nostr event
and the proof. Both are held behind the RS.

## 1. One device: MC1 publishes key package KP0

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    Note over RS1: forwards every call to KeyMaster
    MC1->>RS1: NIP-46 get_mls_pubkey(device_id = null)
    RS1-->>MC1: S (Ed25519 public, path .../SIGN'/0|0')
    MC1->>Relay: REQ kind 30443, author alice_npub
    Relay-->>MC1: none (new account), so next HPKE index = 0
    MC1->>RS1: NIP-46 mls_next_hpke_init_key(null) [not in the RS yet]
    RS1-->>MC1: I0 (X25519 public, path .../HPKE'/0|0')
    MC1->>MC1: MLS: proof event, kind 450 {S}
    MC1->>RS1: NIP-46 sign_event(kind 450)
    RS1-->>MC1: proof signature (Schnorr, Nostr key)
    MC1->>MC1: MLS: leaf node {S, E0, credential alice_npub, capabilities, 30 days, proof}
    MC1->>RS1: NIP-46 mls_sign(leaf node)
    RS1-->>MC1: leaf signature (Ed25519, S)
    MC1->>MC1: MLS: key package {0x0001, I0, leaf node}
    MC1->>RS1: NIP-46 mls_sign(key package)
    RS1-->>MC1: key package signature (Ed25519, S)
    MC1->>MC1: Nostr event kind 30443 {d = random slot, i, tags, base64(KP0)}
    MC1->>RS1: NIP-46 sign_event(kind 30443)
    RS1-->>MC1: event signature (Schnorr, Nostr key)
    MC1->>Relay: EVENT KP0
    Relay-->>MC1: OK
    Note over MC1: state: S, I0, E0 and KP0, public only. Private keys stay behind the RS
```

**After this step:** no group, no epoch. MC1 holds nothing private: opening a Welcome sent to I0 is done by the RS
(`mls_hpke_decap`, RD step 11d). [doc]

## 2. Two devices: MC2 logs in after MC1

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    Note over RS1,RS2: both forward to the same KeyMaster
    Note over MC1: KP0 on the relay (section 1)
    MC2->>RS2: NIP-46 get_mls_pubkey(device_id = null)
    RS2-->>MC2: the same S
    MC2->>Relay: REQ kind 30443, author alice_npub
    Relay-->>MC2: KP0 (I0 = index 0)
    MC2->>RS2: NIP-46 mls_next_hpke_init_key(I0)
    RS2-->>MC2: I1 (index 1)
    Note over MC2: then the same steps as MC1: proof, leaf node, key package, event
    MC2->>Relay: EVENT KP1 (new random slot)
    Note over Relay: Alice now has KP0 and KP1, same S, different init keys
```

### What MC2 rebuilds from signals

| Value | MC2 gets it? | How |
|---|---|---|
| Signature key S | ✅ | RS, same key |
| Identity proof | ✅ | the RS signs it again; same keys, so it binds the same pair (KMD:419-423) |
| Private part of I0 | ✅ | stays behind the RS; MC2 finds the index by reading KP0 from the relay (KMD:296-317) |
| Next HPKE index | ✅ | "the relay is the shared coordination point, no device-to-device sync channel" (KMD:316-317) |
| Leaf encryption key E0 | [open] | only if it comes from the RS too (table above) |

So **the HD-seed design solves login**: MC2 reads MC1's signal (the published key package) and rebuilds the state (the
HPKE index).

## 3. Order

Only one thing to order: the HPKE index. Both devices take "highest published index + 1".

⚠️ If MC1 and MC2 publish at the same moment, both can pick the same next index. Result: two key packages with the same
init key. That is harmless for decryption (same private key behind the RS) but MLS says a key package should be used once.
[analysis] Not a real problem for login; worth one test case.

## 4. What is missing

- **RS (km-bunker):** today it answers `get_public_key`, `sign_event`, `nip44_encrypt`, `nip44_decrypt`, `get_mls_pubkey` and
  `mls_sign` (`km-bunker/src/bunker.rs:259-277`). The HD-seed design also needs `mls_next_hpke_init_key` and
  `mls_hpke_decap` over NIP-46.
- **KeyMaster (behind the RS):** the same two methods (RD's names). KeyMaster has HPKE methods (NSH:276-291, :337-378); [open] whether they
  are these two, under other names.
- **MDK:** a CryptoProvider that keeps only the public init key and calls the RS for decapsulation (RD step 4a,
  `KeyMasterCryptoProvider`, RD step 3c). Not in our M1 build. [open: check if the DWDC fork has it]
- **Leaf encryption key:** decide whether E0 comes from the RS (needed for 0008).

## 5. Questions

- [open] NSH:276-291 / :337-378: same functions as RD's `mls_next_hpke_init_key` / `mls_hpke_decap`?
- [open] E0 from the RS: which path, and which call?

## Reference: today's code (M1)

Today only S comes from the RS. The init key I0 and the leaf key E0 are made at random by the MC, and their private
parts stay on that device.

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    MC1->>RS1: NIP-46 get_mls_pubkey(alice)
    RS1-->>MC1: S
    MC1->>RS1: NIP-46 sign_event(kind 450 proof)
    RS1-->>MC1: proof signature
    MC1->>MC1: MLS: make I0 and E0 (random, private parts stay on device 1)
    MC1->>RS1: NIP-46 mls_sign(leaf node), mls_sign(key package)
    RS1-->>MC1: signatures
    MC1->>RS1: NIP-46 sign_event(kind 30443)
    RS1-->>MC1: event signature
    MC1->>Relay: EVENT KP0
```

When MC2 logs in, it gets the same S but cannot use I0: the private part is on device 1. So MC2 makes its own random I0' and
publishes KP0'. Alice then has two key packages that only one device each can open: **two seats before any group
exists.** A Welcome sent to KP0 can only be opened by MC1 (0003).

| | Today (M1) | HD-seed design |
|---|---|---|
| Signature key S | ✅ same on both | ✅ |
| Private part of I0 | ❌ random on device 1 | ✅ behind the RS |
| Result | ⚠️ two seats | ✅ one seat |
