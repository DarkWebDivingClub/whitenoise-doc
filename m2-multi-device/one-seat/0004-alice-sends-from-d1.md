# 0004 Alice sends a message from device 1

## 1. What this is

Alice is in group G with Bob, in epoch N, on both devices (0003). She types "Hello" on device 1. This file shows what
the MC builds and sends, which values come from the RS, and how device 2 brings its own state up to date from the
same event.

This file describes how it **should** work: the HD-seed design plus own-message decryption (section 4). That second
part exists in the DWDC OpenMLS fork but is not used by White Noise yet. Today's code is in section 5.

Terms used below: [`mls-nostr-basics.md`](mls-nostr-basics.md).
**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, a NIP-46 remote signer. Holds no user keys: it forwards every call to KeyMaster on Alice's phone. Both reach the **same** KeyMaster |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS). Holds Alice's MLS state for group G |
| **Relay** | Nostr relay(s) |
| **Bob** | Bob's MC. His RS is not drawn |
| **S** | Alice's MLS signature key (Ed25519), behind the RS (0001) |
| **g** | the next generation in Alice's sender chain, the same on MC1 and MC2 at the start |

As in 0001, every arrow is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in the
MC).

## 3. One device: MC1 sends "Hello"

### 3.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    participant Bob
    Note over MC1,Bob: epoch N, Alice's chain at generation g
    MC1->>MC1: MLS: inner app event {kind 9, pubkey alice_npub, "Hello"}
    MC1->>MC1: MLS: content to sign = {G, epoch N, sender leaf 0, application, event bytes}
    MC1->>RS1: NIP-46 mls_sign(content)
    RS1-->>MC1: signature (Ed25519, S)
    MC1->>MC1: MLS: key and nonce for (leaf 0, g) from the secret tree, 4 random bytes reuse guard
    MC1->>MC1: MLS: AES-128-GCM encrypt content + signature, encrypt sender data {leaf 0, g, guard}
    MC1->>MC1: MLS: chain g to g+1, key g deleted
    MC1->>MC1: Nostr: ChaCha20-Poly1305 with the epoch N transport key, random nonce
    MC1->>MC1: Nostr: kind 445 {h = G's transport id}, signed by a fresh throwaway key
    MC1->>Relay: EVENT kind 445
    Relay-->>MC1: OK
    Relay-->>Bob: kind 445 (h = G)
    Bob->>Bob: outer decrypt, sender data: leaf 0, g, key g from his copy of Alice's chain
    Bob->>Bob: decrypt, verify signature with S (public, in Alice's leaf), delete key g
    Note over Bob: shows "Hello" from Alice, Alice's chain at g+1
    Relay-->>MC1: the same event comes back
    MC1->>MC1: own event id: ignored before MLS (OwnEcho)
```

### 3.2 The messages

**Inner app event** (MDK `MarmotAppEvent`, an unsigned Nostr event; the MC checks that its `pubkey` is the sender's
own identity before sending [code: MDK `cgka-engine/src/message_processor/send.rs:1488`]):

| Field | Value |
|---|---|
| `kind` | 9 (chat message) |
| `pubkey` | alice_npub. Receivers check it against the MLS credential of the sending leaf |
| `created_at` | send time. Also used as the outer event's `created_at` (below) |
| `content` | "Hello" |
| `sig` | none. The MLS signature by S covers it |

**MLS `PrivateMessage`** (RFC 9420 §6.3) [code: OpenMLS `create_message`, called at MDK `send.rs:1535`]:

| Field | Value | Why |
|---|---|---|
| `group_id`, `epoch` | G, N | in clear: the receiver picks the right group and epoch |
| `content_type` | application | |
| `authenticated_data` | empty (MDK sets none) | |
| `encrypted_sender_data` | {leaf 0, generation g, reuse guard}, encrypted with a key from the epoch's sender-data secret and a sample of the ciphertext (§6.3.2) | only members learn who sent it and which key to use |
| `ciphertext` | AES-128-GCM over {app event, signature, padding} with the key for (leaf 0, g) (§6.3.1) | only members can read it |

The signature covers the content **and** the group context, so a message can't be moved to another group or epoch
(§6.1). MLS signs first, then encrypts.

**Nostr kind 445 event** [code: MDK `transport-nostr-peeler/src/peeler.rs:151-214`]:

| Field | Value |
|---|---|
| `kind` | 445 |
| `pubkey` | a fresh throwaway key, made for this one event and never used again (`peeler.rs:195`). The relay doesn't learn that Alice sent it |
| `created_at` | the inner event's `created_at`, so sender and receivers store the same time (`peeler.rs:200-209`) |
| `content` | base64(nonce ‖ ciphertext): ChaCha20-Poly1305 of the whole `PrivateMessage`, empty AAD |
| tag `h` | hex of G's 32-byte transport id (not the MLS group id). The relay sends the event to everyone who asks for it |
| `sig` | by the throwaway key |

### 3.3 Which values come from where

| Value | Comes from | Call |
|---|---|---|
| Signature over the content | **RS**, key S | `mls_sign` |
| Message key and nonce for (leaf 0, g) | MC: secret tree of epoch N (§9). Both MCs have the same epoch secret, so the same chain | — |
| Reuse guard (4 bytes) | MC, random | — |
| Sender-data key | MC: sender-data secret of epoch N | — |
| Transport key | MC: exporter secret of epoch N, label `marmot/group-event` (MDK `transport-nostr-peeler/src/lib.rs:57`) | — |
| ChaCha20 nonce | MC, random | — |
| Throwaway Nostr key | MC, random, discarded after signing | — |

**One RS call per message.** The RS only signs. It never sees the message key, but it does see the plaintext: MLS
signs before it encrypts, so the bytes `mls_sign` gets contain the app event with "Hello" [analysis].

## 4. Device 2 updates its state

MC2 gets the same event from the relay. For MC2 the sender is **its own leaf**. Normal MLS never expects that: a member
does not receive its own messages. With own-message decryption turned on, MC2 reads it with its own copy of the chain.

### 4.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    Note over MC1,MC2: both: epoch N, Alice's chain at g
    MC1->>Relay: EVENT kind 445 "Hello" (section 3)
    Note over MC1: chain at g+1
    Relay-->>MC2: kind 445 (h = G)
    MC2->>MC2: event id not in my sent list: from the other device
    MC2->>MC2: Nostr: ChaCha20 decrypt with the epoch N transport key
    MC2->>MC2: MLS: sender data: leaf 0 = my own leaf, generation g
    MC2->>MC2: MLS: own-message decryption on: key g from my own chain
    MC2->>MC2: MLS: AES-GCM decrypt, verify signature with S
    MC2->>MC2: MLS: chain g to g+1, key g deleted
    Note over MC2: chain at g+1, same as MC1
    MC2->>MC2: app event pubkey = my own: show "Hello" as sent by me
    Note over RS2: not called
```

### 4.2 The message

The same kind 445 event as in 3.2, byte for byte. Nothing is added for MC2 and nothing is sent to it separately. MC2
tells it apart from its own messages by the event id: MDK keeps the ids of events it published itself
(`sent_message_ids`) [code: MDK `cgka-engine/src/message_processor/ingest.rs:1248-1253`].

With the flag, OpenMLS accepts a message from its own leaf (DWDC fork `openmls/src/framing/validation.rs:112-116`) and
takes the key from its own **encryption** chain instead of a receiving chain (fork `openmls/src/tree/secret_tree.rs:341-365`).

### 4.3 How the values are restored

| Value MC2 needs | How it gets it | RS? |
|---|---|---|
| Transport key of epoch N | from its own epoch N state | no |
| Sender data (leaf, generation) | decrypts it with its own sender-data secret | no |
| Message key for (leaf 0, g) | its own chain, the same as MC1's because both derive it from the same epoch secret | no |
| Signature check | S is public, in Alice's leaf | no |
| Chain position g+1 | moves its own chain, as MC1 did | no |

**Nothing comes from the RS.** Everything follows from the shared epoch secret, which MC2 got when it joined
(0003) and keeps up to date through commits (0007, 0008). That is why this scenario is easy once the epoch is shared,
and why the commit scenarios are the hard ones.

## 5. How it is today

MDK uses upstream OpenMLS (6100df3f), without the flag. MC2 sees its own leaf, OpenMLS returns `OwnPrivateMessage`
early, without decrypting and without moving the chain (OpenMLS `openmls/src/framing/validation.rs:173-200`). MDK
treats it as its own echo and drops it silently (MDK `ingest.rs:1867-1869`).

```mermaid
sequenceDiagram
    participant MC1
    participant MC2
    participant Relay
    Note over MC1,MC2: both: Alice's chain at g
    MC1->>Relay: EVENT kind 445 "Hello"
    Relay-->>MC2: kind 445
    MC2->>MC2: Nostr: outer decrypt OK
    MC2->>MC2: MLS: sender = my own leaf: OwnPrivateMessage, not decrypted
    MC2->>MC2: dropped as OwnEcho, no error
    Note over MC2: "Hello" not shown, chain still at g
    Note over MC2: next send from MC2 uses g again: clash (0009)
```

The older DWDC fork without the flag returns an error `CannotDecryptOwnMessage` instead (fork `validation.rs:115`).
Same result.

In M1 the question doesn't even come up yet: the two devices have different init keys, so they are two seats (0001
section 5).

| | Today (M1) | HD-seed + own-message decryption |
|---|---|---|
| MC2 shows "Hello" | ❌ dropped silently | ✅ |
| MC2's chain | ❌ stays at g | ✅ g+1 |

## 6. Order

- **Alice's generation is the order of her messages.** g comes before g+1 on every device, whatever order the relay
  uses. Bob and MC2 both sort by it.
- **The limit: a gap loses a message on MC2.** With the fork's flag, if g+1 arrives before g, MC2 jumps its own chain
  to g+2 and throws key g away. When g arrives, it fails with `TooDistantInThePast` (fork `secret_tree.rs:349-351`,
  :358-361). Bob doesn't have this problem: receiving chains keep skipped keys for a while (§15.3). Upstream OpenMLS's
  `virtual-clients-draft` keeps skipped keys for own messages too (`openmls/src/tree/dual_use_ratchet.rs`) [open: which
  one to use].

```mermaid
sequenceDiagram
    participant MC1
    participant MC2
    participant Relay
    Note over MC1,MC2: both: Alice's chain at g
    MC1->>Relay: "A" at g
    MC1->>Relay: "B" at g+1
    Relay-->>MC2: "B" arrives first
    MC2->>MC2: MLS: own chain g to g+2, key g thrown away
    Relay-->>MC2: "A" arrives
    MC2->>MC2: MLS: TooDistantInThePast
    Note over MC2: "A" lost on device 2 only. Bob and MC1 have it
```

- **Both devices send at once** with the same g: a clash, covered in 0009.

## 7. Result

| Today (M1) | HD-seed design | HD-seed + own-message decryption |
|---|---|---|
| ❌ MC2 can't read it | ❌ same | ✅ if events arrive in order, ⚠️ a gap loses a message on MC2 |

## 8. Test cases

1. MC1 sends 1 message: Bob reads it, MC1 skips its own echo.
2. Same, MC2 on upstream OpenMLS: expect `OwnPrivateMessage` → `OwnEcho`, nothing shown, MC2's chain still at g.
3. Same, MC2 with the flag: MC2 shows it as "sent by me", MC2's next send uses g+1.
4. MC1 sends 5, relay delivers 3,1,2,5,4 to MC2: count the losses (expect some with the fork's flag, none with virtual
   clients).
5. Check what the RS sees: log the bytes of the `mls_sign` request for one message.
6. MC1 sends while MC2 is offline, MC2 comes back: see 0010.

## 9. Code references

Checked 16 Dec 2026 against these commits:

| File | Repo and commit | Path |
|---|---|---|
| `send.rs`, `ingest.rs` | [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c | `crates/cgka-engine/src/message_processor/` |
| `peeler.rs`, `lib.rs` | same | `crates/transport-nostr-peeler/src/` |
| `validation.rs` in section 5 (`OwnPrivateMessage`) | [openmls/openmls](https://github.com/openmls/openmls) 6100df3f, the rev MDK pins | `openmls/src/framing/` |
| `dual_use_ratchet.rs` | same, feature `virtual-clients-draft` | `openmls/src/tree/` |
| `validation.rs` in sections 4 and 5, `secret_tree.rs` (`allow_own_message_decryption`) | [DarkWebDivingClub/openmls](https://github.com/DarkWebDivingClub/openmls) bbeaf6ec | `openmls/src/framing/`, `openmls/src/tree/` |

`mls_sign` and km-bunker: [`../../signing-agent/signing-agent-api.md`](../../signing-agent/signing-agent-api.md).
