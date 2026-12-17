# 0009 Both devices send at the same time

## 1. What this is

Alice types on device 1 and, a second later, on device 2, before either device has seen the other's message. Both
MCs use the **same generation** of the seat's one sender chain. This file shows what each receiver does with the
two messages, why the group ends up with different histories, and which fixes exist.

There is no single-device version of this scenario: one device takes generations one after the other. It is the
limit case of 0006, where fetch-before-send can't help because neither message is on the relay yet.

This file describes the HD-seed design plus own-message decryption (as in 0004 section 4). Section 5 covers today.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

### Why one generation can carry only one message

A message key is used for exactly one message. After decrypting generation g from Alice, every receiver deletes the
key for g (RFC 9420 §9.2); a second message at g fails. The same key also must not encrypt two messages, because
AES-GCM breaks if a key and nonce pair repeats. MLS adds 4 random bytes (the reuse guard, §6.3.2) to the nonce, so two
messages at the same generation most likely get different nonces, but they still share the key. The design doc names
this case ("Shared Mode Sender Ratchet Coordination", whitenoise-doc `key-management/keyvault-mls-design.md:502-520`).

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s) |
| **Bob, Carol** | their MCs (RSs not drawn) |
| **g** | the generation both MCs think is next |

Every arrow is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in the MC).

## 3. One device

Not possible: a single MC moves its chain to g+1 before the next send. See 0004 section 3 for one send.

## 4. Both devices

### 4.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    participant Bob
    participant Carol
    Note over MC1,MC2: both: epoch N, Alice's chain at g
    MC1->>RS1: NIP-46 mls_sign("A")
    MC2->>RS2: NIP-46 mls_sign("B")
    MC1->>Relay: EVENT "A", Alice's leaf, generation g
    MC2->>Relay: EVENT "B", Alice's leaf, generation g
    Relay-->>Bob: "A" first
    Relay-->>Carol: "B" first
    Bob->>Bob: reads "A", deletes key g. "B": SecretReuseError
    Carol->>Carol: reads "B", deletes key g. "A": SecretReuseError
    Note over Bob,Carol: ❌ Bob and Carol have DIFFERENT histories
    Relay-->>MC1: "B"
    MC1->>MC1: own chain already past g: "B" fails
    Relay-->>MC2: "A"
    MC2->>MC2: own chain already past g: "A" fails
```

### 4.2 The messages

Two ordinary kind-445 events, each built as in 0004 section 3.2. In clear, nothing tells them apart from two messages
of one client. Inside, both have the same sender data {Alice's leaf, g} with different reuse guards.

The RS signs both without noticing anything: it sees two `mls_sign` requests from two MCs with the same key S. It
doesn't know generations.

### 4.3 What each device ends up with

| Device | Has "A" | Has "B" |
|---|---|---|
| MC1 | ✅ (sent it) | ❌ |
| MC2 | ❌ | ✅ (sent it) |
| Bob | ✅ | ❌ |
| Carol | ❌ | ✅ |

**Worse than a lost message:** each member loses a different one, so the group no longer agrees on what was said,
and nobody gets an error. Both senders think their message went out.

### 4.4 Ways to fix

| Fix | Idea | Cost |
|---|---|---|
| 1. Split the generations | MC1 uses even generations, MC2 odd (for n devices: generation mod n). Never the same key | Each device needs a slot number, e.g. from the RS. Receivers see gaps and keep the unused keys of the quiet device: up to 100 per sender (`DEFAULT_OUT_OF_ORDER_TOLERANCE`, MDK `cgka-engine/src/wire_format.rs:53`), a little less forward secrecy. No change for Bob or Carol [analysis] |
| 2. Fetch before send | the 0006 rule | Narrows the window, doesn't close it |
| 3. One active device | only the device that last "took" the seat sends | Needs a lock between devices; what if the holder goes offline? |
| 4. `virtual-clients-draft` | generation ids per sibling so a server can detect collisions (OpenMLS `components/vc_derivation_info.rs:294-389`) | Detection needs a server that compares ids; Nostr relays don't |
| 5. A leaf per device | MDK's own multi-device mode | Not one seat |

[analysis] Fix 1 has one catch for own-message decryption: a device that reads its sibling's message at g+1 must not
jump its own chain past its own next free generation. With the DWDC fork's flag, reading an own message moves the
chain and throws away skipped keys (fork `openmls/src/tree/secret_tree.rs:358-361`), so the device would lose the
generations it is supposed to send on. Fix 1 needs a chain per device slot, or a ratchet that keeps skipped keys
(upstream `openmls/src/tree/dual_use_ratchet.rs`).

[analysis] **Visibility.** Even with fix 1, a single client never leaves regular gaps in its generations. A member
who watches generations can tell the seat has two devices. The same holds for two commits from one leaf on the same
epoch (0007-fix section 4).

## 5. How it is today

Today the devices don't read each other's messages at all (0004 section 5), so the clash is not limited to the same
second: **every** time the devices take turns, the second device reuses a generation (0006 section 5).

## 6. Order

There is no order to fix: the two messages **share one position** (generation g). MDK's timeline sort (0005
section 6) would place them, but each device only has one of them. The fix has to prevent the clash, not sort it.

## 7. Result

| Today (M1) | HD-seed design | HD-seed + own-message decryption |
|---|---|---|
| ❌ | ❌ | ❌ members end up with different histories |

## 8. Test cases

1. MC1 and MC2 send within 100 ms, 3 receivers: count what each receiver has (expect divergence).
2. With fix 1 (even/odd): all receivers have both messages.
3. With fix 1, MC2 silent for 150 messages: do receivers still accept MC1's? (100 skipped keys kept per sender)
4. With fix 1 and the fork's flag: MC1 reads MC2's message at g+1, then sends: which generation does it use?

## 9. Code references

Checked 16 Dec 2026:

| What | Repo and commit | Path |
|---|---|---|
| Out-of-order tolerance 100 | [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c | `crates/cgka-engine/src/wire_format.rs:53` |
| `SecretReuseError` | [openmls/openmls](https://github.com/openmls/openmls) 6100df3f | `openmls/src/tree/sender_ratchet.rs:331`, :375 |
| Generation ids (virtual clients) | same | `openmls/src/components/vc_derivation_info.rs:294-389` |
| Dual-use ratchet | same | `openmls/src/tree/dual_use_ratchet.rs` |
| Own-message decryption, skipped keys dropped | [DarkWebDivingClub/openmls](https://github.com/DarkWebDivingClub/openmls) bbeaf6ec | `openmls/src/tree/secret_tree.rs:358-361` |
