# 0006 Alice answers from device 2

## 1. What this is

After 0004, Alice answers "On my way" from device 2. This is the mirror of 0004: now MC1 receives a message from its
own leaf. This file shows that nothing in MLS makes device 1 "first", and what goes wrong if device 2 sends before it
has read everything its seat already sent.

This file describes the HD-seed design plus own-message decryption (as in 0004 section 4). Today's code is in
section 5.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

### One chain, two writers

A leaf has **one** sender chain per epoch. In one seat, both MCs write to it. MLS assumes one writer: a generation is
used once, then its key is deleted on the sender and on every receiver (RFC 9420 §9.2). If two writers use the same
generation, receivers accept the first message and reject the second as a reuse. So every MC must know the latest
generation its seat used **before** it sends.

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s) |
| **Bob** | Bob's MC (his RS is not drawn) |
| **g** | the generation MC1 used in 0004. After 0004, both MCs are at g+1 |

Every arrow is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in the MC).

## 3. One device: MC2 sends

### 3.1 Sequence

```mermaid
sequenceDiagram
    participant RS2
    participant MC2
    participant Relay
    participant Bob
    Note over MC2: epoch N, Alice's chain at g+1 (read MC1's message in 0004)
    MC2->>Relay: REQ kind 445, #h = G, since last seen
    Relay-->>MC2: nothing new
    MC2->>MC2: MLS: app event "On my way", content to sign
    MC2->>RS2: NIP-46 mls_sign(content)
    RS2-->>MC2: signature (Ed25519, S)
    MC2->>MC2: MLS: key g+1, encrypt, chain to g+2
    MC2->>MC2: Nostr: kind 445, throwaway key
    MC2->>Relay: EVENT kind 445
    Relay-->>Bob: kind 445
    Bob->>Bob: sender data: Alice's leaf, g+1. Decrypt, verify with S
    Note over Bob: Alice's chain at g+2. Bob can't tell which device sent it
```

The first `REQ` is the **fetch-before-send** rule from section 6: MC2 checks for new events of its seat before it
picks a generation.

### 3.2 The messages

The same as 0004 section 3.2: one `mls_sign` request, one kind-445 event. Sender data {Alice's leaf, g+1, reuse guard}.

### 3.3 Which values come from where

The same as 0004 section 3.3: the signature from **RS2** (`mls_sign`, the same key S as RS1 uses), everything else
from MC2's epoch N state.

## 4. Device 1 updates its state

### 4.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    Note over MC1,MC2: both: epoch N, Alice's chain at g+1
    MC2->>Relay: EVENT kind 445 "On my way", g+1
    Relay-->>MC1: kind 445
    MC1->>MC1: event id not in my sent list: from the other device
    MC1->>MC1: Nostr: outer decrypt
    MC1->>MC1: MLS: sender = my own leaf, generation g+1
    MC1->>MC1: MLS: own-message decryption: key g+1 from my own chain
    MC1->>MC1: MLS: decrypt, verify with S, chain to g+2
    MC1->>MC1: show "On my way" as sent by me
    Note over MC1,MC2: both at g+2
    Note over RS1: not called
```

### 4.2 The message

The same event Bob got. MC1 tells it apart from its own sends by the event id (MDK `sent_message_ids`,
`cgka-engine/src/message_processor/ingest.rs:1248-1253`), and reads it with its own encryption chain, exactly as MC2 did
in 0004 section 4.

### 4.3 How the values are restored

The same as 0004 section 4.3: everything from the shared epoch secret, nothing from the RS. **Both devices are
equal:** whichever sends, the other follows the same way. [analysis]

## 5. How it is today

Upstream OpenMLS (the rev MDK uses) returns `OwnPrivateMessage` for a message from the own leaf, and MDK drops it
silently as its own echo (as in 0004 section 5). Two things follow:

- In 0004, MC2 dropped "Hello", so its chain is still at **g**, not g+1. "On my way" goes out at g, which Bob
  already used for "Hello": Bob rejects it (the case below).
- MC1 drops "On my way" as well, so it never shows on device 1.

### The dangerous case: a device that isn't caught up

```mermaid
sequenceDiagram
    participant MC1
    participant MC2
    participant Relay
    participant Bob
    Note over MC1,MC2: both: Alice's chain at g
    MC1->>Relay: "A" at generation g
    Note over MC2: hasn't read "A" yet, still at g
    MC2->>Relay: "B" at generation g again
    Relay-->>Bob: "A"
    Bob->>Bob: decrypt, delete key g
    Relay-->>Bob: "B" at g
    Bob->>Bob: MLS: key g already used: SecretReuseError
    Note over Bob: "B" lost for Bob
    Note over MC2: no error: "B" looks sent
```

`SecretReuseError` is OpenMLS's error for a generation whose key was already consumed (`openmls/src/tree/sender_ratchet.rs:331`, :375).
The sender gets no signal: from MC2's side, the publish succeeded.

The same thing happens in today's code every time the two devices alternate, because neither ever moves its chain
for the other's messages.

## 6. Order

- **Generation order covers the normal case:** g (from MC1) before g+1 (from MC2), the same on every device.
- **Fetch before send** [analysis]: before sending in a group, an MC fetches new events of that group and processes
  them. This narrows the window but can't close it: the relay can be slow, and the other device can send in the same
  second. Closing it is the subject of 0009.
- MDK's timeline order (sender `created_at`, then message id; 0005 section 6) puts "A" and "B" in the same place on
  every device that has both.

## 7. Result

| Today (M1) | HD-seed design | HD-seed + own-message decryption |
|---|---|---|
| ❌ MC1 doesn't read it, and the next send from MC1 is lost for others | ❌ same | ✅ if MC2 was caught up; ❌ message lost for others if it wasn't |

## 8. Test cases

1. Ping-pong: MC1 sends, MC2 sends, MC1 sends. All 3 on both devices and on Bob's, generations g, g+1, g+2.
2. MC2 sends right after MC1, without fetching first: show the loss on Bob's side (`SecretReuseError`).
3. MC2 fetches first, then sends: no loss.
4. Today's code: MC1 sends, MC2 sends, check Bob: the second message is lost.

## 9. Code references

Checked 16 Dec 2026:

| What | Repo and commit | Path |
|---|---|---|
| `sent_message_ids` | [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c | `crates/cgka-engine/src/message_processor/ingest.rs:1248-1253` |
| `SecretReuseError` | [openmls/openmls](https://github.com/openmls/openmls) 6100df3f | `openmls/src/tree/sender_ratchet.rs:331`, :375 |
| Own-message decryption | [DarkWebDivingClub/openmls](https://github.com/DarkWebDivingClub/openmls) bbeaf6ec | see 0004 section 9 |
