# 0005 Bob sends, both devices receive

## 1. What this is

Alice is in group G with Bob, in epoch N, on both devices (0003). Bob writes "Hi Alice". Both of Alice's MCs receive
the same event. This file shows how each MC reads it on its own, why reading it on one device doesn't disturb the
other, and how both end up showing messages in the same order.

This is the normal MLS receive path. It works the same in today's code and in the HD-seed design.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

### How a receiver finds the key

Every member keeps, for every other member, a **copy of that member's sender chain** (the secret tree, RFC 9420 §9).
All copies start from the same epoch secret, so they produce the same keys. The sender says in the (encrypted) sender
data which leaf it is and which generation h it used; the receiver steps its copy of that chain to h, decrypts, and
deletes key h (§9.2). Up to 100 skipped keys are kept for messages that arrive out of order
(`DEFAULT_OUT_OF_ORDER_TOLERANCE`, MDK `cgka-engine/src/wire_format.rs:53`).

## 2. Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, forwarding to the **same** KeyMaster on Alice's phone |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS) |
| **Relay** | Nostr relay(s) |
| **Bob** | Bob's MC (his RS is not drawn) |
| **h** | the generation Bob uses for this message |

Every arrow is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in the MC).

## 3. One device: MC1 receives

### 3.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant Relay
    participant Bob
    Note over MC1,Bob: epoch N, Bob's chain at generation h
    Bob->>Relay: EVENT kind 445 "Hi Alice" (built as in 0004 section 3)
    MC1->>Relay: REQ kind 445, #h = G's transport id
    Relay-->>MC1: kind 445
    MC1->>MC1: Nostr: ChaCha20 decrypt with the epoch N transport key
    MC1->>MC1: MLS: decrypt sender data: Bob's leaf, generation h
    MC1->>MC1: MLS: my copy of Bob's chain to h, AES-GCM decrypt
    MC1->>MC1: MLS: verify the signature with Bob's MLS key (public, in his leaf)
    MC1->>MC1: MLS: delete key h, my copy of Bob's chain at h+1
    MC1->>MC1: app event pubkey = Bob's credential: show "Hi Alice"
    Note over RS1: not called
```

### 3.2 The message

The same three layers as Alice's message in 0004 section 3.2, with Bob as sender: a kind-445 event signed by a
throwaway key, an MLS `PrivateMessage` (sender data {Bob's leaf, h, reuse guard}), and an inner app event with
`pubkey` = bob_npub. Its `created_at` is Bob's send time; MDK copies it to the outer event (MDK
`transport-nostr-peeler/src/peeler.rs:200-209`).

### 3.3 Which values come from where

| Value | Comes from | RS? |
|---|---|---|
| Transport key | MC1's epoch N state | no |
| Sender data, message key h | MC1's epoch N secret tree | no |
| Bob's MLS public key | Bob's leaf in the tree | no |

**Receiving needs no RS request at all.** Every key comes from the epoch secret MC1 already has.

## 4. Device 2 updates its state

### 4.1 Sequence

```mermaid
sequenceDiagram
    participant RS1
    participant MC1
    participant RS2
    participant MC2
    participant Relay
    Note over MC1,MC2: both: epoch N, own copy of Bob's chain at h
    Relay-->>MC1: kind 445 "Hi Alice", Bob, h
    Relay-->>MC2: the same kind 445
    MC1->>MC1: MLS: decrypt with key (Bob, h), delete it
    MC2->>MC2: MLS: decrypt with key (Bob, h), delete it
    Note over MC1,MC2: both: Bob's chain at h+1, "Hi Alice" shown
    Note over RS1,RS2: not called
```

### 4.2 The message

The same kind-445 event. Each MC reads it as any member would. Deleting key h on MC1 doesn't touch MC2's copy: they
are separate copies on separate devices, derived from the same epoch secret.

### 4.3 How the values are restored

| Value MC2 needs | How | RS? |
|---|---|---|
| Transport key, secret tree of epoch N | from the epoch N state it got when it joined (0003) or followed the last commit (0007, 0008) | no |
| Bob's chain position | its own copy, moved by this message | no |

Nothing is restored from the other device. The condition is that **both MCs are in the same epoch with the same
secrets**, which depends on 0003, 0007 and 0008.

## 5. How it is today

The same as sections 3 and 4: receiving from another member works in today's code on every device that is in the
group. Today the open problem is only getting both devices into the same group state in the first place (0001, 0003).

## 6. Order

Each device gets the same **set** of messages, but maybe in a different **arrival order**. To show the same list,
both must sort by something inside the messages, never by arrival time.

**What MDK does today** [code]: the chat timeline is sorted by `recorded_at`, then message id, then local insert
order (MDK `storage-sqlite/src/app/timeline.rs:2884`, `ORDER BY recorded_at, message_id_hex, insert_order`).
`recorded_at` is the sender's `created_at`, which MDK puts on the outer event so that "the sender and every receiver
record the same `recorded_at`" (`transport-nostr-peeler/src/peeler.rs:200-209`). So two devices with the same set of
messages show them in the same order.

What that order doesn't cover [analysis]:

- **One sender, same second.** `created_at` has one-second resolution. Two of Bob's messages in the same second are
  sorted by message id, which is random, not by generation. The generation is the real order of one sender's messages.
- **A sender with a wrong clock.** Bob's messages are still in his generation order on the wire, but sorted by his
  clock on screen.
- **Different sets.** If one device misses a message (0004 section 6, 0009), the lists differ no matter how they are
  sorted.

A rule that closes the first two [analysis]: epoch first; inside an epoch `created_at`, then message id; for messages
of the **same sender**, generation wins.

## 7. Result

✅ in all variants, once both devices are in the same epoch. MDK's sort gives the same order on both devices, with the
small gaps listed in section 6.

## 8. Test cases

1. Bob sends 10, the relay delivers them to MC1 and MC2 in different orders: both show the same list.
2. Bob and Carol send in the same second: same order on both devices (message id).
3. Bob sends 3 messages within one second: compare the on-screen order with Bob's generation order.
4. Bob's clock 5 minutes behind: where do his messages appear on both devices?
5. MC2 offline while Bob sends 150 messages, then online: all 150 arrive (forward distance 1000, `wire_format.rs:57`).

## 9. Code references

Checked 16 Dec 2026 against MDK [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c:

| What | Path |
|---|---|
| Out-of-order 100, forward distance 1000 | `crates/cgka-engine/src/wire_format.rs:53`, :57 |
| Timeline order | `crates/storage-sqlite/src/app/timeline.rs:2884` |
| Outer `created_at` = inner `created_at` | `crates/transport-nostr-peeler/src/peeler.rs:200-209` |
