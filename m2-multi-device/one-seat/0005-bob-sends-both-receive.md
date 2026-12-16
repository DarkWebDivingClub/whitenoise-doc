# 0005 Bob sends, both devices receive

**Headline:** Bob writes "Hi Alice". D1 and D2 both get it.

## 1. One device

```mermaid
sequenceDiagram
    participant Bob
    participant Relay
    participant D1
    Note over Bob,D1: epoch N, Bob's ratchet at generation h
    Bob->>Relay: "Hi Alice", Bob's leaf, generation h
    Relay-->>D1: event
    D1->>D1: outer decrypt, MLS key for (Bob, h)
    D1->>D1: decrypt, check Bob's signature, delete key h
    Note over D1: D1's copy of Bob's ratchet at h+1
```

## 2. Two devices

```mermaid
sequenceDiagram
    participant Bob
    participant Relay
    participant D1
    participant D2
    Bob->>Relay: "Hi Alice", generation h
    Relay-->>D1: event
    Relay-->>D2: event
    D1->>D1: decrypt with key (Bob, h), delete it
    D2->>D2: decrypt with key (Bob, h), delete it
    Note over D1,D2: ✅ each device has its own copy of Bob's ratchet. Deleting on one doesn't touch the other
```

**Works in all variants (M1, HD, HD+F)**, as long as both devices are in the same epoch with the same secrets
(0003). This is the normal MLS receive path. Out-of-order delivery is fine: MDK allows 100 out-of-order messages per
sender (`wire_format.rs:53`). [code]

## 3. Order: the rule both devices need

Each device gets the same **set** of messages but maybe in a different **arrival order**. To show the same order,
both must sort with a rule that uses only what is inside the messages, never the arrival time.

Proposal [analysis]:

1. **Epoch** first: everything in epoch N comes before the commit that ends N, and that before epoch N+1.
2. Inside an epoch: the **inner event's `created_at`** (set by the sender, inside the encryption).
3. Tie: the **event id** (lowest first).
4. For messages of the **same sender**, the **generation** overrides 2 and 3: g always before g+1. (A sender's clock can
   be wrong, but its generation can't.)

Same input set + same rule = same order on D1 and D2, with no talk between them.

[open] What MDK uses today to order messages in a chat. If it sorts by arrival, the two devices can differ.

## 4. Result

✅ in all variants. Ordering needs the rule above.

## 5. Test cases

1. Bob sends 10, relay delivers them to D1 and D2 in different orders: both show the same list.
2. Bob and Carol send at the same second: tie broken by event id, same on both devices.
3. Bob's clock 5 min behind: his messages still in generation order.
