# 0009 D1 and D2 send at the same time

**Headline:** Alice types on D1 and, a second later, on D2, before either has seen the other's message.

The KeyVault design doc names this: `key-management/keyvault-mls-design.md:502-520` ("Shared Mode Sender Ratchet Coordination").

## 1. One device

Can't happen: one device takes generations one after the other.

## 2. Two devices

```mermaid
sequenceDiagram
    participant D1
    participant D2
    participant Relay
    participant Bob
    participant Carol
    Note over D1,D2: both at generation g
    D1->>Relay: "A", generation g
    D2->>Relay: "B", generation g
    Relay-->>Bob: "A" first
    Relay-->>Carol: "B" first
    Note over Bob: reads "A", deletes key g. "B" fails: SecretReuseError
    Note over Carol: reads "B", deletes key g. "A" fails
    Note over Bob,Carol: ❌ Bob and Carol have DIFFERENT histories
    Relay-->>D1: "B"
    Note over D1: own ratchet already past g: "B" fails
    Relay-->>D2: "A"
    Note over D2: same, "A" fails
```

**Worse than losing a message:** each member can lose a different one, so the group no longer agrees on what was said,
and nobody gets an error. Both messages also use the same key g (with different random reuse guards, so the nonces
almost certainly differ). [RFC 9420 6.3.2, `../m2-d1-reading.md` 5.3]

## 3. Order

There is no order to fix: the two messages **share one position** (generation g). The fix has to stop the clash, not
sort it.

## 4. Result

❌ in all variants, including HD+F.

## 5. Ways to fix (for discussion)

| Fix | Idea | Problem |
|---|---|---|
| 1. Split the generations | D1 uses even generations, D2 odd (or n devices: generation mod n). Never the same key | Each device needs a small number (0, 1…), e.g. from the phone. Receivers keep the unused keys of the idle device (up to the out-of-order window, MDK 100), less forward secrecy. Fits MLS as it is: receivers just see gaps [analysis] |
| 2. Fetch before send | 0006 rule | Narrows the window, doesn't close it |
| 3. One active device | a lock: only the device that last "took" the seat sends | Needs coordination; what if that device goes offline? |
| 4. `virtual-clients-draft` | generation ids, but detection needs a server that compares ids; Nostr relays don't | `../m2-d1-reading.md` 5.5 |
| 5. Device-bound (design a) | separate leaves | Not one seat |

Fix 1 is the cheapest and needs no change on Bob's side. [analysis, needs a test]

## 6. Test cases

1. D1 and D2 send within 100 ms, 3 receivers: count what each receiver has (expect divergence).
2. With fix 1 (even/odd): all receivers have both messages.
3. With fix 1, D2 silent for 150 messages: do receivers still accept D1's? (window of 100 skipped keys)
