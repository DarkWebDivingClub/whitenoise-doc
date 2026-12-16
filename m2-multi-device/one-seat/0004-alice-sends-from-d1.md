# 0004 Alice sends a message from D1

**Headline:** Alice types "Hello" on D1 and presses enter. What happens on Bob's side, and on D2?



The HD-seed design: `whitenoise-doc/protocol/mdk-key-flow.md` section 6, `group-creation-example-hdseed.md` step 12.

## 1. One device

```mermaid
sequenceDiagram
    participant D1
    participant Phone
    participant Relay
    participant Bob
    Note over D1: epoch N, Alice's own ratchet at generation g
    D1->>D1: key + nonce for generation g, encrypt "Hello" (AES-GCM, random reuse guard)
    D1->>Phone: mls_sign(message)
    D1->>D1: own ratchet moves to g+1, key g deleted
    D1->>D1: outer layer: ChaCha20 with epoch N group key, throwaway Nostr key
    D1->>Relay: kind 445, h = group id
    Relay-->>Bob: event
    Bob->>Bob: outer decrypt, MLS: sender = Alice's leaf, generation g
    Note over Bob: Bob's copy of Alice's ratchet moves past g, key g deleted
    Relay-->>D1: the same event comes back
    Note over D1: MDK knows its own event id and skips it before MLS (ingest.rs:1248)
```

## 2. Two devices

```mermaid
sequenceDiagram
    participant D1
    participant D2
    participant Relay
    participant Bob
    Note over D1,D2: both at epoch N, Alice's ratchet at g
    D1->>Relay: "Hello", Alice's leaf, generation g
    Relay-->>Bob: event, decrypts
    Relay-->>D2: event
    D2->>D2: outer decrypt ✅ (same epoch N group key)
    D2->>D2: MLS: sender = my own leaf, but I didn't send this event id
    alt M1 or HD (upstream OpenMLS)
        Note over D2: ❌ refused: a message from your own leaf
    else HD+F (bbeaf6ec)
        D2->>D2: key g from its own encryption ratchet, decrypt ✅
        Note over D2: own ratchet moves to g+1. D2's next send uses g+1, no clash with D1
    end
```

### What D2 rebuilds

| Value | M1/HD | HD+F |
|---|---|---|
| The message text | ❌ | ✅ |
| Alice's generation (so D2 doesn't reuse g) | ❌ | ✅ |
| "This came from my other device" | ✅ | ✅ | 

The last row: D2 sees its own leaf **and** an event id it didn't make, so it knows another device of the seat sent it.
Bob can't see it.

## 3. Order

- **Among Alice's own messages the generation is the order.** g, g+1, g+2… is a sequence number of the seat that both
  devices and Bob agree on, no matter in which order the relay delivers. This is the strongest ordering tool we have.
- ⚠️ **Gaps.** If D2 gets g+1 before g, bbeaf6ec moves the ratchet to g+2 and **throws away** key g
  (`secret_tree.rs:358-361`). When g arrives: `TooDistantInThePast`, lost for D2 only. Upstream OpenMLS's
  `virtual-clients-draft` keeps skipped keys (`dual_use_ratchet.rs`), which fixes this. [code, `../m2-d1-reading.md` 5.3, 5.5]
- D1 could also wait for its own event to come back and handle it like D2 does. Then both
  devices run **exactly the same code** for every message. But D1 already used key g, so it must not decrypt it again:
  it should just mark "g confirmed". [analysis]

## 4. Result

| M1 | HD | HD+F |
|---|---|---|
| ❌ D2 can't read it | ❌ same | ✅ if messages arrive in order, ⚠️ a gap loses a message on D2 |

## 5. Test cases

1. D1 sends 1 message: D2 shows it, D2's next send uses g+1.
2. D1 sends 5, relay delivers 3,1,2,5,4 to D2: count how many D2 can read (with bbeaf6ec: expect losses).
3. Same with the virtual-clients ratchet: expect none lost.
4. D1 sends while D2 is offline, D2 comes back: → 0010.
