# 0006 D2 sends (the reverse)

**Headline:** After 0004, Alice answers from D2. Does D1 rebuild the state from D2's message?


## 1. One device

Same as 0004 part 1, with D2 in place of D1.

## 2. Two devices

```mermaid
sequenceDiagram
    participant D1
    participant D2
    participant Relay
    participant Bob
    Note over D1,D2: both at epoch N. D1 sent g (0004), D2 read it, both at g+1
    D2->>Relay: "On my way", Alice's leaf, generation g+1
    Relay-->>Bob: event, decrypts
    Relay-->>D1: event
    D1->>D1: own leaf, unknown event id: from the other device
    alt HD+F
        D1->>D1: key g+1 from its own ratchet, decrypt ✅, own ratchet at g+2
    else M1 or HD
        Note over D1: ❌ refused, and D1's ratchet still says g+1
    end
```

It is the exact mirror of 0004. Nothing in MLS makes D1 "first": both devices are equal. [analysis]

### The dangerous case: D2 wasn't caught up

```mermaid
sequenceDiagram
    participant D1
    participant D2
    participant Relay
    participant Bob
    D1->>Relay: generation g
    Note over D2: hasn't read g yet, its ratchet still says g
    D2->>Relay: generation g again
    Relay-->>Bob: second message at g
    Note over Bob: key g already used and deleted: SecretReuseError, message lost
    Note over D2: no error, the message looks sent
```

So **a device must read all of its seat's messages before it sends.** This is the same problem as 0009 (both send at
once) and 0010 (coming back from offline).

## 3. Order

- Generation order covers it: g (from D1) before g+1 (from D2), same on every device.
- Rule for sending [analysis]: before sending in a group, a device fetches new events for that group and processes them.
  This narrows the window but can't close it: the relay can be slow, and the other device can send in the same second.

## 4. Result

| M1/HD | HD+F |
|---|---|
| ❌ | ✅ if D2 is caught up. ❌ message lost for everyone else if it isn't |

## 5. Test cases

1. Ping-pong: D1 sends, D2 sends, D1 sends: all 3 on both devices and on Bob's, generations g, g+1, g+2.
2. D2 sends without fetching first, right after D1: show the loss on Bob's side.
3. D2 fetches first, then sends: no loss.
