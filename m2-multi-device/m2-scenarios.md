# Milestone 2: one KeyMaster, two computers, explained in scenarios

For the meeting with Rene, 16 Dec 2026, 9:00. Eni (with Claude). Based on `m2-design-comparison.md`, `m2-sequence-walkthrough.md` (W) and `m2-d1-reading.md` (N); the `path:line` sources are there. Diagrams are simplified: they show the idea, not every message.

## The cast

| Who | What |
|---|---|
| **C1**, **C2** | Eni's two computers. Each runs White Noise (WN) and its own km-bunker. "C1 → Phone" means WN → km-bunker → km-nostr-sa → avatar → phone |
| **Phone** | KeyMaster. Holds the keys, signs, never gives out a private key |
| **Relay** | Nostr relay(s) |
| **Bob** | Another member of the chats |

**The designs**
- **a (device-bound):** each computer has its **own MLS key** from the phone (`device_id`) and is its **own member (leaf)** in each chat. This is how upstream White Noise already does multi-device.
- **b (shared leaf):** both computers use the **same MLS key** and are **one leaf**. They must hold the same MLS state. **b1** = Rene's openmls commit `bbeaf6ec`; **b2** = upstream OpenMLS's unfinished `virtual-clients-draft`.

**Two MLS facts behind everything**
1. Every member (leaf) must have a **different** signature key (RFC 9420 §7.3). OpenMLS and MDK refuse duplicates.
2. Each leaf sends with its own counter (**generation**). A receiver deletes the key for a generation after using it, so the same generation can only be received once.

---

## Scenario 1: Computer 2 logs in

**Story:** Eni installs WN on a second computer and logs in with the same KeyMaster.

```mermaid
sequenceDiagram
    participant C1
    participant C2
    participant Phone
    participant Relay
    Note over C2,Phone: Design a
    C2->>Phone: get_mls_pubkey(identity, device_id = C2)
    Phone-->>C2: key B (different from C1's key A)
    C2->>Phone: mls_sign(key package with key B)
    C2->>Relay: publish key package in C2's own slot
    C2->>C1: pairing request (sealed, via relay)
    Note over C1,C2: both screens show 7 emoji, Eni compares and approves
    C1->>Phone: mls_sign(commit: add C2 to the hidden device group)
    C1->>Relay: commit + Welcome for C2
    Note over C2: C2 is now a linked device of Eni
```

```mermaid
sequenceDiagram
    participant C2
    participant Phone
    Note over C2,Phone: Design b
    C2->>Phone: get_mls_pubkey(identity)
    Phone-->>C2: key A (the same key C1 uses)
    Note over C2: C2 has the key, but no chats. It needs C1's whole MLS state (secrets, ratchets) for every chat, and nothing sends it today
```

**Today:** the phone ignores `device_id` (our test, log 70): C2 would get key A in design a too, and linking fails on the duplicate key. So **design a needs a phone change** first.

---

## Scenario 2: Computer 2 joins the chats C1 is already in

**Story:** C1 has been in 30 chats for months. C2 was just linked.

```mermaid
sequenceDiagram
    participant C1
    participant C2
    participant Phone
    participant Relay
    participant Bob
    Note over C1,Bob: Design a: C1 adds C2, chat by chat, 10 per pass
    C2->>C1: private single-use key packages (inside the device group)
    loop each chat with account-devices
        C1->>Phone: mls_sign(commit: add own device C2)
        C1->>Relay: commit to the chat
        Relay-->>Bob: commit, Bob now sees Eni with 2 devices
        C1->>C2: Welcome for that chat (inside the device group)
    end
    Note over C1,Bob: Older chats without account-devices need an admin to switch it on first
```

```mermaid
sequenceDiagram
    participant C1
    participant C2
    participant Relay
    participant Bob
    Note over C1,Bob: Design b1: copy the state. No mechanism exists
    C1-->>C2: whole MLS state of all chats? (not built, upstream says never copy MLS state)
    Note over C1,Bob: Design b2: C2 makes an external commit per chat
    C2->>Relay: external commit replacing the shared leaf
    Relay-->>Bob: commit from a non-member
    Note over Bob: Bob's MDK refuses it (commit_class.rs: no admin). Every other member's client would have to change
```

---

## Scenario 3: Bob invites Eni to a new chat

```mermaid
sequenceDiagram
    participant Bob
    participant Relay
    participant C1
    participant C2
    participant Phone
    Note over Bob,Phone: Design a
    Bob->>Relay: fetch Eni's key packages: one per device (key A, key B)
    Bob->>Relay: one commit adding both + one Welcome each
    Relay-->>C1: Welcome for C1
    C1->>Phone: nip44_decrypt(gift wrap)
    Relay-->>C2: Welcome for C2
    C2->>Phone: nip44_decrypt(gift wrap)
    Note over C1,C2: both are in the chat
```

```mermaid
sequenceDiagram
    participant Bob
    participant Relay
    participant C1
    participant C2
    Note over Bob,C2: Design b
    Bob->>Relay: fetch key packages: C1 and C2 both have key A, only the newest is used
    Bob->>Relay: one commit adding one leaf + one Welcome
    Relay-->>C2: Welcome (made from C2's key package)
    Note over C2: only C2 has the private init key, so only C2 joins
    Relay-->>C1: same Welcome
    Note over C1: C1 can't open it, needs C2's state
```

---

## Scenario 4: Sending a normal message

Same in all designs, and the same as milestone 1:

```mermaid
sequenceDiagram
    participant C1
    participant Phone
    participant Relay
    participant Bob
    C1->>Phone: mls_sign(message, with C1's key)
    Phone-->>C1: signature (about 0.5 s)
    C1->>Relay: encrypted message, generation 10
    Relay-->>Bob: message
    Note over Bob: verifies the signature, decrypts
```

---

## Scenario 5: Computer 2 sends while it is behind (the main problem of design b)

**Story:** C2 was asleep. Meanwhile C1 sent 5 messages. C2 wakes up and sends before it has synced.

```mermaid
sequenceDiagram
    participant C1
    participant C2
    participant Relay
    participant Bob
    Note over C1,Bob: Design b: one leaf, one shared counter
    Note over C1,C2: both at generation 10, C2 goes to sleep
    C1->>Relay: messages, generations 10 to 14
    Relay-->>Bob: 10 to 14, Bob reads them and deletes those keys
    Note over C2: wakes up, its counter still says 10
    C2->>Relay: 3 messages, generations 10, 11, 12 again
    Relay-->>Bob: 10, 11, 12 again
    Note over Bob: SecretReuseError: keys already deleted, all 3 lost
    Note over C2: no error, the messages look sent
```

```mermaid
sequenceDiagram
    participant C1
    participant C2
    participant Relay
    participant Bob
    Note over C1,Bob: Design a: two leaves, two counters
    C1->>Relay: C1 generations 10 to 14
    C2->>Relay: C2 generations 3 to 5
    Relay-->>Bob: all 8 messages
    Note over Bob: different senders, different keys, nothing lost
```

**Why b2 doesn't fix it on Nostr:** b2 only *detects* the clash if a server compares message ids. Nostr relays don't. Also, Bob may get C2's messages first and lose C1's instead, so members can end up with **different histories**.

---

## Scenario 6: Computer 1 makes a commit (invite, remove, key refresh)

```mermaid
sequenceDiagram
    participant C1
    participant Phone
    participant Relay
    participant C2
    participant Bob
    C1->>Phone: mls_sign(commit with new path secrets)
    C1->>Relay: commit
    Note over C1,Bob: The new secrets are encrypted to the OTHER leaves
    Relay-->>Bob: commit, Bob decrypts, new epoch
    alt Design a
        Relay-->>C2: commit, C2 is another leaf, decrypts, new epoch
    else Design b1
        Relay-->>C2: commit from its own leaf
        Note over C2: OwnCommit refused, and nothing was encrypted to it anyway. C2 is stuck in this chat until C1 sends it the new state
    else Design b2
        Relay-->>C2: commit
        Note over C2: derives the secrets from the shared private group, works if that group is in sync
    end
```

Invites, removals and key refreshes are exactly the commits that carry new path secrets, so in b1 C2 gets stuck often.

---

## Scenario 7: A laptop is stolen

```mermaid
sequenceDiagram
    participant Eni
    participant Phone
    participant C1
    participant Relay
    participant Bob
    Note over Eni,Bob: C2 was stolen
    Eni->>Phone: detach C2's avatar, C2 can't sign any more
    alt Design a
        C1->>Phone: mls_sign(remove C2 from device group and chats)
        C1->>Relay: remove commits
        Note over Relay,Bob: new messages are closed to C2. Chats without account-devices need an admin
    else Design b
        C1->>Phone: mls_sign(self-update with new path, in EVERY chat)
        C1->>Relay: one commit per chat
        Note over C1: works in principle, no tool does it today
    end
    Note over Eni,Bob: In all designs C2 keeps the history it already has
```

---

## Scenario 8: The phone is detached

```mermaid
sequenceDiagram
    participant C1
    participant C2
    participant Phone
    participant Relay
    Note over Phone: detached
    Relay-->>C1: new messages, C1 reads them (local keys)
    Relay-->>C2: new messages, C2 reads them
    C1-xPhone: mls_sign(message), timeout after 10 s
    Note over C1: Send failed, no local key, no fallback (as in M1)
    Note over C1,C2: Design a also has background signatures (hourly device heartbeats, device tags, adding siblings). They fail too and can open the breaker just before Eni sends
```

---

## Scenario 9: The open door (all designs, also today)

**Story:** a laptop that is attached to the phone is compromised.

```mermaid
sequenceDiagram
    participant Evil as Compromised laptop
    participant Phone
    participant Relay
    participant Bob
    Evil->>Evil: make its own MLS key X locally
    Evil->>Phone: sign_account_identity_proof(key X)
    Phone-->>Evil: proof that key X belongs to Eni (no prompt)
    Evil->>Relay: key package with key X
    Note over Evil,Phone: Eni detaches the laptop on the phone
    Bob->>Relay: invites Eni later, adds every device incl. key X
    Relay-->>Evil: Welcome, Evil reads new messages
    Note over Evil,Bob: until someone removes that device. Fix idea: the phone signs proofs only for keys it made itself
```

---

## Scenario 10: Who chooses the device_id? (design a and b2)

```mermaid
sequenceDiagram
    participant C1
    participant C2
    participant Phone
    Note over C1,Phone: Fix option 1: the laptop chooses the id
    C2->>Phone: get_mls_pubkey(device_id = C2)
    C1->>Phone: get_mls_pubkey(device_id = C2)
    Phone-->>C1: C2's key, no prompt, C1 can sign as C2
    Note over C1,Phone: Also: with the documented formula, a made-up id can hit another identity's key (31-bit collision, found in 169 s)
    Note over C1,Phone: Fix option 3: the phone decides from the avatar asking
    C1->>Phone: get_mls_pubkey (via C1's avatar)
    Phone-->>C1: key for C1's avatar only
    C2->>Phone: get_mls_pubkey (via C2's avatar)
    Phone-->>C2: key for C2's avatar only
    Note over C1,C2: a new device key only comes with an attach the user does on the phone (QR scan)
```

---

## Summary

| Scenario | a | b1 | b2 |
|---|---|---|---|
| 1 C2 logs in | ✅ after the phone change | ⚠️ key yes, chats no | ⚠️ needs the same phone change as a |
| 2 Join existing chats | ✅ exists upstream | ❌ no state copy | ❌ other members' clients refuse |
| 3 Invited by Bob | ✅ both join | ❌ one computer only | ✅ if in sync |
| 4 Normal send | ✅ | ✅ | ✅ |
| 5 Send while behind | ✅ | ❌ messages lost | ❌ messages lost on Nostr |
| 6 Commit by C1 | ✅ | ❌ C2 stuck | ✅ if in sync |
| 7 Stolen laptop | ✅ built in (limits) | ⚠️ in principle | ⚠️ in principle |
| 8 Phone detached | ⚠️ more background failures | ✅ as M1 | ✅ as M1 |
| 9 Open door | ⚠️ needs a phone fix | ⚠️ needs a phone fix | ⚠️ needs a phone fix |
| 10 device_id | needs fix option 3 | not needed | needs fix option 3 |
| Others see | two devices | one | one |

**Our suggestion:** design a with fix option 3. **The main trade-off for Rene:** in a, other members see Eni with two devices; b hides that but loses messages on Nostr.

## Questions for the meeting

1. a or b? Is it OK that others see two devices?
2. Will you change KeyMaster to use `device_id`, and should the phone choose it per avatar (option 3)?
3. Should the phone sign identity proofs only for MLS keys it made itself (scenario 9)?
4. For b1: did you plan how the two computers share MLS state (scenarios 2, 5, 6)?
