# 0004 Alice sends a message from D1

**Headline:** Alice types "Hello" on D1 and presses enter. What happens on Bob's side, and on D2?

**Status:** flows 1 and 2 describe today's code. Flows 3 and 4 use the openmls flag `allow_own_message_decryption`
(commit bbeaf6ec in the DWDC openmls fork), which exists but isn't used by White Noise yet.

**Setup:** Alice is in group G with Bob, epoch N, on D1 and D2 (`0003`). Both devices have the same epoch-N secrets.
Alice's sender ratchet is at generation g on both.

## 1. What MLS and Nostr need, and why

Terms: [`mls-nostr-basics.md`](mls-nostr-basics.md).

Sending one message takes these steps. Each one has a reason:

| Step | What happens | Why | Spec |
|---|---|---|---|
| 1. Pick the key | Alice's next key in her chain: generation g | Every message gets its own key, so one leaked key exposes one message only | RFC 9420 §9, §9.1 |
| 2. Sign | Ed25519 signature over the message content with Alice's signature key (on the phone) | Receivers know it really came from Alice's leaf, not from another member | §6.1 |
| 3. Encrypt | AES-128-GCM with key g. The nonce is mixed with 4 random bytes (reuse guard). Sender leaf and generation are encrypted separately (sender data) | Only group members can read it, and outsiders can't see who sent it | §6.3.1, §6.3.2 |
| 4. Move the chain | Alice's chain goes to g+1, key g is deleted | Key g is never used again (forward secrecy) | §9.2 |
| 5. Outer layer | Encrypt again with the epoch's transport key (from the exporter secret), put in a kind-445 event, sign with a throwaway Nostr key | The relay sees only the group's `h` tag, not who sent it or what | §8.5, Marmot |
| 6. Publish | Send the event to the relay | The relay keeps it and hands it to every member who asks for `h` = G | NIP-01 |

On the receiving side, a member does the steps in reverse: outer layer off, read the sender's leaf and generation,
derive the same key g from **its own copy** of the sender's chain, decrypt, check the signature, delete key g (§6.3,
§9.2). If messages arrive out of order, the receiver may keep skipped keys for a while (§15.3).

**What one seat adds:** D2 is the same leaf as D1. For D2, this message comes from **its own leaf**. Normal MLS never
expects that: a member doesn't receive its own messages. The flows below show what OpenMLS does with it.

## 2. One device: D1 sends, Bob receives

```mermaid
sequenceDiagram
    autonumber
    box D1
        participant A1 as WN app
        participant E1 as MDK engine
        participant O1 as OpenMLS
    end
    participant KB as km-bunker + Phone
    participant R as Relay
    box Bob
        participant EB as MDK engine
        participant OB as OpenMLS
    end

    A1->>E1: send_message(account, G, payload) (runtime/mod.rs:3361)
    Note over A1,E1: payload = MarmotAppEvent bytes: pubkey = alice, kind 9, "Hello"
    E1->>E1: do_send_app_message: check payload sender == own identity (send.rs:1432, :1488)
    E1->>O1: mls_group.create_message(provider, signer, payload) (send.rs:1535)
    O1->>E1: signer.sign(content)
    E1->>KB: mls_sign(mls_pubkey S, data)
    KB-->>E1: Ed25519 signature
    E1-->>O1: signature
    O1->>O1: secret_tree: encryption secret for (Alice's leaf, generation g)
    O1->>O1: AES-128-GCM encrypt content + signature, reuse_guard = random 4 bytes
    O1->>O1: Alice's ratchet: g to g+1, key g deleted
    Note over O1: state D1: epoch N, Alice gen g+1
    O1-->>E1: MlsMessageOut (PrivateMessage)
    E1->>E1: wrap_group_message: ChaCha20-Poly1305 with transport key(N), random nonce
    E1->>E1: kind 445 event, h = G's transport id, signed with a throwaway key
    E1->>E1: remember own message id (sent_message_ids)
    E1->>R: publish kind 445
    R-->>EB: kind 445 (h = G)
    EB->>EB: peel_group_message: ChaCha20 decrypt with transport key(N)
    EB->>OB: mls_group.process_message(provider, bytes)
    OB->>OB: sender = Alice's leaf, generation g
    OB->>OB: secret_tree: decryption secret for (Alice, g), AES-GCM decrypt
    OB->>OB: verify Ed25519 signature with Alice's leaf signature key S
    OB->>OB: Bob's copy of Alice's ratchet: past g, key g deleted
    Note over OB: state Bob: epoch N, Alice gen g+1
    OB-->>EB: ApplicationMessage(payload)
    EB->>EB: check payload pubkey == Alice's credential
    R-->>E1: the same kind 445 comes back
    E1->>E1: id in sent_message_ids: Ignored(OwnEcho), skipped before MLS (ingest.rs:1248-1253)
```

## 3. Two devices, standard OpenMLS: D2 ignores it as its own echo

Standard = the upstream OpenMLS rev that MDK uses (6100df3f). The older DWDC fork (0.8.1 base) returns an error
`ValidationError::CannotDecryptOwnMessage` here instead (`validation.rs:115`). Same result: D2 doesn't read it.

```mermaid
sequenceDiagram
    autonumber
    box D1
        participant E1 as MDK engine
        participant O1 as OpenMLS
    end
    participant R as Relay
    box D2
        participant E2 as MDK engine
        participant O2 as OpenMLS
        participant A2 as WN app
    end

    Note over O1,O2: both: epoch N, Alice gen g
    E1->>R: kind 445, "Hello", Alice's leaf, generation g
    Note over O1: state D1: Alice gen g+1
    R-->>E2: kind 445 (h = G)
    E2->>E2: id not in sent_message_ids: D2 didn't send it
    E2->>E2: peel_group_message: ChaCha20 decrypt with transport key(N) OK
    E2->>O2: mls_group.process_message(provider, bytes) (ingest.rs:1501)
    O2->>O2: sender data: leaf = my own leaf
    O2->>O2: own sender: return early, no decryption, ratchet untouched (validation.rs:173-200)
    O2-->>E2: OwnPrivateMessage
    E2->>E2: treated as OwnEcho, ignored (ingest.rs:1867-1869)
    Note over O2: state D2: still Alice gen g
    E2--xA2: nothing shown, no error
    Note over O2: next send from D2 uses g again: clash (0006, 0009)
```

## 4. Two devices, with `allow_own_message_decryption`: D2 rebuilds

```mermaid
sequenceDiagram
    autonumber
    box D1
        participant E1 as MDK engine
        participant O1 as OpenMLS
    end
    participant R as Relay
    box D2
        participant E2 as MDK engine
        participant O2 as OpenMLS
        participant A2 as WN app
    end

    Note over O1,O2: both: epoch N, Alice gen g
    E1->>R: kind 445, "Hello", Alice's leaf, generation g
    Note over O1: state D1: Alice gen g+1
    R-->>E2: kind 445 (h = G)
    E2->>E2: event id not in my own list
    E2->>E2: peel_group_message: ChaCha20 decrypt OK
    E2->>O2: mls_group.process_message(provider, bytes)
    O2->>O2: sender = my own leaf, flag on: allowed (validation.rs:112-116)
    O2->>O2: key from my OWN encryption ratchet at g (secret_tree.rs:341-365)
    O2->>O2: AES-GCM decrypt, verify signature with S
    O2->>O2: own ratchet: g to g+1, key g deleted
    Note over O2: state D2: Alice gen g+1, same as D1
    O2-->>E2: ApplicationMessage(payload)
    E2->>E2: sender pubkey == my own: mark "from my other device"
    E2->>A2: show "Hello" as sent by me
```

## 5. Two devices, with the flag, a gap: D2 loses a message

```mermaid
sequenceDiagram
    autonumber
    participant E1 as D1 MDK engine
    participant R as Relay
    box D2
        participant E2 as MDK engine
        participant O2 as OpenMLS
    end

    Note over E1,O2: both: Alice gen g
    E1->>R: "A" at generation g
    E1->>R: "B" at generation g+1
    R-->>E2: "B" arrives first
    E2->>O2: process_message("B")
    O2->>O2: own ratchet g to g+2, key g thrown away (secret_tree.rs:358-361)
    O2-->>E2: "B" OK
    R-->>E2: "A" arrives
    E2->>O2: process_message("A")
    O2-->>E2: error TooDistantInThePast (secret_tree.rs:349-351)
    Note over E2: "A" lost on D2 only. Bob and D1 still have it
```

## 6. State after each flow

| Flow | D1 | D2 | Bob | Same state? |
|---|---|---|---|---|
| 2 | Alice gen g+1 | n/a | Alice gen g+1 | ✅ |
| 3 | Alice gen g+1 | Alice gen **g** | Alice gen g+1 | ❌ D2 behind |
| 4 | Alice gen g+1 | Alice gen g+1 | Alice gen g+1 | ✅ |
| 5 | Alice gen g+2 | Alice gen g+2, but "A" missing | Alice gen g+2 | ⚠️ counters match, history doesn't |

D2 knows a message came from the other device because it sees its own leaf **and** an event id it didn't make. Bob
can't tell.

## 7. Order

- Alice's generation is the order of her messages: g before g+1 on every device, whatever order the relay uses.
- Flow 5 shows the limit: with bbeaf6ec the order must also be the **arrival** order, or messages are lost. Upstream
  OpenMLS's `virtual-clients-draft` keeps skipped keys (`dual_use_ratchet.rs`), so "A" could still be read.
- D1 could also wait for its own event to come back and handle it like D2 does. Then both devices run the same code for
  every message. D1 already used key g, so it must not decrypt again: it only marks "g confirmed". [analysis]

## 8. Result

| Today | HD-seed design | HD-seed + flag |
|---|---|---|
| ❌ D2 can't read it | ❌ same | ✅ if messages arrive in order, ⚠️ a gap loses a message on D2 |

## 9. Test cases

1. Flow 2: D1 sends 1 message, Bob reads it, D1 skips the echo.
2. Flow 3: same with D2 on standard OpenMLS: expect `OwnPrivateMessage` → `OwnEcho`, nothing shown, D2's ratchet
   still at g.
3. Flow 4: same with the flag: D2 shows it, D2's next send uses g+1.
4. Flow 5: D1 sends 5, relay delivers 3,1,2,5,4 to D2: count losses (expect some with bbeaf6ec, none with virtual clients).
5. D1 sends while D2 is offline, D2 comes back: see `0010`.

**Code references** (checked 16 Dec 2026 against these exact commits):

| File | Repo and commit | Path |
|---|---|---|
| `runtime/mod.rs` | [marmot-protocol/mdk](https://github.com/marmot-protocol/mdk) 4768ef1c | `crates/marmot-app/src/` |
| `send.rs`, `ingest.rs` | same | `crates/cgka-engine/src/message_processor/` |
| `peeler.rs` (`peel_group_message`, `wrap_group_message`) | same | `crates/traits/src/` |
| `validation.rs` in flow 3 (`OwnPrivateMessage`) | [openmls/openmls](https://github.com/openmls/openmls) 6100df3f, the rev MDK pins | `openmls/src/framing/` |
| `dual_use_ratchet.rs` | same, feature `virtual-clients-draft` | `openmls/src/tree/` |
| `validation.rs` in flow 4, `secret_tree.rs` (`allow_own_message_decryption`) | [DarkWebDivingClub/openmls](https://github.com/DarkWebDivingClub/openmls) bbeaf6ec | `openmls/src/framing/`, `openmls/src/tree/` |

`mls_sign` and km-bunker: see [`../../signing-agent/signing-agent-api.md`](../../signing-agent/signing-agent-api.md).

More detail: `../m2-d1-reading.md` sections 4.5, 5.2, 5.3 and 5.5.
