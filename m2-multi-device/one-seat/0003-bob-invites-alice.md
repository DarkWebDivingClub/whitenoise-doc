# 0003 Bob invites Alice

**Headline:** Bob creates a group (or has one) and adds Alice. Alice is logged in on D1 and D2 (0001).

The HD-seed design: `whitenoise-doc/examples/group-creation-example-hdseed.md` steps 7-11 (RD), seen from Bob's side.

**Variants used from here on:**
- **M1** = today's code.
- **HD** = the HD-seed design: init keys and Alice's leaf keys come from the phone (0001).
- **HD+F** = HD plus the DWDC openmls fork's flag `allow_own_message_decryption` (bbeaf6ec, `../m2-d1-reading.md` 5.2).

## 1. One device

```mermaid
sequenceDiagram
    participant Bob
    participant Relay
    participant D1
    participant Phone
    Bob->>Relay: fetch Alice's key package
    Relay-->>Bob: KP0 (init key I0)
    Bob->>Relay: commit Add(Alice), kind 445 in the group
    Bob->>Relay: Welcome encrypted to I0, gift-wrapped to alice_npub (kind 1059, p = alice)
    Relay-->>D1: gift wrap
    D1->>Phone: nip44_decrypt x2 (gift wrap, then seal)
    Phone-->>D1: Welcome bytes, e-tag = KP0's event id
    D1->>Phone: mls_hpke_decap(I0, kem_output)
    Phone-->>D1: DH result
    D1->>D1: joiner secret, epoch N secrets, tree, leaf index of Alice
    Note over D1: state: group G, epoch N, all ratchets at generation 0
```

## 2. Two devices

```mermaid
sequenceDiagram
    participant Bob
    participant Relay
    participant D1
    participant D2
    participant Phone
    Bob->>Relay: Welcome, gift-wrapped to alice_npub
    Relay-->>D1: gift wrap
    Relay-->>D2: the same gift wrap (both read Alice's inbox)
    D1->>Phone: nip44_decrypt, mls_hpke_decap(I0)
    D2->>Phone: nip44_decrypt, mls_hpke_decap(I0)
    alt HD
        Note over D1,D2: ✅ both get the same joiner secret, so the same epoch N, tree, leaf index
    else M1
        Note over D2: ❌ I0's private key is random on D1. Only D1 joins
    end
```

### What D2 rebuilds

| Value | M1 | HD | How |
|---|---|---|---|
| The invite itself | ✅ | ✅ | gift wrap to alice_npub, the phone unwraps it for either device |
| Joiner secret → epoch N secrets | ❌ | ✅ | `mls_hpke_decap` on the phone, same init key |
| Tree, Alice's leaf index | ❌ | ✅ | in the Welcome |
| Private key of Alice's **leaf** (needed in 0008) | ❌ | ⚠️ | RD covers the init key, but not clearly the leaf encryption key inside the key package [open] |

**This is the first scenario where one seat clearly works** (in HD): the same signal, read twice, gives the same state.
It is not a copy of D1's state: both devices compute it from Bob's message.

## 3. Order

- Both devices start at the same point: epoch N, every sender at generation 0. Nothing to order yet.
- [open] OpenMLS looks for the matching key package **in local storage** (`mdk-key-flow.md` section 5). D2 never made
  KP0, so it must first rebuild KP0's record from the relay (RD: "client passes pubkey from relay"). The e-tag in the
  rumor says which key package was used.
- Key packages are single-use. If D1 deletes KP0 after joining, D2 must still be able to use it. In HD nothing private is
  deleted (the phone keeps the key), so this is only local bookkeeping.

## 4. Result

| M1 | HD |
|---|---|
| ❌ only the device that made the key package joins | ✅ both join, same state, independently |

## 5. Test cases

1. D1 and D2 both online, Bob invites: both reach the same epoch, same exporter secret (compare hashes).
2. D2 offline during the invite, comes online a day later: still joins (the gift wrap stays on the inbox relay).
3. Bob uses KP1 (published by D2) instead of KP0: D1 still joins.
