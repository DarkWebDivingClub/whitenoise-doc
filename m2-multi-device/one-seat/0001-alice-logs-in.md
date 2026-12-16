# 0001 Alice logs in

**Headline:** Alice logs in to White Noise with her KeyMaster, first on D1, later on D2.

The HD-seed design for this step: `whitenoise-doc/examples/group-creation-example-hdseed.md` steps 2-4 (RD below), and
`key-management/keyvault-mls-design.md:109-132`, :296-317 (KMD).

## 1. One device

### 1a. Today (M1)

```mermaid
sequenceDiagram
    participant D1
    participant Phone
    participant Relay
    D1->>Phone: get_mls_pubkey(alice)
    Phone-->>D1: signature key S (public)
    D1->>Phone: sign_account_identity_proof(S)
    Phone-->>D1: proof "S belongs to alice"
    D1->>D1: make init key I0 (random, private part stays on D1)
    D1->>Phone: mls_sign(key package {S, I0, proof})
    Phone-->>D1: signature
    D1->>Relay: publish key package KP0 (kind 30443)
    Note over D1: state: S, private I0. No groups yet
```

### 1b. The HD-seed design (RD steps 3-4)

```mermaid
sequenceDiagram
    participant D1
    participant Phone
    participant Relay
    D1->>Phone: get_mls_pubkey(null = shared mode)
    Phone-->>D1: S (path .../SIGN'/0|0')
    D1->>Relay: read Alice's own key packages (kind 30443)
    Relay-->>D1: none (new account)
    D1->>Phone: mls_next_hpke_init_key(null)
    Phone-->>D1: I0 public (path .../HPKE'/0|0')
    D1->>Phone: mls_sign(key package {S, I0, proof})
    D1->>Relay: publish KP0
    Note over D1: state: S and I0, public only. Private keys stay on the phone
```

**MLS state after login:** no group, no epoch. In 1a D1 holds the private I0. In 1b D1 holds nothing private: opening a
Welcome sent to I0 is done by the phone (`mls_hpke_decap`, RD step 11d). [doc]

## 2. Two devices

```mermaid
sequenceDiagram
    participant D1
    participant D2
    participant Phone
    participant Relay
    Note over D1: logged in, KP0 on the relay
    D2->>Phone: get_mls_pubkey(null)
    Phone-->>D2: the same S
    D2->>Relay: read Alice's own key packages
    Relay-->>D2: KP0 (public S, I0)
    alt Today (M1)
        Note over D2: ❌ private I0 is on D1 only
        D2->>D2: make I0' (random)
        D2->>Relay: publish KP0' (second package, same S)
    else HD-seed design
        Note over D2: I0 is index 0 on the phone, so D2 can use it too
        D2->>Phone: mls_next_hpke_init_key(I0)
        Phone-->>D2: I1 (next index)
        D2->>Relay: publish KP1 (no collision with D1)
    end
```

### What D2 can rebuild from signals

| Value | Today | HD-seed design | How |
|---|---|---|---|
| Signature key S | ✅ | ✅ | phone, same key (our phone test) |
| Identity proof | ✅ | ✅ | deterministic, KMD:419-423 |
| Private part of I0 | ❌ random on D1 | ✅ | phone derives it; D2 finds the index by reading KP0 from the relay (KMD:296-317) |
| Next key package index | n/a | ✅ | "the relay is the shared coordination point, no device-to-device sync channel" (KMD:316-317) |

So **the HD-seed design already solves login**: D2 reads D1's
signal (the published key package) and rebuilds the state (the HPKE index).

## 3. Order

Only one thing to order: the HPKE index. Both devices take "highest published index + 1".

⚠️ If D1 and D2 publish at the same moment, both can pick the same next index. Result: two key packages with the same
init key. That is harmless for decryption (same private key on the phone) but MLS says a key package should be used once.
[analysis] Not a real problem for login; worth one test case.

## 4. Result

| | |
|---|---|
| Today (M1) | ⚠️ same S, but each device has its own random init key: two seats before any group exists |
| HD-seed design | ✅ D2 rebuilds everything from the phone + the relay |

## 5. What is missing for the HD-seed design

- **Phone:** `mls_next_hpke_init_key` and `mls_hpke_decap` (RD's names). The phone has HPKE methods (NSH:276-291,
  :337-378); [open] whether they are these two, under other names.
- **MDK:** a CryptoProvider that keeps only the public init key and calls the phone for decapsulation (RD step 4a,
  `KeyMasterCryptoProvider`, RD step 3c). Not in our M1 build. [open: check if the DWDC fork has it]

## 6. Questions

- [open] NSH:276-291 / :337-378: same functions as RD's `mls_next_hpke_init_key` / `mls_hpke_decap`?
