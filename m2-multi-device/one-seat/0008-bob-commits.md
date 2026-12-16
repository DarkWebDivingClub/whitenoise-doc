# 0008 Bob changes the group (new epoch from outside)

**Headline:** Bob adds Carol, or refreshes his key. Epoch N → N+1. Alice is on D1 and D2.

## 1. One device

```mermaid
sequenceDiagram
    participant Bob
    participant Relay
    participant D1
    Bob->>Relay: commit with UpdatePath
    Note over Bob: one path secret is encrypted to a key on Alice's side of the tree
    Relay-->>D1: commit
    D1->>D1: decrypt that path secret with the key it holds (leaf key or a parent node key)
    D1->>D1: derive the rest, epoch N+1
    Note over D1: new ratchets, all generations back to 0
```

## 2. Two devices

```mermaid
sequenceDiagram
    participant Bob
    participant Relay
    participant D1
    participant D2
    participant Phone
    Bob->>Relay: commit N to N+1
    Relay-->>D1: commit
    Relay-->>D2: commit
    alt path secret encrypted to Alice's leaf key
        D1->>Phone: decrypt with Alice's leaf key (HD)
        D2->>Phone: same
    else encrypted to a parent node key
        Note over D1,D2: both have that node key, from earlier commits, if both were in sync
    end
    Note over D1,D2: ✅ both compute the same epoch N+1
```

### What D2 rebuilds

| Value | M1 | HD |
|---|---|---|
| Path secret for Alice's side | ⚠️ only if it holds the right private key | ✅ if the leaf key is on the phone, or the parent keys are in sync |
| Epoch N+1 secrets | same as above | ✅ |

This is like 0005: **a commit from someone else is just a message both devices read.** It works as long as both
devices were in the same state at epoch N, which depends on 0003 and 0007.

[open] In M1, Alice's leaf key in the tree is the one from the key package (0003) or from her last own commit (0007).
Both are random on one device, so in M1 this fails too.

## 3. Order

- **The commit splits the stream.** All of epoch N's messages are read with epoch N keys, all later ones with N+1. If D2
  gets Bob's commit first and an epoch-N message later, it needs the old epoch's keys (`max_past_epochs`).
- **Competing commits:** if Bob and Carol both commit on N, both devices must choose the same winner (rule in 0007).
  Otherwise D1 and D2 end up in different epochs N+1 and split for good.

## 4. Result

| M1 | HD |
|---|---|
| ⚠️ fails if Alice's key is random on one device | ✅ if both devices were in sync at epoch N |

## 5. Test cases

1. Bob commits: D1 and D2 reach N+1 with the same exporter secret.
2. Bob and Carol commit on N within a second: D1 and D2 pick the same winner.
3. Bob sends a message in epoch N, then commits, relay delivers the commit first: message still readable on both.
