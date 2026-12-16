# 0010 D2 was offline and comes back

**Headline:** D2 was closed for two days. Meanwhile D1 and Bob chatted and made changes. D2 opens.


## 1. One device

```mermaid
sequenceDiagram
    participant D1
    participant Relay
    Note over D1: offline from epoch N, Bob's generation h
    D1->>Relay: fetch: gift wraps to alice since last seen, kind 445 for each known group since last seen
    Relay-->>D1: events, in the relay's order (usually newest first)
    D1->>D1: sort: by epoch, commits at the end of each epoch, then the rule from 0005
    D1->>D1: process one by one
    Note over D1: same state as if it had been online
```

## 2. Two devices

```mermaid
sequenceDiagram
    participant D1
    participant D2
    participant Relay
    Note over D1: while D2 was away: Bob's messages, D1's messages, Bob's commit, D1's commit, a new group by D1
    D2->>Relay: fetch since last seen
    Relay-->>D2: everything
    D2->>D2: Bob's messages ✅ (0005)
    D2->>D2: D1's messages: ✅ HD+F, if no gaps (0004)
    D2->>D2: Bob's commit ✅ (0008)
    D2->>D2: D1's commit ❌ (0007), D2 stuck from here in that group
    Note over D2: D1's new group: never seen (0002)
    Note over D2: new invites to Alice ✅ (0003)
```

### What D2 rebuilds

| What happened while away | Result | See |
|---|---|---|
| Bob invited Alice | ✅ in HD | 0003 |
| Bob's messages | ✅ | 0005 |
| D1's messages | ✅ in HD+F, ⚠️ gaps lose messages | 0004 |
| Bob's commits | ✅ in HD | 0008 |
| D1's commits | ❌ stuck | 0007 |
| D1 created a group | ❌ never seen | 0002 |
| The relay deleted old events | ❌ D2 can never catch up in that group | — |

## 3. Order

Catching up is where the ordering rule matters most, because the relay gives everything at once:

1. Group by **epoch**. Work out the epochs from the commits (each commit says which epoch it ends).
2. Inside an epoch: application messages, then the commit that ends it (the winning one, rule in 0007).
3. Then the next epoch.
4. For the **own seat's messages**: in generation order, so no gap is created by the processing order itself
   (bbeaf6ec throws away skipped keys).
5. **Don't send** in a group until it is caught up (0006).

[open] How MDK orders a big catch-up today: by `created_at`, arrival, or epoch?

## 4. Result

The result is the sum of the others: ✅ for everything Bob does, ❌ for anything D1 committed or created. So 0010 adds
nothing new, but it is the **best test**: one script that replays everything.

## 5. Test cases

1. D2 offline, D1 sends 20 messages, D2 back: all 20, same order as on D1.
2. D2 offline, Bob commits twice and sends in each epoch, D2 back: all messages, right epochs.
3. D2 offline, D1 commits once: D2 stuck (shows 0007).
4. D2 offline longer than the relay keeps events: D2 stuck (shows the relay limit).
