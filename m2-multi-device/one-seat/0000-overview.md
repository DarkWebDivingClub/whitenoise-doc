# One seat, two devices: overview

Can device 2 rebuild Alice's MLS state just by reading device 1's signals, and the other way round? And how do both
devices end up with the same messages in the same order?

Earlier design work is in `whitenoise-doc`. Most useful:
- `examples/group-creation-example-hdseed.md`: his one-seat (shared mode) design, step by step: login, key packages,
  group creation, Welcome, messages. Keys from the phone, including HPKE init keys (`mls_next_hpke_init_key`,
  `mls_hpke_decap`).
- `protocol/mdk-key-flow.md`: 6 sequence diagrams of the MDK engine (one device each).
- `key-management/keyvault-mls-design.md`: shared mode (:109-132), HPKE index rebuilt from the relay (:296-317),
  sender ratchet problem (:502-520).

None of them has a two-device diagram. That is what these files add.

**New to MLS?** Read [`mls-nostr-basics.md`](mls-nostr-basics.md) first: what each message and key is for, and why.

**Marks:** [code] read in source (paths from `../m2-d1-reading.md`). [RFC] RFC 9420. [analysis] follows from code or
RFC, not tested. [open] not known yet.

## The cast

| Who | What |
|---|---|
| **D1**, **D2** | Alice's two devices. Each runs White Noise (MDK + OpenMLS) and its own km-bunker |
| **Phone** | Alice's KeyMaster. Holds the keys, never gives out a private key |
| **Relay** | Nostr relay(s). Stores and forwards. Doesn't order or check anything |
| **Bob** | Another person, a normal one-device user |

**One seat** = D1 and D2 are **one leaf** in every group: same leaf index, same signature key, same encryption key,
same epoch secrets. Bob sees only one Alice. Logging a device out = cutting it from the phone.

## The rule of the shared seat

Every value in Alice's MLS state comes from one of three places:

| Source | Shared by D1 and D2? |
|---|---|
| **The phone** (signature key, HPKE keys the phone derives) | ✅ yes, same phone |
| **The relay** (everything anyone published) | ✅ yes, if both read the same events |
| **Local randomness** on one device | ❌ no, the other device can never guess it |

So **one seat works for a step only if that step uses no local randomness**, or if the random value reaches the other
device through the relay or the phone. Each scenario below checks this.

Today (M1) only the **signature key** is on the phone. Init keys, leaf encryption keys, group ids, epoch-0 secrets and
path secrets are random and local. [code, `../m2-d1-reading.md` 5.3]

The HD-seed design moves the **init keys and Alice's leaf keys** to the phone too. Still random and local in that design:
group id, epoch-0 secrets, path secrets in commits, and the throwaway keys of kind-445 events (those don't matter).


## Where Alice's MLS state lives (per group)

| Part | Created by | Changes when |
|---|---|---|
| Signature key S | phone, `get_mls_pubkey` | never (per identity) |
| Key package: init key, leaf encryption key | locally, random (M1) | each new key package |
| Leaf index in the tree | the group | Alice is added / removed |
| Epoch number + epoch secrets | the commit that starts the epoch | every commit |
| Secret tree, Alice's sender ratchet (generation) | the epoch secrets | every message Alice sends |
| Other members' ratchets | the epoch secrets | every message received; a used key is deleted |

## Scenarios

| # | File | Headline | Result |
|---|---|---|---|
| 0001 | `0001-alice-logs-in.md` | Alice logs in on D1, then on D2 | today ⚠️, the HD-seed design ✅ |
| 0002 | `0002-alice-creates-a-group.md` | Alice creates a group with Bob | ❌ in both: D2 never hears of the group |
| 0003 | `0003-bob-invites-alice.md` | Bob invites Alice | M1 ❌, HD ✅ both join from the same Welcome |
| 0004 | `0004-alice-sends-from-d1.md` | Alice sends a message from D1 | HD+F ✅ in order, ⚠️ a gap loses a message on D2 |
| 0005 | `0005-bob-sends-both-receive.md` | Bob sends, both devices receive | ✅ all; needs the ordering rule |
| 0006 | `0006-d2-sends.md` | D2 sends (the reverse) | HD+F ✅ if caught up, ❌ message lost if not |
| 0007 | `0007-alice-commits.md` | Alice commits from D1 (new epoch from her own seat) | ❌ all: D2 stuck. **Key question** |
| 0008 | `0008-bob-commits.md` | Bob commits | HD ✅ if both were in sync |
| 0009 | `0009-both-devices-send-at-once.md` | D1 and D2 send at the same time | ❌ all: members end with different histories |
| 0010 | `0010-d2-offline-comes-back.md` | D2 was offline and comes back | sum of the others; best end-to-end test |

**Variants:** M1 = today's code. HD = the HD-seed design (keys from the phone). HD+F = HD + bbeaf6ec
(`allow_own_message_decryption`).

## Summary

**The one-seat model holds for everything that comes from someone else** (invites, Bob's messages, Bob's commits):
the same signal read twice gives the same state. It also holds for the seat's own messages, with HD+F, if they arrive
without gaps.

**It breaks in three places**, all where the seat itself makes fresh randomness or both devices use one counter:

| Problem | Scenarios | Most promising fix (analysis, untested) |
|---|---|---|
| Group created on one device | 0002 | Welcome to the own seat, or group secrets from the phone |
| Own commits | 0007 | Path secret derived on the phone from (group, epoch), so D2 computes the same path |
| Both devices send at once | 0006, 0009 | Split generations (D1 even, D2 odd), plus fetch-before-send |

**Ordering rule** (0005, 0010): epoch first, commit at the end of its epoch, then inner `created_at`, then event id.
Same sender: generation wins. Same input set + same rule = same order on both devices, with no talk between them.

## Open design questions

1. Own commits (0007): is a phone-derived path secret acceptable?
2. Group creation (0002): Welcome to own seat, or derive the group from the phone?
3. Both devices sending (0009): even/odd generations, or a lock / one active device?
