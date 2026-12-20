# One seat, two devices: overview

Can device 2 rebuild Alice's MLS state just by reading device 1's signals, and the other way round? And how do both
devices end up with the same messages in the same order?

**One seat** = both devices are **one leaf** in every group: same leaf index, same signature key, same encryption
key, same epoch secrets. Other members see one Alice. Logging a device out means cutting its link to KeyMaster.

**New to MLS?** Read [`mls-nostr-basics.md`](mls-nostr-basics.md) first: what each message and key is for, and why.

Earlier design work in this repository:
- [`examples/group-creation-example-hdseed.md`](../../examples/group-creation-example-hdseed.md): the HD-seed design
  (shared mode) step by step: login, key packages, group creation, Welcome, messages. Keys come from KeyMaster,
  including HPKE init keys (`mls_next_hpke_init_key`, `mls_hpke_decap`).
- [`protocol/mdk-key-flow.md`](../../protocol/mdk-key-flow.md): sequence diagrams of the MDK engine, one device each.
- [`key-management/keyvault-mls-design.md`](../../key-management/keyvault-mls-design.md): shared mode (:109-132), HPKE
  index rebuilt from the relay (:296-317), sender chain coordination (:502-520).
- [`key-management/key-management-overview.md`](../../key-management/key-management-overview.md): the RS methods
  (:225-272), including `mls_hpke_dh` for commits and an `enc` index for leaf keys.

None of them has a two-device diagram. That is what these files add.

**Marks:** [code] read in source. [RFC] RFC 9420. [analysis] follows from code or RFC, not tested. [open] not known yet.

## Who is who

| Short | What |
|---|---|
| **RS1, RS2** | **Remote signer** on device 1 and 2: km-bunker, a NIP-46 remote signer. Holds no user keys: it forwards every request to KeyMaster on Alice's phone. Both reach the **same** KeyMaster |
| **MC1, MC2** | **Marmot client** on device 1 and 2: White Noise (MDK + OpenMLS). Builds and holds Alice's MLS state |
| **Relay** | Nostr relay(s). Stores and forwards; doesn't order or check anything |
| **Bob, Carol, Eve** | other members, each a normal one-device user |

Every arrow in the diagrams is one of three kinds: **NIP-46** (MC → RS), **Nostr** (MC → Relay), **MLS** (local work in
the MC). Columns go from the most protected side on the left to the internet on the right: `RS1 | MC1 | RS2 | MC2 |
Relay`, then other members.

Every file follows the same outline ([`template.md`](template.md)): what it is, who is who, one device (diagram,
messages, values from the RS), the second device (diagram, message, how the values are restored), and today's code.

## The rule of the shared seat

Every value in Alice's MLS state comes from one of three places:

| Source | Shared by both devices? |
|---|---|
| **The RS** (KeyMaster: signature key, HPKE keys it derives) | ✅ yes, the same KeyMaster |
| **The relay** (everything anyone published) | ✅ yes, if both read the same events |
| **Local randomness** in one MC | ❌ no, the other device can never guess it |

So **one seat works for a step only if that step uses no local randomness**, or if the random value reaches the
other device through the relay or the RS. Each scenario checks this.

Today (M1) only the **signature key** comes from the RS. Init keys, leaf encryption keys, group ids, epoch-0 secrets
and path secrets are random and local.

The HD-seed design moves the **init keys** (and, in the RS method list, the leaf encryption keys) to KeyMaster. Still
random and local in that design: group id, epoch-0 secrets, path secrets in commits, and the throwaway keys of
kind-445 and gift-wrap events (those don't matter).

## Where Alice's MLS state lives (per group)

| Part | Created by | Changes when |
|---|---|---|
| Signature key S | RS, `get_mls_pubkey` | never (per identity) |
| Init key, leaf encryption key | random in the MC today; RS in the HD-seed design | each new key package, each own commit |
| Leaf index in the tree | the group | Alice is added or removed |
| Epoch number and epoch secrets | the commit that starts the epoch | every commit |
| Alice's sender chain (generation) | the epoch secrets | every message Alice sends, from either device |
| Other members' chains | the epoch secrets | every message received; a used key is deleted |

## Scenarios

| # | File | What | Result |
|---|---|---|---|
| 0001 | [`0001-alice-logs-in.md`](0001-alice-logs-in.md) | Alice publishes a key package, on device 1 then device 2 | today ⚠️ two seats, HD-seed ✅ |
| 0002 | [`0002-alice-creates-a-group.md`](0002-alice-creates-a-group.md) | Alice creates a group with Bob | ❌ in both: MDK publishes only Bob's Welcome, nothing device 2 can read |
| 0003 | [`0003-bob-invites-alice.md`](0003-bob-invites-alice.md) | Bob invites Alice | today ❌, HD-seed ✅ both join from the same Welcome |
| 0004 | [`0004-alice-sends-from-d1.md`](0004-alice-sends-from-d1.md) | Alice sends from device 1 | today ❌ dropped as own echo; with own-message decryption ✅, ⚠️ a gap loses a message on device 2 |
| 0005 | [`0005-bob-sends-both-receive.md`](0005-bob-sends-both-receive.md) | Bob sends, both devices receive | ✅ all; MDK's sort gives the same order |
| 0006 | [`0006-d2-sends.md`](0006-d2-sends.md) | Alice answers from device 2 | ✅ with own-message decryption if caught up; ❌ lost for others if not |
| 0007 | [`0007-alice-commits.md`](0007-alice-commits.md) | Alice commits from device 1 | ❌ device 2 stuck. **Key question.** Proposed fix: [`0007-fix-self-path-secret.md`](0007-fix-self-path-secret.md) |
| 0008 | [`0008-bob-commits.md`](0008-bob-commits.md) | Bob commits | HD-seed ✅ if the leaf key is RS-held and both were in sync |
| 0009 | [`0009-both-devices-send-at-once.md`](0009-both-devices-send-at-once.md) | Both devices send at the same time | ❌ all: members end with different histories |
| 0010 | [`0010-d2-offline-comes-back.md`](0010-d2-offline-comes-back.md) | Device 2 was offline and comes back | the sum of the others; the best end-to-end test |

**Variants used in the files:** today's code (M1); the HD-seed design (keys from KeyMaster); the HD-seed design plus
**own-message decryption** (the `allow_own_message_decryption` flag in the DWDC OpenMLS fork, bbeaf6ec, not used by
White Noise yet).

## Summary

**The one-seat model holds for everything that comes from someone else** (invites, Bob's messages, Bob's commits):
the same signal read twice gives the same state, with no RS request at all for messages. It also holds for the
seat's own messages, with own-message decryption, if they arrive without gaps.

**It breaks in three places**, all where the seat itself makes fresh randomness or both devices write one counter:

| Problem | Scenarios | Most promising fix (analysis, untested) |
|---|---|---|
| Own commits | 0007 | ps0 derived on KeyMaster, so device 2 computes the same path ([0007-fix](0007-fix-self-path-secret.md)); alternative: random ps0 stored on KeyMaster ([0007-fix-option-d](0007-fix-option-d.md)); fallback: ps0 in `authenticated_data`; commits without a path for invites |
| Group created on one device | 0002 | A Welcome to the own seat, or group secrets from KeyMaster |
| Both devices send at once | 0006, 0009 | Split generations (device 1 even, device 2 odd), plus fetch-before-send |

**Ordering** (0005, 0010): MDK already sorts the chat by the sender's `created_at`, then message id, so devices with
the same messages show the same order. Commits are processed epoch by epoch; competing commits are settled by MDK's
branch selection (0008 section 6).

**Visibility:** two devices in one seat must not be detectable by other members. Regular generation gaps (0009) and
two commits from one leaf on the same epoch (0007) would show it.

## Open design questions

1. Own commits (0007): the self-sent path secret, path-less invites, or another fix?
2. Group creation (0002): a Welcome to the own seat, or group secrets from KeyMaster?
3. Both devices sending (0009): even/odd generations, or one active device?
4. Leaf encryption key (0001, 0008): from the RS `enc` index, and through which method?
5. Key package records (0003): how does MDK store a key package another device of the seat published?
