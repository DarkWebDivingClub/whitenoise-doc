# MLS and Nostr basics for the one-seat scenarios

What a reader needs to know to follow the scenarios `0001`-`0010`. Each term says **what it is** and **why it exists**.
Each scenario's part 1 links back here.

Sources: [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420) (MLS), Nostr NIPs ([NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md)
events, [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md) encryption,
[NIP-59](https://github.com/nostr-protocol/nips/blob/master/59.md) gift wrap), the Marmot protocol
([marmot-protocol/marmot](https://github.com/marmot-protocol/marmot)), and the MDK engine as described in
[`../../protocol/mdk-key-flow.md`](../../protocol/mdk-key-flow.md) and
[`../../examples/group-creation-example-hdseed.md`](../../examples/group-creation-example-hdseed.md).

`§` numbers below are sections of RFC 9420.

## 1. The two layers

White Noise uses two protocols on top of each other:

| Layer | Job | Knows about |
|---|---|---|
| **MLS** (Messaging Layer Security) | End-to-end encryption for a group: who is a member, which keys protect which message | members, keys, epochs |
| **Nostr** | Transport: signed events stored and forwarded by relays | events, relays, public keys |

MLS makes the encrypted bytes. Nostr carries them. The relay never sees plaintext and doesn't know who is in a group.

```mermaid
flowchart LR
    T["Alice types Hello"] --> M["MLS: encrypt for the group, sign"]
    M --> O["Outer layer: encrypt again with the group's transport key"]
    O --> N["Nostr event kind 445, signed with a throwaway key"]
    N --> R["Relay"]
```

## 2. Nostr terms

| Term | What it is | Why it exists | Spec |
|---|---|---|---|
| **npub / Nostr key** | A person's public key (secp256k1). Here it comes from KeyMaster | The person's identity on Nostr | NIP-01 |
| **Event** | A signed JSON message with a number called its **kind** | Everything on Nostr is an event | NIP-01 |
| **Relay** | A server that stores events and hands them out on request | No central server. A relay doesn't order, check or understand the content | NIP-01 |
| **Kind 30443** (key package, in the HD-seed example) | A public "how to invite me" note | So others can add you to a group while you're offline | Marmot |
| **Kind 1059** (gift wrap) around **13** (seal) around **444** (Welcome) | An invite, wrapped twice so the relay sees only the receiver | Hides who invited whom | NIP-59, NIP-44, Marmot |
| **Kind 445** (group message) | Every group message and group change. Tag `h` = the group's transport id. Signed with a fresh throwaway key | Members find group traffic by `h`. The throwaway key hides who sent it | Marmot |

## 3. MLS terms

### Group, tree, leaf

| Term | What it is | Why it exists | RFC 9420 |
|---|---|---|---|
| **Group** | A set of members who share secrets | Unit of encryption: one chat = one group | §3, §11 |
| **Leaf** | One member's place in the group. Holds that member's **signature key** and **encryption key** | MLS identifies senders by leaf index | §7.2 |
| **Tree** | All leaves plus parent nodes with their own keys | Lets one member send a new secret to everyone with few encryptions (one per branch, not one per member) | §4, §7 |

**Rule:** every leaf must have its own signature key and encryption key (§7.3, §16.7). That is why "one seat" means two
devices share **one** leaf instead of having two.

### Keys a member holds

| Key | What it is | Why it exists | RFC 9420 |
|---|---|---|---|
| **Signature key** (Ed25519) | Signs everything the member sends | Others can check who sent it. In our setup it stays on the phone (`mls_sign`) | §5.1.2, §6.1 |
| **Init key** (X25519, in a key package) | Used once, to open the invite (Welcome) | Lets someone add you while you're offline | §10, §16.8 |
| **Leaf encryption key** (X25519) | Used to receive new secrets when the group changes | So a member can follow group changes | §7.2, §7.6 |

### Epoch, commit, Welcome

| Term | What it is | Why it exists | RFC 9420 |
|---|---|---|---|
| **Epoch** | A numbered period of the group (0, 1, 2…). Each epoch has its own secrets | When members join or leave, old and new keys are separated | §3.1, §8 |
| **Commit** | A message that ends one epoch and starts the next. Carries the changes (proposals): add, remove, update | The only way the group changes. All members apply the same commit, so they all reach the same next epoch | §12.1, §12.4 |
| **UpdatePath** (inside a commit) | New random secrets from the committer, each encrypted to one branch of the tree | Fresh secrets after every change, so a removed member can't follow. **The committer's own leaf gets nothing**: it already knows them | §7.4-§7.6, §12.4.2 |
| **Welcome** | The invite for a new member: the group's current secrets, encrypted to the new member's init key | A new member can't read old commits. The Welcome gives them the current state in one go | §12.4.3.1 |
| **Competing commits** | Two members commit on the same epoch | Only one can win. MLS leaves the rule to the application ("MUST have an established way to resolve conflicting Commit messages") | §14 |

### Inside one epoch: sending messages

| Term | What it is | Why it exists | RFC 9420 |
|---|---|---|---|
| **Epoch secrets** | Derived from the commit (or the Welcome) | Every member computes the same values without sending them | §8 |
| **Exporter secret → group transport key** | A key derived from the epoch | Encrypts the outer layer of kind-445 events (Marmot) | §8.5 |
| **Secret tree** | A tree of keys derived from the epoch secret, one branch per leaf | Each member gets its own sending keys | §9 |
| **Sender ratchet** | Each leaf's chain of message keys: key 0, key 1, key 2… | Each message gets a new key | §9.1 |
| **Generation** | The number of a message in its sender's chain | Tells receivers which key to use. Also gives the order of that sender's messages | §6.3.2, §9.1 |
| **Reuse guard** | 4 random bytes mixed into the nonce of each message | Avoids reusing a nonce if a member's state is lost or corrupted | §6.3.1, §6.3.2 |
| **Delete after use** | A member deletes a message key once used | Forward secrecy: stolen devices can't read old messages. A second message with the same generation can't be opened | §9.2 |
| **Out of order** | Receivers may keep unused keys for a while, within limits the app sets | Messages can arrive in a different order than sent | §15.3 |

```mermaid
flowchart TD
    C["Commit or Welcome"] --> E["Epoch secret (epoch N)"]
    E --> X["Exporter secret: transport key for kind 445"]
    E --> S["Secret tree"]
    S --> A["Alice's chain: gen 0, 1, 2 ..."]
    S --> B["Bob's chain: gen 0, 1, 2 ..."]
```

## 4. What "one seat" changes

Normal MLS: one device = one leaf = one chain of generations.

One seat: D1 and D2 are **the same leaf**. So they share:
- one signature key (fine: it is on the phone),
- one chain of generations (problem if both send at once, see `0009`),
- one place in the tree: a commit by D1 sends nothing to D2, because MLS thinks the committer already knows its own
  secrets (see `0007`).

Each scenario checks the same question: **can D2 compute the same state as D1, only from what the phone and the relay
give it?** See the rule in [`0000-overview.md`](0000-overview.md).
