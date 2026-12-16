# M2.D2: sequence walkthrough, design a and design b (two variants)

14 Dec 2026, read-only. **No recommendation here** (that is M2.D3). Nothing in this file was run: no test, no phone call.

**Designs**
- **a**: device-bound. Each computer has its own MLS key (`device_id` non-null) and its own leaf. Base: upstream MDK's
  multi-device.
- **b1**: shared leaf with the DWDC OpenMLS fork's commit `bbeaf6ec` (flag `allow_own_message_decryption`).
- **b2**: shared leaf with upstream OpenMLS's `virtual-clients-draft` (VC). The computers form a small private MLS group,
  the **emulation group**, and derive the shared leaf's keys from it.

**Marks:** [code] read in source. [doc] read in a document. [RFC] RFC 9420, `ref/rfc9420.txt:line`. [analysis] our
conclusion, not tested. [open] not known.

**Paths:** MDK = `src/whitenoise-linux/vendor/mdk` (14 patches applied); APP = MDK `crates/marmot-app/src`; ENG = MDK
`crates/cgka-engine/src`; OML = `src/openmls/openmls/src` (DWDC fork, bbeaf6ec); UOML =
`ref/openmls-6100df3/openmls/src` (upstream, the rev MDK pins); NSH = the phone's `NostrServiceHandler.java`; KB =
`src/km-bunker/src`; D1 note = [`m2-d1-reading.md`](m2-d1-reading.md).

In the flows, **D1** and **D2** are computer 1 and computer 2. "D1 note" always means the reading note.

## 0. What must exist before any flow works

| | a | b1 | b2 |
|---|---|---|---|
| Phone | must use `device_id`, in the path and in the cache (D1 note 1.3) | nothing for the shared key | nothing for the shared leaf; but **the same change as a** for the emulation group, see 0.1 |
| km-bunker, km-nostr-client | must pass a `device_id` (today: refused, KB `bunker.rs:384`, :405) | nothing | same as a, see 0.1 |
| OpenMLS | upstream as pinned | port bbeaf6ec to 0.9.0 (our M1 check: it doesn't apply) | switch on an unfinished feature that MDK's build has off (section 1) |
| MDK | multi-device exists | nothing exists: no state sharing, no own-leaf handling | nothing exists: no emulation group, no VC calls |

All three run one km-bunker per computer: one process binds one client (KB `bunker.rs:170-177`, :253-255). [code]

### 0.1 b2: where does the signing key of the private group come from?

The emulation group is an ordinary MLS group with **one leaf per computer**, and the RFC requires a different signature key
on each leaf [RFC 2154-2159, 5580-5584]. The code takes the key from the app: every commit and group creation is given a
`signer` (UOML `group/mls_group/builder.rs:725-733`); the feature itself doesn't derive signature keys, that part of the
draft is left for later (`components/vc_derivation_info.rs:43-46`). [code]

| Source of the key | Fits "every signature on the phone"? |
|---|---|
| Phone, one key per computer (`device_id`) | Yes. **This is the same phone change as design a** (D1 note 1.3): `device_id` in the path and in the cache, and the same changes in km-bunker, km-nostr-client and WN |
| Phone, today's null key | Only for **one** computer. The second leaf with the same key is refused |
| Made locally on each computer | No |

So with the every-signature-on-the-phone rule, **b2 needs everything design a needs on the phone**, plus the shared null key for the chats. The open
points about binding a laptop to its id and about the 31-bit collision (D1 note 3.2, 3.3) apply to b2 as well. [analysis]

## 1. Is `virtual-clients-draft` on in upstream's build? No

- It is a separate feature. It switches on `extensions-draft`, **not the other way round**
  (`ref/openmls-6100df3/openmls/Cargo.toml:92-101`, `extensions-draft` at :116-127). [code]
- There is no `default` feature in that list (:45-154). [code]
- MDK enables only `extensions-draft` (MDK `Cargo.toml:54`, :56, :57). Its crates add only `js`
  (`crates/cgka-engine/Cargo.toml:53`) and a storage feature that also means `extensions-draft`
  (`crates/storage-sqlite/Cargo.toml:37`). No Cargo.toml in MDK contains "virtual". [code]

## 2. The three questions that decide most flows

### 2.1 Shared leaf: how does D2 reach the new epoch after D1's commit?

**Why a path is the problem.** With an UpdatePath, the new path secrets are encrypted to the members **under the other
children** of D1's path (the "copath"), and a recipient decrypts with a key from there [RFC 2349-2356, 2430-2435]. D2 sits
on the same leaf as D1, so no ciphertext is meant for it. Upstream's code says it directly: "we cannot decrypt a path we
encrypted to the other members" (UOML `group/mls_group/processing.rs:1108-1112`). Without a path there is nothing to
decrypt: the commit secret is all zeros [RFC 4489-4490], and D2 can compute the epoch from the state it has.

| | Commit **with** UpdatePath | Commit **without** UpdatePath |
|---|---|---|
| **b1** | Refused: `OwnCommit` (OML `group/mls_group/staged_commit.rs:164-169`, :211-216) [code]. Removing the check doesn't help (see above). D2 needs D1's **new group state** through another channel, for each such commit. None exists [analysis] | Also refused: the check comes **before** the code looks at the path [code]. Here removing the check would be enough, if D2 had the same state before [analysis] |
| **b2** | Works if the commit was built with `vc_emulation`: path secret and leaf key come from a shared operation secret, and the leaf carries encrypted derivation info (UOML `group/mls_group/commit_builder.rs:560-568`). D2 derives the same secrets (`processing.rs:692-803`) [code]. Fails if D2 lacks the emulation epoch: `MissingDerivationEpochState` (:717-724) | Works: goes to normal staging (`processing.rs:1108-1117`; `load_vc_commit_material` returns `None` without a path, :708-710) [code] |
| **a** | Normal: D2 is another member and has its own key in the tree [RFC] | Normal |

**When does RFC 9420 allow no path?** Only if the commit has at least one proposal and none needs a path; `add`, `psk` and
`reinit` don't. `update`, `remove`, `external_init`, `group_context_extensions` and empty commits do [RFC 4196-4238].

**Which MDK commits carry a path?** [code]

| MDK commit | Path? | Where |
|---|---|---|
| invite members | yes, forced | ENG `message_processor/send.rs:485-488` |
| self-update | yes, forced | ENG `self_update.rs:160-163` |
| remove members or devices | yes, required for `Remove` | UOML `messages/proposals.rs:193-202` |
| add own devices; group data, admins (`AppDataUpdate`) | **no**, unless this leaf needs a new device tag | `AppDataUpdate` and `Add` aren't in the required list (:193-202); ENG `own_account_devices.rs:1042-1048`, `update_group_data.rs:721-728`; tag case ENG `leaf_advertisement.rs:142-156` |

So invites, removals and key refreshes are exactly the commits that stop b1. [analysis]

### 2.2 Shared leaf: when one computer sends without having seen the other's latest messages

**When it happens.** Not only when both send at once. It happens **every time a computer sends before it has processed the
other's latest messages** in that epoch: it was offline or asleep, the relay was slow, or the app sends before it finished
syncing. Each computer takes the next generation from **its own** copy of the sender ratchet (OML
`tree/secret_tree.rs:375-393`; b2: UOML `tree/dual_use_ratchet.rs:150-165`) [code]. A copy that is behind hands out a
generation the other computer has already used. The RFC expects the sender to choose "an **unused** generation"
[RFC 1773-1776]; a computer that is behind can't know which ones are unused. [analysis]

**Example [analysis].** Both are at generation 10. D2 sleeps. D1 sends 5 messages (10-14). D2 wakes up and sends 3 before
it has synced: generations 10, 11, 12 again.
- A member who already read D1's messages rejects **all three** of D2's.
- A member who gets D2's first rejects D1's 10-12 instead. So members can end up with **different** histories.
- D2 can't read D1's 10-12 either: in b1 its own ratchet is already past them (OML `tree/secret_tree.rs:349-351`).
- Neither sender gets an error. D2's messages look sent.

If D2 processes D1's messages first, its ratchet moves on and there is no clash (OML `tree/secret_tree.rs:358-364`) [code].

**What the receiver does with a second message on a used generation.** The RFC says a member MUST delete a key as soon as
it has decrypted with it [RFC 3402-3403, 3408-3412, 3420-3422]. In the code (any member, normal decryption ratchet):

| Case | Result | Upstream 0.9.0 (UOML) | Fork (OML) |
|---|---|---|---|
| generation used, at most 100 behind (MDK's setting, ENG `wire_format.rs:53`) | `SecretReuseError` | `tree/sender_ratchet.rs:323-331`; key removed at :365-375 | `tree/sender_ratchet.rs:286-295` |
| more than 100 behind | `TooDistantInThePast` | :291-297 | :244-250 |

Either way the message is lost for that member; sending the same bytes again doesn't help. [analysis]

**What `reuse_guard` does, from the RFC.**
- The sender MUST make a fresh random 4-byte value and XOR it into the first 4 bytes of the nonce; it travels with the
  message so the receiver can undo it [RFC 1786-1792].
- Its purpose: a client whose saved state "is lost or corrupted" might reuse a generation, "causing reuse of a key/nonce
  pair" [RFC 1780-1784]; the field's description says the same [RFC 1843-1845].
- So with a clash the **key** is the same, but the final **nonce** almost never is: two random guards are equal with chance
  1 in 2^32, per clashing pair. [analysis]
- It protects the encryption. **It does nothing for delivery**: the receiver picks the key by generation, and that key is
  gone.

The RFC describes this for lost state, so as a rare accident. In b1 it would be normal use: each message sent while behind
is one more draw. [analysis]

**b2 (`virtual-clients-draft`): two separate protections.**

| | What it does | Needs the server check? |
|---|---|---|
| Guards | Each computer may only use values `x` with `x mod N == its own emulation leaf`; then `x` goes through a permutation whose key depends on the message nonce (UOML `ciphersuite/reuse_guard.rs:57-104`, `components/vc_derivation_info.rs:263-291`) [code]. Different leaves give different `x`, and a permutation keeps them different | **No.** "Never equal between two computers" holds by arithmetic, on the client side only [analysis] |
| Lost message | Each message gets a `GenerationId` a "strongly-consistent DS" can compare (`components/vc_derivation_info.rs:379-387`). The loser must send again and must not confirm (`group/mls_group/application.rs:255-258`) [code] | **Yes.** Without it the same loss as in b1 |

When the guard guarantee holds [analysis from the code]:
- Both computers must use the same emulation epoch and size for that chat epoch. They do: the binding is stored per chat
  epoch and comes from the commit that made the epoch (`group/mls_group/processing.rs:538-582`,
  `staged_commit.rs:374-382`). A computer that is behind by a whole chat epoch has other keys, so there is no clash.
- It covers two **different** computers. One computer that reuses its own generation (old backup restored, or a copied data
  folder with the same emulation leaf) is back to chance, N in 2^32.
- The chat must be bound to an emulation epoch. Otherwise the guard is plain random (`framing/private_message.rs:261-263`).

**Nostr.** Relays don't do such a check; upstream says coordination "normally expects stronger delivery-service
serialization than Nostr provides" (MDK `docs/explorations-of-multi-device.md:372-373`) [doc]. So on Nostr, b2 keeps the
encryption safe but still loses messages. One difference: in b2 D2 **can** still read D1's clashing message, because the
key is kept until the own message is confirmed (`application.rs:255-258`) [code].

All of this is about **application messages**. MDK sends commits as signed public messages (ENG `wire_format.rs:37`), so
commits use no ratchet generation. [code]

### 2.3 Design a: does upstream's pairing assume a local private key?

**No such assumption found.** [code, not tested]

| Step | Key used | Source |
|---|---|---|
| Pairing message out | account key, through the signer interface (`MarmotNostrSigner`) | `crates/transport-nostr-adapter/src/pairing.rs:77-91`; called with `transport_signer`, APP `client/device_pairing/live.rs:2146` |
| Pairing message in | same interface | `pairing.rs:117-138` |
| Code on both screens | fresh X25519 keys per attempt, made locally | `crates/marmot-pairing/src/lib.rs:9-18` |
| Device's identity in the link | its MLS **public** key | `live.rs:1173` |
| Device tag | the MLS signer, also for remote keys; signs raw bytes like `mls_sign` | ENG `device_tag.rs:12-17`, :53-57, :86-87 |
| History key | local HPKE key, per device, not derived from the account | ENG `history_key.rs:4-10` |

For a NIP-46 account, `transport_signer` is the open account's signer (APP `lib.rs:2488`), so these calls go to km-bunker:
`nip44_encrypt` + `sign_event` kind 13 to send, `nip44_decrypt` to read. Both are in the grants (APP `nip46.rs:37-53`), and
km-bunker has no kind filter (KB `bunker.rs:264-269`). [code]

What could still break [analysis]:
- **Time.** The request and the session each last 10 minutes (`crates/marmot-pairing/src/session.rs:9-12`), the Welcome
  wait too (APP `client/device_group.rs:97`). Each message costs several phone calls on **both** computers.
- **No test.** I found no upstream test that links an external-signer account. Marked [open].
- **The duplicate key.** With today's phone both computers have the same MLS key, so linking fails later: the roster
  refuses two devices with one key (D1 note 4.3).

## 3. The flows

### 3.1 Login of device 2

| | What happens | Where it breaks |
|---|---|---|
| **a** | New data folder, new `device_id`, `get_mls_pubkey(device_id)`, marker written, key package published in its own slot. Then linking: compare the emoji code; one admin commit in the device group adds D2 (ENG `link_device.rs:1-8`) | M1 hard-codes `None` (APP `runtime/mod.rs:9405`). Phone ignores the id. Login alone doesn't give D2 the old chats: plain sign-in "does not restore existing chats/messages" (MDK `current-state.md:193-194` [doc]) |
| **b1** | Works today in the narrow sense: D2 logs in with the null key and gets `49477f9d…` | D2 has the key but **no groups**. It needs D1's MLS state for every group (OpenMLS storage, epoch secrets, ratchets). No code does this; the KeyVault design docs say it must be stored and backed up but not how it is shared (D1 note 5.1) |
| **b2** | D2 gets its own leaf in the emulation group, then can derive the shared leaf's keys | MDK has none of this. D2's emulation leaf needs a signature key of its own (section 0). Joining old groups: see 3.5 |

### 3.2 Key packages

| | What happens | Where it breaks |
|---|---|---|
| **a** | Each computer has its own slot and key package. An inviter picks **every** fresh slot with a different signature key (MDK `crates/nostr-directory/src/published_records.rs:625-637`). Linked computers also exchange private, single-use ones (ENG `private_key_packages.rs:1-19`) | Each new key package needs phone signatures. See the old ones below |
| **b1** | D1 and D2 each publish one, with the same signature key. Only **one** is picked: last-resort ones rank after the others, then the newest wins (`published_records.rs:616-631`) | The private part (init key) is local to the computer that made it (D1 note 5.3). If D2's is picked, only D2 can open the Welcome; D1 never joins |
| **b2** | `build_vc_batch` makes key packages that a sibling can reproduce (UOML `key_packages/mod.rs:811-827`); both can open the Welcome, once the sibling has processed the upload (`group/mls_group/creation.rs:1319-1328`) | Order matters: the upload must reach the siblings **before** someone uses the key package (MDK `docs/explorations-of-multi-device.md:374` [doc]) |

**The published null-device key packages from M1.4.** Two were signed on 13 December, at 09:46:03 and 10:01:46 UTC (logs
61:29 and 66:29), probably for public relays; the logs don't show the publishing. They carry key `49477f9d…`.

*Until when they count:* **12 January 2027**, 09:46 and 10:01 UTC. (An earlier version said 11-12 January; both are from
13 December, so it is the 12th.) [code + dates from the logs]
- Built into the package: valid for 30 days from when it is made (ENG `key_package.rs:54`, used at :720; end = now + 30
  days, UOML `key_packages/lifetime.rs:64-76`). After that it is refused.
- Choosing: fresh for 30 days after `created_at` (MDK `crates/nostr-directory/src/published_records.rs:171-173`, :496).
- Day 1 (12 December) left no km-bunker log, so a third one from that day is possible. It would end on 11 January. [open]

*Where the private init key is:* in the data folder of the White Noise that made the package, not on the phone. By name and
time only, **not opened** [analysis]:

| Log | Folder | Match |
|---|---|---|
| 61:29 (10:46 local) | `run/m1-4-day2-old/m1-4-a2` | folder dated 13 Dec 10:44:52 |
| 66:29 (11:01 local) | `run/m1-4-a3` | folder dated 13 Dec 11:00:40 |
| day 1, if any | `run/m1-4-day1` | by name |

*What they do to each design* [analysis]:
- **a:** null key and device keys differ, so an inviter sees them as **one more device** and adds one extra leaf (both have the
  same key, so only one is picked, the newer). Only the folder in the table can open that Welcome, **even though the phone
  still has the signing key**. As long as nobody starts that folder, the leaf receives everything and reads nothing.
- **b1 / b2:** same key as the current computers, so only one of all of them is picked, normally the newest. If that is an old one,
  neither current computer can join.
- Clean-up: delete the slots (kind 5, needs the phone to sign) or wait until they expire. Open item in STATUS.md. The
  29/31 October and 7 December ones are older and carry local keys.

### 3.3 Create a group (on D1)

| | What happens | Where it breaks |
|---|---|---|
| **a** | D1 creates it; linked D2 is included at once, from its private key packages (APP `client/linked_device_chats.rs:2-3`) | Only if the group requires `account-devices` (true when every founder supports it, ENG `group_lifecycle.rs:411-419`) |
| **b1** | D1 creates it | D2 doesn't learn about it. There is no Welcome for the own leaf; D2 needs the state from D1 |
| **b2** | D2 can rebuild the group at epoch 0 without any secret on the wire (`vc_join_at_creation`, UOML `creation.rs:1477-1489`) | Needs the GroupInfo, the tree and the same emulation epoch. MDK has no transport for them |

### 3.4 Join a group (someone invites the account)

| | What happens | Where it breaks |
|---|---|---|
| **a** | One commit adds all devices, with one Welcome per device (APP `tests/multi_device_members.rs:230-235`). Each computer opens its own | A Welcome is a gift wrap, so it needs the phone (`nip44_decrypt`) on each computer. A sibling Welcome comes inside the device group instead (ENG `private_key_packages.rs:16-18`) and doesn't [analysis] |
| **b1** | One leaf added, one Welcome | Only the computer with the init key can open it (3.2). The other needs the state |
| **b2** | One leaf, one Welcome, both can open it | Needs 3.2 to have worked first |

### 3.5 Add device 2 to groups that already exist

| | What happens | Where it breaks |
|---|---|---|
| **a** | **The computer that approved the link commits**, and only that one at first (`linked_device_chats.rs:5-12`). For each chat: take a private key package from D2, commit a same-account `Add`, send the sibling Welcome in the device group, then the history. 10 chats per pass, up to 7 days (:76, :81). No admin right needed (ENG `own_account_devices.rs:5-10`). If the approver goes quiet (2 hours), other linked devices fill the gaps (`linked_device_chats.rs:11-16`) | Chats **without** `account-devices`: refused for everyone, an admin must first activate it (ENG `account_devices_activation.rs:5-8`). Activation fails while some member's client doesn't support it [code]. Each chat costs D1 phone signatures: if D1's phone is detached, nothing moves |
| **b1** | No MLS operation needed: D2 takes over the same leaf | The whole MLS state of every group must be copied, and kept in step afterwards (2.1). Upstream says MLS state should never be cloned (MDK `docs/explorations-of-multi-device.md:386-393` [doc]) |
| **b2** | The code has two sibling entries: groups the VC **created** (`vc_join_at_creation`) and groups a sibling joined or re-joined by **external commit** (UOML `creation.rs:1690-1702`) | For a chat the account is already in, the code's way is an external commit by the **new** computer that replaces the shared leaf: "to onboard itself into this higher-level group" (UOML `group/mls_group/staged_commit.rs:384-387`; the others follow it, `processing.rs:1090-1093`) [code]. One per chat. I found no code in ENG that makes one, and **MDK clients refuse a received one**: the sender isn't a member, so the commit is admin-required and has no admin (ENG `commit_class.rs:291-304`, `app_components.rs:397-404`) [code, not run]. It also needs the GroupInfo, which MDK sends only inside a Welcome. So the other members' clients would have to change too |

### 3.6 Send

| | What happens | Where it breaks |
|---|---|---|
| **a** | Own leaf, own ratchet. One `mls_sign` per message, as in M1 (logs 52-56) | Nothing new |
| **b1** | Shared ratchet. One `mls_sign` | Section 2.2: **every time D2 sends while it is behind** D1 (asleep, offline, slow relay), its messages reuse generations and are lost for members who already have D1's. No error on either side. To avoid it, D2 would have to be fully synced before each send, which a relay can't guarantee |
| **b2** | Shared ratchet, coordinated guard. One `mls_sign` | Same loss in the same situations; noticed only with a delivery service that compares ids. The guard protection holds without it (2.2) |

### 3.7 Receive a message sent by the **other** computer

| | What happens | Where it breaks |
|---|---|---|
| **a** | Arrives from another leaf, so it is decrypted like anyone's message; same account, so it shows as "me" [analysis] | Late or out-of-order: fine, 100 messages (ENG `wire_format.rs:53`) |
| **b1** | The flag lets D2 take the key from its own send ratchet (OML `framing/validation.rs:110-116`, `tree/secret_tree.rs:341-365`) | Skipped generations are thrown away (:358-361), so an out-of-order message is lost. If D2 already sent with that generation: `TooDistantInThePast` (:349-351) [code] |
| **b2** | A ratchet that both encrypts and decrypts, and **keeps** skipped keys (UOML `tree/dual_use_ratchet.rs:20-27`, :194-205) | Colliding generation: the key is kept until the own message is confirmed, so D2 **can** still read the sibling's message (`application.rs:255-258`). Other members still lose one |

MDK today, without either variant: a message from the own leaf that it didn't send itself is classified as an own echo and
ignored (ENG `message_processor/ingest.rs:1867-1870`, :1798-1809). So for b1 and b2 MDK would **silently drop** D2's copy
until this code changes. [analysis]

### 3.8 Receive the **own** message (echo from the relay)

| | What happens | Where it breaks |
|---|---|---|
| **a** | Recognised by id before MLS, ignored (ENG `message_processor/ingest.rs:1248-1253`, `mod.rs:939`) | Nothing new |
| **b1** | Same, if MDK's id check stays in front | Without that check, decryption fails: its own generation is already past (OML `secret_tree.rs:349-351`) |
| **b2** | Same id check. OpenMLS also knows confirmed own messages (`OwnMessageConfirmed`, UOML `framing/validation.rs:223-230`) | MDK must confirm each sent message, a new step |

After a reinstall or a new data folder the id list is gone. In **a** that is a new device anyway; in **b1/b2** the old
messages come from the own leaf. [analysis]

### 3.9 Commits from each computer, and races

| | What happens | Where it breaks |
|---|---|---|
| **a** | D1 and D2 commit like two members. If both commit in the same epoch, only one branch survives; MDK settles this on its own (convergence, ENG `canonicalization.rs`). The loser's same-account Add or self-update isn't sent again automatically (ENG `own_account_devices.rs:24-25`) | The KeyVault design doc's line "Both devices can commit independently without epoch conflicts" (`keyvault-mls-design.md:170`) is too strong: there is no **leaf** conflict, but there can still be an epoch race [analysis] |
| **b1** | D2 can't follow D1's commits (2.1). Docs: "Only one device should actively commit" (`keyvault-mls-design.md:130-132` [doc]) | Even with one committing computer, the other is stuck after each commit until it gets the new state. If both commit: two different leaf keys for one leaf, and each computer keeps only its own private key. Whoever loses can't continue on the winning branch [analysis] |
| **b2** | D2 follows D1's commits, with or without path | Race: both derive from their own place in the operation tree, so the secrets differ and can't clash (UOML `components/vc_operation_tree.rs:15-18`). The loser drops its commit and processes the winner's; a burned generation is harmless (`commit_builder.rs:570-574`). MDK's own-commit handling expects own commits to be **its own** and stored with a checkpoint (ENG `openmls_projection.rs:4039-4082`) [analysis: needs rework] |

### 3.10 Remove or revoke a computer

| | What happens | Where it breaks |
|---|---|---|
| **a** | The other computer removes D2 from the device group, deletes its key package slot, and removes its leaf from the chats (APP `client/device_removal.rs:1-40`). After that commit D2 can't read new messages: new path secrets don't go to it [RFC 4217-4219] | Chats without `account-devices`: only an admin can remove the leaf (`device_removal.rs:28-33`). The **phone** has no remove: D2's key still works if D2 can still reach the phone (D1 note 3.2). Detaching D2's avatar stops it. If its data folder stays, it keeps its history |
| **b1** | No leaf to remove, D2 *is* the leaf | No tool for it, but possible in principle [analysis]: (1) detach D2 on the phone, so it can't sign; (2) D1 makes a self-update with a path in **every** chat and doesn't share the new state. The new path secrets don't go to the own leaf (2.1), so D2 can't follow. A new signature key isn't needed: D2 never had the private one. (Corrected for D3; an earlier version said a new key and leaf were needed.) |
| **b2** | Remove D2 from the emulation group; that starts a new derivation epoch (`new_derivation_epoch`, UOML `components/vc_commit_data.rs:8-13`) | The shared leaf must then be refreshed in **every** chat, because D2 still has the old chat state (MDK `docs/explorations-of-multi-device.md:376` [doc]). The shared **signature** key doesn't change, and D2 knows its public part; it stays usable while D2 can reach the phone [analysis] |

### 3.11 Phone detached

Reading is local in all designs; every signature waits for the phone. km-bunker answers after 10 s and the breaker opens for
15/30/60 s (D1 note 2). New in M2 [analysis]:

| | Effect |
|---|---|
| **a** | Both computers read on. Neither can send, commit, link, or announce key packages. **More background signatures** than in M1: hourly heartbeats, device tags, adding siblings to chats, key package stock. They fail and can open the breaker just before the user sends. Detached for long: no heartbeats, so after 30 days a computer is marked inactive, after 90 days removed (APP `client/device_inactivity.rs:69`, :73), but only if the **other** computer still has a working phone |
| **b1** | Same as M1, on both computers. No background device messages |
| **b2** | Like b1 for chats, plus the emulation group's own commits. If those are signed by the phone, they wait too |

If each computer has its own avatar, the phone can be attached to one and not the other. Then only one computer is stuck.

### 3.12 One computer offline for a week

| | What happens | Where it breaks |
|---|---|---|
| **a** | D2 catches up from the relays, commit by commit, like any member who was away. It is still a normal leaf; a week is far below the 30-day limit | Application messages: keys of the last 5 epochs are kept (ENG `canonicalization.rs:21`), and one epoch can skip at most 1000 messages (`wire_format.rs:57`). Relays must still have every commit: one missing commit stops the chat until recovery. D2 was not the approver: chats made meanwhile still include it, if D1 has private key packages from it (stock 10, ENG `private_key_packages.rs:48`) |
| **b1** | D2 comes back with week-old state | It can't follow any commit D1 made with a path. It is stuck in **every** chat where D1 committed, until D1 gives it the current state. If D2 sends before it has caught up: used generations, so its messages are lost (2.2); after a commit with a path they also go into an old epoch, which members keep for only 5 epochs (ENG `canonicalization.rs:21`) [analysis] |
| **b2** | D2 first catches up the emulation group, then each chat | It needs the old derivation epochs to read commits made in them. How long they are kept is a setting (`VcDerivationEpochRetentionPolicy`, UOML `components/vc_derivation_info.rs:24-27`); if one is gone: `MissingDerivationEpochState` [code]. Sending before it has caught up loses messages as in b1 (2.2) |

## 4. Where each design stops (summary, not a ranking)

| | a | b1 | b2 |
|---|---|---|---|
| First thing that fails today | linking: same key for every `device_id` | D2 has no groups; first commit with a path | nothing is wired: feature off, MDK doesn't use it |
| Exists in code | linking, adding to chats, removal, offline rules (upstream MDK) | decrypting messages of the shared leaf (fork) | commits, messages, key packages of the shared leaf (OpenMLS only) |
| Missing | phone + bunker + WN `device_id`; NIP-46 linking untested | state sharing, commits, Welcomes, removal, MDK support | the same `device_id` work as a (0.1), MDK support, transport for emulation data, external commits for old groups, also accepted by the other members' clients |
| Others see | two devices | one device | one device |

## 5. Open points (checked, not answered by code or docs here)

1. Linking with a NIP-46 + remote-MLS account in upstream: code looks open for it (2.3), no test found, not tried.
2. Whether the two old null key packages are really on public relays (no relay was asked).
3. Whether OpenMLS storage written without VC can be used after switching it on. The own ratchet has an upgrade path
   (UOML `tree/dual_use_ratchet.rs:91-106`); the rest was not checked.
