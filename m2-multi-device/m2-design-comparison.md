# Milestone 2: one KeyMaster, two computers. Which design?

For Rene, from Eni and Claude, 14 Dec 2026. Based on reading code and docs; apart from the phone test (1.) and the collision
test (2.) nothing was run.

**Goal:** one phone, one identity, two White Noise computers in the same chats, every MLS signature on the phone.

**Three options**
- **a, one key per computer.** Each computer is its own member (leaf) of every chat. Built on upstream's multi-device.
- **b1, one shared leaf, your commit `bbeaf6ec`.** Both computers are the same member and need the same MLS state.
- **b2, one shared leaf, upstream OpenMLS's `virtual-clients-draft`.** The computers form a small private MLS group and derive
  the shared leaf's keys from it.

Sources: **W** = `m2-sequence-walkthrough.md`, **N** = `m2-d1-reading.md` (both with more line numbers). W and N are attached. Short file names are
listed at the end. *Analysis* = our conclusion, not tested.

## Summary

| | a | b1 | b2 |
|---|---|---|---|
| Both computers follow all chats | yes | **no:** stuck after the other's invite, removal or key refresh (W 2.1) | yes, in OpenMLS (W 2.1) |
| Messages lost between own computers | no shared counter, so no | **yes**, when one sends while behind (W 2.2) | **yes**, the same (W 2.2) |
| Exists today | linking, adding to chats, removal (N 4) | reading the other computer's messages (N 5.2) | OpenMLS part only; off in MDK (W 1) |
| Phone change | **yes**, key per computer | no | **yes, the same as a** (W 0.1) |
| Remove a stolen computer, keep the person | yes, built in (limits: §3) | possible in principle, no tool | possible in principle, no tool |
| Other members see | two devices | one | one |
| Upstream fit | good | poor | poor today |
| Effort, our side (**rough guess**) | 1-3 weeks | 2-3 months | 3-6 months, plus a Marmot protocol change |
| Effort, phone change | Rene's estimate | none | Rene's estimate (same change as a) |

## 1. What has to change

| | a | b1 | b2 |
|---|---|---|---|
| **Phone** | use `device_id` in the key path **and** in the cache (NSH:201-214; N 1.3) | nothing | same as a, for the private group's keys |
| **km-bunker** | accept a device id; today refused (KB:384, :405) | nothing | same as a, and serve two keys (shared + own); today one (KB:432) |
| **km-nostr-client** | send it; today always null (KNC:150) | nothing | same as a |
| **MDK** | pass the id; M1 hard-codes none (APP `runtime/mod.rs:9405`). Test linking with a NIP-46 account: the code looks ready, no test found (W 2.3) | share state between computers, follow own-leaf commits, stop dropping the other computer's messages (W 3.7) | private group, its transport, VC calls everywhere, external commits (section 4) |
| **OpenMLS** | nothing | port `bbeaf6ec` to 0.9.0; accept commits from the own leaf (OML `staged_commit.rs:164-169`) | switch on an unfinished feature (N 5.5) |
| **White Noise** | linking screens exist (`app/device_panes.odin`); choose or show the device id | a way to hand over state | new linking and recovery screens |

**Phone test (log 70):** null, `dev-a` and `dev-b` all gave the same key, `49477f9d…`. MLS doesn't allow the same key on two
leaves (RFC 9420, 7.3), so a and b2 can't start without the phone change (N 4.3).

## 2. The phone change for a and b2: who chooses the device id?

Three things in the current design matter here:
- **Nothing ties a laptop to its id.** The phone gives keys and MLS signatures without asking (NSH:200, :221), and its
  handler doesn't know which laptop is asking (`ServiceChannel.java:103-104`). Laptop 1 could ask for laptop 2's key (N 3.2).
- **The documented formula can collide.** `mangle(identity + ":" + deviceId)` (DOC:146) keeps 31 bits. With made-up names
  we found a device id for alice that gives **bob's** key number, in 169 seconds (N 3.3).
- **That would cross the realm border.** A realm only serves its selected identities (`Realm.java:269-286`). With a chosen id, a
  laptop in alice's realm could use bob's MLS signing key, if bob is on the same phone. It would not get bob's messages or
  an identity proof for bob (N 3.3). Today this can't happen, because the phone ignores the id.

| Fix option | Collision with another identity | Laptop 1 can use laptop 2's key | Cost |
|---|---|---|---|
| **1.** Laptop chooses, documented formula | **yes** | **yes** | smallest |
| **2.** Laptop chooses, the device gets its **own path level** | no | **yes** | cache must hold identity + device (N 1.3) |
| **3.** **Phone decides** from the avatar that is asking, own path level | no | no, if the cache is also kept per avatar | 2, plus passing the avatar to the handler |

- For 3, the phone already has a stable id per avatar: its login key (`Realm.java:80-82`), which comes from a seed saved on the
  laptop (`seed.rs:25-29`). A new seed means a new device. Two White Noise on one laptop with one avatar would get the same key,
  so our two-instance test would need two avatars. *(analysis)*
- **Does attaching a new avatar need approval on the phone?** There is no separate approval prompt in the attach code
  (`KeyMasterController.java:243-257`, `Realm.java:398-431`). But only KeyMaster can start an attach, after a QR scan
  (`KeyMasterController.java:235-240`); it sends the request to the avatar (`NipxxConnector.java:118`, `NostrTransport.java:230`), and
  we found no way for a laptop to start one. So 3 ties every new device **key** to an attach that the user does on the phone.
  What the Android app shows is not in our clone.
- 3 alone doesn't close the "open door" in §3: a laptop that is already attached can still get a proof for a key it made itself.
  Together with question 3 in §7 (proofs only for the phone's own keys), a rogue device could only use that laptop's own,
  known key. *(analysis)*
- An extra path level leaves today's keys unchanged, and the vault's path check seems to allow it (Rust port `binding.rs:109-116`;
  we don't have the Java source).

## 3. Security: one laptop is compromised

**The same in all three.** The attacker reads what is on that laptop. While it is attached they can also get MLS signatures,
decrypt NIP-44 and get identity proofs, all without a prompt (NSH:181, :221, :243); signing Nostr events asks by default
(:119). They never get the phone's private keys. The first step is to detach **that** laptop on the phone
(`KeyMasterController.java:265-276`).

**An open door in all three, also today:** the phone signs an identity proof for **any** MLS key, also one made by the attacker
(NSH:243-252). With one approved event the attacker could publish their own "device", which would still be invited after the
detach. It could also read new messages in the chats it is invited to, until someone removes it. *(analysis)*

| | Can the laptop be removed without removing the person? |
|---|---|
| **a** | **Yes.** The other computer removes its leaf, and new messages are closed to it (W 3.10). Limit: chats without `account-devices` need an admin (`device_removal.rs:28-33`). Until then, the stolen laptop can also remove the good one |
| **b1** | **In principle.** Detach it, then refresh the shared leaf's keys in every chat from the good computer. The attacker has the same state until then, and nothing in the code does this for all chats *(analysis)* |
| **b2** | **In principle.** Remove it from the private group, then refresh every chat (EXP:376). More steps than b1, not wired in MDK |

## 4. How it feels to use

| | a | b1 | b2 |
|---|---|---|---|
| **Computer 2 joins** | log in, compare 7 emoji on both screens, approve. Computer 1 then adds it to the chats, 10 at a time (W 3.5). Older chats may need an admin first | log in, then copy all chat state from computer 1 (no way exists) | log in, join the private group, then one external commit **per chat** |
| **Sending** | as in M1 | a message sent before syncing is lost for members who already have the other computer's, with no error | same loss |
| **Phone detached** | both can read, neither can send; more background signatures than M1 (W 3.11) | both can read, neither can send | same as b1, and the private group waits too |
| **Offline for a week** | catches up, if the relays still have the commits (W 3.12) | stuck in every chat where the other made a key change | catches up the private group first; may need old keys that are gone |

**Why b1 and b2 lose messages on Nostr.** Both computers count messages on one shared counter. A computer that was asleep or
waiting for a slow relay reuses numbers the other already used. Receivers delete a key after using it, so they reject the second
message (UOML `tree/sender_ratchet.rs:323-331`). MLS's reuse guard protects the encryption, not delivery (RFC 9420, 6.3.1). b2 can
detect the clash, but only with a server that compares message ids (UOML `vc_derivation_info.rs:379-387`); upstream says
Nostr doesn't give that ordering (EXP:372-373).

**b2 and old chats: does Marmot share GroupInfo? Not in today's code.**
- An external commit needs the chat's GroupInfo. MDK sends it only inside a Welcome and otherwise drops it (ENG
  `own_account_devices.rs:1042`); its one export stays local (ENG `invitation_admission.rs:8-22`). The two computers could pass it on
  privately, but that would have to be built. *(analysis)*
- **The bigger problem:** today's MDK clients refuse the external commit. It doesn't come from a member, so it fails the admin
  check (ENG `commit_class.rs:291-304`, `app_components.rs:397-404`; read, not run). Every other member would need a new client.
- An earlier Marmot draft (MIP-06) did use external commits, but not ones that replace an existing leaf, which is what b2 needs
  (`custom_extensions.md:75-79`). Its current status is **open**.

## 5. Risks and upstream fit

| | Main risks | Upstream fit |
|---|---|---|
| **a** | linking with a NIP-46 account is untested; many more phone calls; the pairing format has no published spec yet (`crates/marmot-pairing/src/lib.rs:31-32`; that comment is older than the release) | **Good.** On by default since 0.18.0 (`CHANGELOG.md:52`). Our M1 patch stays, and the added part is small |
| **b1** | silent message loss; computers drifting apart; a fork of OpenMLS to maintain | **Poor.** Upstream says never to copy MLS state (EXP:386-393) |
| **b2** | unfinished draft; message loss; needs other members' clients to change | **Poor today.** Upstream: "not a good baseline for Marmot today" (EXP:352-353), but "worth tracking" if one leaf per account becomes a must (EXP:380-382) |

In favour of b1 and b2: other members see one person with one device, and the number of devices stays private (EXP:361-364).
b1 also needs no phone change and could work if only **one computer is used at a time**, with a state handover. *(analysis)*

**For every option: old key packages.** M1.4 left two key packages of the **test identity**, probably on public relays, valid until
**12 January 2027** (W 3.2). They carry the null key. In a they look like an extra device that can't read; in b1 and b2 an invite can go
to one of them. We should delete them, or wait, before testing on public relays.

## 6. Eni's and Claude's view

> **We would choose a, with fix option 3 (the phone decides the device id).**
>
> - It is the only option where both computers can send freely without losing each other's messages.
> - Most of it exists upstream. The missing part on our side is small; the phone change is Rene's to size.
> - b2 needs the same phone change, so a is not extra work if b2 becomes attractive later.
> - A stolen laptop can be removed with tools that already exist, in chats with `account-devices`; others need an admin.
>
> **What would change our view:**
> - You want other members to see only one device. Then b2 is the one to follow, as a longer project.
> - The phone can't be changed soon. Then only b1 is possible, with one computer at a time.
> - Linking fails with a NIP-46 account in a first test. We would test this before anything else.

## 7. Questions for Rene

1. **Which option, and may other members see two devices?** *Checked:* your docs describe both modes and leave the choice to the user
   (DOC:104-107, :174-187). Code can't say which matters more for DWDC.
2. **Will you change KeyMaster to use `device_id`, and who should choose it: the laptop or the phone (fix options 1-3)?**
   *Checked:* the docs use a hardware id (DOC:136-147), the phone ignores the field (NSH:201-214). It is your app and your key paths.
3. **Should the phone sign identity proofs only for MLS keys it made itself?** *Checked:* today it signs for any key, without a prompt
   (NSH:243-252). We can't see whether something of yours depends on that.
4. **What was `bbeaf6ec` meant for?** *Checked:* none of the DWDC repos we have turns it on, and the docs don't say how two computers
   would share MLS state (N 5.1, 5.4). If you have a plan for that, b1 looks better than we describe it.

---
**Short names.** NSH = `NostrServiceHandler.java`; it, `Realm.java`, `ServiceChannel.java` and `KeyMasterController.java` are in
`keymaster/club.dwdc.keymaster.core/src/main/java/club/dwdc/keymaster/`. KB = `km-bunker/src/bunker.rs`. KNC =
`keymaster-avatar/crates/km-nostr-client/src/lib.rs`; `seed.rs` = `keymaster-avatar/crates/avatar/src/seed.rs`. DOC =
`whitenoise-doc/key-management/keyvault-mls-design.md`. MDK = `whitenoise-linux/vendor/mdk` (with our M1 patch); in it ENG =
`crates/cgka-engine/src`, APP = `crates/marmot-app/src`, EXP = `docs/explorations-of-multi-device.md`, `custom_extensions.md` =
`docs/marmot-architecture/further-context/custom_extensions.md`, `device_removal.rs` = APP `client/device_removal.rs`. OML = your OpenMLS
fork, `openmls/src/group/mls_group/`. UOML = upstream OpenMLS 6100df3, `openmls/src/` (`vc_derivation_info.rs` is in `components/`).
