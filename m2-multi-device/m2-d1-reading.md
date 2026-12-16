# M2.D1: reading notes (several devices: phone, M1 code, upstream, Rene's fork)

14 Dec 2026, read-only. No comparison or recommendation here (that is M2.D3).

**Marks:** [code] read in source. [doc] read in a document. [RFC] RFC 9420 (`ref/rfc9420.txt`, log 72); cited
by line where checked, otherwise from memory. [analysis] follows from the code, not tested. [open] not known.

**Paths**

| Short | Path under `src/` | Commit |
|---|---|---|
| NSH | `keymaster/club.dwdc.keymaster.core/src/main/java/club/dwdc/keymaster/NostrServiceHandler.java` | a3ce114 |
| KMC | the same directory, other files | a3ce114 |
| KA | `keymaster-avatar` | a100bc8 |
| KB | `km-bunker` | 370b675 |
| MDK | `whitenoise-linux/vendor/mdk` **with the 14 patches applied** (line numbers are of the patched tree) | 4768ef1c + patches, WN d412f0fb |
| OML | `openmls` (Rene's fork) | bbeaf6ec |
| DOC | `whitenoise-doc` | d75a3c2 |
| KV | `keyvault-rs`, read with `git show v0.6.0:<path>`, no checkout | tag v0.6.0 = f59ec94 |
| UOML | `ref/openmls-6100df3/openmls/src` (not under `src/`): upstream OpenMLS, the rev MDK pins | 6100df3f |

The phone's installed build is not known. Log 70 matches a3ce114.

## 0. Main findings

1. **Upstream already ships multi-device, on by default, and it is the device-bound model:** one leaf and one MLS key
   per device (section 4).
2. **Two computers with the same MLS key cannot be two leaves.** OpenMLS and MDK both refuse a duplicate signature key
   (4.3). With today's phone (one key for every `device_id`), upstream's linking would fail for our two computers.
3. **bbeaf6ec covers only one part of design b:** decrypting application messages from the shared leaf. It doesn't
   cover commits from the shared leaf, and it doesn't share state (section 5). Upstream OpenMLS has its own, wider
   shared-leaf feature, `virtual-clients-draft`; MDK doesn't mention it (5.5).
4. **M1 recovers from a phone app restart.** km-bunker calls `get_mls_pubkey` again and retries once. Not an M1 bug
   (section 2).
5. **Nothing binds a laptop to a device key** (section 3). With the derivation in Rene's docs, a free choice of
   `device_id` can reach another identity's MLS key: real collision found in 169 s (3.3).

## 1. The phone (NSH)

### 1.1 What is stored

- `get_mls_pubkey` keeps only an in-memory entry: `mlsPubkeyToMangled`, a `HashMap` (NSH:73), written at NSH:213-214.
  Nothing in the method writes to a store (NSH:200-216). The second cache, `hpkePubkeyToPath` (NSH:74), is also in
  memory and is filled only by HPKE calls (NSH:289, :376). [code]
- So log 70 left nothing persistent on the phone, and only one cache entry, because all six keys were equal. [analysis]
- Lifetime: the cache belongs to the handler, the handler to the realm (KMC `Realm.java:170`, `:284-286`), and realms
  are held in memory (KMC `KeyMaster.java:23`). So the cache is also lost when **the realm is removed**, for example when
  its last connector is detached (KMC `KeyMasterController.java:271-274`), not only on an app restart. [code]

### 1.2 `mls_sign`

- The key is looked up by the `mls_pubkey` in the request (NSH:224-225), not "the last one requested". [code]
- **DOC `signing-agent/mls-signer-api.md:96` is outdated against the code:** it says `mls_sign` "uses the key
  established by the prior `get_mls_pubkey` call", and its signature has only `data` (:80). `signing-agent-api.md:116-118`
  and `:181-184` match the code.
- Empty cache: `unknown MLS pubkey — call get_mls_pubkey first` (NSH:226-228). The transport wraps it as code -32603 with
  the text unchanged (KMC `ServiceChannel.java:109-118`, `NostrTransport.java:564-569`). Same text live in log 23:7-8.
- After an app restart the cache is empty, so this is the first answer to `mls_sign`. [analysis] The realm must also be
  attached again first; whether the Android app restores realms by itself is [open], its code is not in this repo.

### 1.3 Design a: what changes in this file

Today `getMlsPubkey` never reads `request.deviceId()`. The field exists (KMC `MlsPublicKeyRequest.java:3`). The key comes
from the identity's level-3 hash only (NSH:204-209).

Rene's docs define the device-bound key as `mangle(identity + ":" + deviceId)` at level 3 of the path
(DOC `key-management/keyvault-mls-design.md:134-147`). The reference library does the same
(`wn-kv-test/crates/core/src/km_light.rs:85-90`). With that scheme:

| Where | Change |
|---|---|
| `getMlsPubkey`, NSH:201-209 | Read `deviceId`. Null must give exactly today's path (key `49477f9d…`). Non-null: compute the device hash and use it for the path |
| identity **name** | Needed for `identity + ":" + deviceId`, but the handler has only the hash. The comment at NSH:204-206 says the name may be missing from the key entry. `Realm.buildHandlers` has the names (`selections`, KMC `Realm.java:258-286`), so the constructor (NSH:90) has to receive them |
| cache write, NSH:214 | **Must store the device hash, not `mangledIdentity`** |
| `mlsSign`, NSH:222-235 | Its lines stay the same **only because** the cached int then already contains identity + device. Its result depends fully on NSH:214 |
| HPKE methods, NSH:276-291, :337-378 | Same: they take the int from the same cache (:279, :340), and `HpkePathInfo` carries it on (:289, :376) |
| `mlsSignPath`, NSH:390-401 | Prefers a stored entry with the same level-3 hash, otherwise derives. A device hash normally has no stored entry, so it is derived. See 3.3 for collisions |
| validation | Length and characters of `device_id`; empty string vs null |
| outside this file | `Realm.java` (names), tests, and the frozen-paths document (`doc/key-derivation.md`, named in KMC `IdentityPaths.java:12-22`, not in our clone) |

**If only the path at NSH:208-209 changes and NSH:214 doesn't:** `get_mls_pubkey("dev-a")` returns key A, the cache says
A → identity, and `mls_sign(A)` signs with the **null key**, without an error from the phone. km-bunker would catch it
(`invalid signature`, KB `src/bunker.rs:461-470`), and so would the engine (MDK `crates/cgka-engine/src/mls_signer.rs`,
the check after `remote.sign`).

**If the device goes anywhere else in the path** than level 3, one int is no longer enough. The cache value must become a
record (identity + device), and NSH:70, :73, :214, :225-229, :279-289, :303, :322, :340-376 and :390-418 all change.

## 2. M1 after a phone app restart

1. WN doesn't ask for the key again. `get_mls_pubkey` is called only at login (`prepare_remote_mls`, MDK
   `crates/marmot-app/src/runtime/mod.rs:9365-9382`, called at :9338). After that WN uses the key from its marker
   (`crates/marmot-app/src/lib.rs:5537-5543`). [code]
2. **km-bunker does.** If the phone's error contains `unknown MLS pubkey` (KB `src/bunker.rs:49`), it calls
   `get_mls_pubkey` once, requires the same key, and signs once more within the same 10 s budget
   (:436-454; budget :43). WN sees one slower, successful `mls_sign`. No WN restart is needed. [code]
   Unit tests: `mls_sign_reregisters_once_after_cache_loss` (:1153), `mls_sign_retries_at_most_once` (:1167).
3. If the second attempt fails too, the client gets `rejected` (:591-598). WN maps that to `Nip46Error::Rejected`
   (MDK `crates/marmot-app/src/nip46/protocol.rs:363-370`). The breaker **stays closed** for it: only that call fails
   (`crates/marmot-app/src/external_signer.rs:390` `record_failure`).
4. While the phone app is down or not attached, calls end in `timeout` (budget 10 s; the avatar's own limit is 30 s, KA
   `crates/avatar/src/local_api.rs:332`). That **opens** the breaker for 15, 30, then 60 s (`external_signer.rs:292`).

**Result: not an M1 bug.** Never seen live: no run log contains km-bunker's "registering once" line, including the M1.3.8
reattach (log 52:55, 942 ms). A live test is possible later; not needed for D1.

## 3. Does anything bind a laptop to its own `device_id`?

**No.** Today all `device_id`s give one key, so there is nothing to separate. For design a, this is what exists:

### 3.1 Layer by layer

| Layer | Today |
|---|---|
| Phone | The transport knows which avatar a request came from, but passes only service, method and params to the handler (KMC `NostrTransport.java:546-547`, `NipxxConnector.java:139-155`). The handler can't know which laptop asks. `get_mls_pubkey` and `mls_sign` are `APPROVE` by default, so there is no prompt (NSH:200, :221; KMC `AbstractServiceHandler.java:49-52`) |
| avatar | Forwards the request as it is (KA `crates/avatar/src/local_api.rs:236-251`). It checks which Linux user may connect (socket 0700 and chown, :86-98) and which identity (:276-284), not `device_id` |
| km-nostr-sa | Passes `device_id` through (KA `crates/km-nostr-sa/src/main.rs:120-122`, :397-402) |
| km-nostr-client | Always sends null (KA `crates/km-nostr-client/src/lib.rs:145-154`) |
| km-bunker | Refuses any non-empty `device_id` (KB `src/bunker.rs:384`, :405) and signs only with its identity's key (:432). But it runs on the laptop: a compromised laptop can skip it and use the socket directly |

### 3.2 What a compromised laptop could do in design a, with only the change from 1.3 [analysis]

- Ask for `get_mls_pubkey(<other laptop's id>)` and then sign as that device, with no prompt.
- If both laptops are attached to the **same realm**, it doesn't even need the id: the cache is shared by all connectors
  of the realm (KMC `Realm.java:39-42`), and the other leaf's public key is in the group tree. `mls_sign` with that public
  key works.
- Get an account identity proof for **any** MLS key, also one made locally: `sign_account_identity_proof` takes the key
  from the request and is `APPROVE` by default (NSH:243-252). This is true today, for both designs.

So the phone would give each laptop its own key, but **not** isolation between laptops, until it ties a `device_id` to a
connector. Signing alone doesn't give the other laptop's group secrets; those stay in that laptop's MLS state. [RFC]

### 3.3 Collision in the documented derivation (tested on this laptop, 14 Dec)

**The rule.** `mangle` = first 4 bytes of SHA-256 of the string, top bit cleared, so 31 bits (`keymaster/doc/X509.md:106`
[doc]). The known value `alice@atlanta.com` -> 1955269225 (KMC test `IdentityPathsTest.java:21-22`, :29-32 [code]) comes
out the same in our own calculation.

**The collision.** With the docs' device rule (`identity + ":" + deviceId`) and made-up names:

| String | mangle |
|---|---|
| `bob@example.com` (null key) | 1610113215 |
| `alice@atlanta.com:dev-3911378147` | 1610113215 |
| `alice@atlanta.com:dev-4079933038` | 1610113215 |
| `alice@atlanta.com:dev-8784127013` | 1610113215 |

The first hit took 169 s on this laptop (16 cores, simple C program, about 3.9 billion tries; 2.1 billion is the
average). Python's `hashlib` gives the same numbers.

**Consequence [analysis].** Same number = same path (KMC `IdentityPaths.java:122-130`) = same MLS key. Whoever may use
alice and may choose `device_id` can get and use **bob's** null MLS key. It must know or guess bob's identity name, and
both identities must be on the same phone (same seed). The realm's collision check covers only its own selected
identities, when the realm is created (KMC `Realm.java:132-145`), not device ids. The same works against another device of
alice, if its id is known.

**Who gains something from it? [code unless marked]**

| Caller | Can it ask for bob directly? | Does the collision add anything? |
|---|---|---|
| Local client of km-nostr-sa, bob **in the same realm** | **Yes.** km-nostr-sa passes every request on (KA `km-nostr-sa/src/main.rs:397-402`). The phone looks for the Nostr key among the realm's keys (NSH:203, :425-438) and approves without asking (NSH:200) | **No** |
| Local client, bob on the phone but **not in this realm** | **No:** `key-mismatch` (NSH:437). A realm holds only its selected identities (KMC `IdentitySelection.java:41-46`, `Realm.java:269-286`) | **Yes:** it crosses the realm border |
| Client of km-bunker, bound to alice | **No:** it signs only with its one identity's MLS key (KB `src/bunker.rs:430-434`) | **Yes, also if bob is in the same realm**, but only once km-bunker lets the client choose a `device_id`. Today it refuses any (:384, :405) |

So there **is** access control per identity, but at the **realm** border, not per client. The avatar adds a second border:
a per-user socket uses only the session of its own identity (KA `avatar/src/local_api.rs:276-284`, `session.rs:167-184`).
The default single-user socket has no such limit and takes the first Nostr channel it finds (`local_api.rs:21-46`,
`session.rs:151-162`). So a session bound to one identity (km-bunker) is **not the only real case**; the realm border is
the other.

What the caller gets is the use of bob's MLS **signature** key. It doesn't get bob's group secrets, and it can't get an
identity proof for bob: that looks up bob's Nostr key in the realm (NSH:246). [analysis]

**Not a problem today:** the phone ignores `device_id`. It matters only if design a uses the documented derivation as it is
and the client chooses the id. Ways out, for M2.D3: the phone assigns the id, or the device gets its own path level (then
the cache value must be a record, see 1.3).

**`mangle` source, verified [code].** KV `src/lib.rs:145-149`: SHA-256, first 4 bytes big-endian, `& 0x7FFF_FFFF`.
Exactly the rule used above. Between v0.6.0 and HEAD (a4cb358, 0.6.1-dev) only `Cargo.toml` and `Cargo.lock` differ.
This is the **Rust port**; the phone code uses the Java KeyVault 0.6.0 (`src/keymaster/pom.xml:33`), whose source we don't
have. The port's README says it matches Java (KV `README.md:3-6`, :20), and KeyMaster's Java test expects the same value
for alice (`IdentityPathsTest.java:31`). So the Java rule is confirmed by that value, not by reading its source.

**What the vault would allow for a separate device level [code, Rust port].** On MLS paths: at least five levels, the
first five hardened, and at level 4 the reserved bits 0 and the variant equal to the option, which is 0 for MLS
(KV `src/binding.rs:80`, :110-116). So the device can't go into the variant. Level 5 and extra levels after it aren't
restricted by this check. For M2.D3.

## 4. Upstream: several devices per account

### 4.1 Status

- "Multi-device ships": in every build and on by default since 0.18.0 (MDK `CHANGELOG.md:52`;
  `crates/marmot-app/src/config.rs:181`, :275). WN says the same (`src/whitenoise-linux/AGENTS.md:23-24`) and has the
  screens (`app/device_panes.odin`, `app/device_worker.odin:281`). [code/doc]
- Two upstream documents are behind the code: `docs/marmot-architecture/overview/current-state.md:194` ("device linking
  remains disabled") and `docs/explorations-of-multi-device.md`, which calls itself exploratory (:3) and says 5 leaves
  per account (:38). The code says 20 (`crates/traits/src/app_components/mod.rs:136`).

### 4.2 How it works

- **Model.** Each device is its own MLS client with its own leaf; all leaves carry the same Nostr identity.
  (`docs/explorations-of-multi-device.md:149-150` [doc]; leaf counting in `crates/cgka-engine/src/own_account_devices.rs:1123-1132` [code])
- **Device group.** A hidden group with only the account's own devices. Its state is the device list, the roster
  (`crates/marmot-app/src/client/device_group.rs:1-12`).
- **Linking.** Both screens show an emoji code and the users compare it. Holding the account key never counts as proof of
  a device (`crates/marmot-app/src/client/device_pairing.rs:5-18`). One admin commit in the device group adds the leaf and
  the roster entry (`crates/cgka-engine/src/link_device.rs:1-8`).
- **Existing chats.** The device that approved the link adds the new one to its chats, 10 per pass, for up to 7 days
  (`crates/marmot-app/src/client/linked_device_chats.rs:76`, :81). A non-admin may do this only if the chat
  requires `account-devices.v1` (`crates/cgka-engine/src/commit_class.rs:8-10`). New groups require it when all founders
  support it (`crates/cgka-engine/src/group_lifecycle.rs:410-419`). Older groups need one admin commit
  (`crates/cgka-engine/src/account_devices_activation.rs:1-8`).
- **Invitations.** Inviting an account adds **all** its usable devices in one commit (test
  `invite_adds_every_device_of_the_account_in_one_commit`, `crates/marmot-app/src/tests/multi_device_members.rs:235`).
- **Removal.** Any other device can remove a device: from the device group, its key package slot, and the chats that
  require `account-devices.v1`. In other chats an admin must do it (`crates/marmot-app/src/client/device_removal.rs:1-43`).
- **Offline.** Heartbeat every hour; marked inactive after 30 days, removed after 90 days
  (`device_heartbeats.rs:45`, :55; `device_inactivity.rs:69`, :73, both in `crates/marmot-app/src/client/`).

### 4.3 Keys: `AccountDeviceSignerBinding` and the duplicate-key rule

- `AccountDeviceSignerBinding` maps the Nostr identity to **one** MLS public key **in this database**
  (`crates/traits/src/storage.rs:1030-1047`; table keyed by identity,
  `crates/storage-sqlite/src/base/migrations/0002_account_device_signers.rs:8-11`). It is not a list of devices. With two
  computers, each has its own database and its own binding. [code]
- Our M1 branch `bind_external` refuses a changed key (`crates/cgka-engine/src/identity.rs:201-224`). So moving a computer
  from the null key to a device key needs a fresh account folder. [code]
- **One signature key can't appear on two leaves:**
  - OpenMLS refuses the commit: `DuplicateSignatureKey` (OML `openmls/src/group/public_group/validation.rs:299-303`), and
    the tree on joining (`openmls/src/group/public_group/mod.rs:175-179`). This is the fork's code. Upstream's OpenMLS
    (rev 6100df3f, MDK `Cargo.toml:54`) isn't in the workspace, but MDK maps the same error and its comments rely on it
    (`crates/cgka-engine/src/app_components.rs:3188`).
  - Is it an RFC rule? OpenMLS treats it as one: "Signature public key in proposals must be unique among proposals &
    members" (`ValSem101`, OML `book/src/message_validation.md:58` [doc]; rule id valn0111, `validation.rs:296`,
    `mod.rs:175-176`). **Yes, checked:** RFC 9420 section 7.3 requires `signature_key`
    and `encryption_key` to be unique among the members (`ref/rfc9420.txt:2154-2159`), and section 16.7 says they MUST be
    distinct (:5580-5584).
  - Upstream's own OpenMLS enforces it too: on adds (UOML `group/public_group/validation.rs:318-324`) and on the group's
    tree (UOML `group/public_group/mod.rs:213-217`).
  - An invite skips a device whose key is already in the group (`crates/cgka-engine/src/message_processor/send.rs:349-363`).
  - Key package selection keeps only the first candidate per signature key
    (`crates/nostr-directory/src/published_records.rs:625-631`).
  - The roster refuses two devices with one tag key (`crates/traits/src/app_components/device_roster.rs:219-226`). An MDK
    device's tag key is its MLS key (`crates/marmot-app/src/client/device_group.rs:353`).
- Consequence for two computers with today's phone: two key packages, same key, and only one gets invited. Linking them
  can't succeed. [analysis]

### 4.4 Key packages

- Each device publishes in its own slot (the Nostr `d` tag), and the roster names devices by slot (`device_group.rs`,
  `LinkedDevice.slot_id_hex`).
- Siblings also give each other single-use private key packages inside the device group, never published
  (`crates/cgka-engine/src/private_key_packages.rs:1-19`).
- The test identity's null-key packages on public relays (probably 2, STATUS M1.4) would still invite the null key under
  design a. For D2.

### 4.5 Own messages

- A device recognises its own sent messages by id **before** MLS decryption
  (`crates/cgka-engine/src/message_processor/ingest.rs:1248`; `message_processor/mod.rs:939`).
- A sibling's message comes from **another leaf**, so MLS treats it as a normal message from another member. Upstream
  needs no own-message decryption. [analysis]

### 4.6 Does it fit a NIP-46 + remote-MLS account? [analysis]

- Pairing messages are sealed and gift-wrapped to the own account (`crates/transport-nostr-adapter/src/pairing.rs:3-6`).
  The NIP-46 grants include kind 13 and nip44 (MDK `crates/marmot-app/src/nip46.rs:37-53`), so no new grant seems needed.
- I found no upstream code that refuses external-signer accounts for device groups. I also found no test that links one.
- The phone would get more `mls_sign` calls: device tags, hourly heartbeats, device-group messages and commits. While it
  is detached, these fail in the background and open the breaker. For D2.
- The per-device history key is a local private key, not on the phone (`crates/cgka-engine/src/history_key.rs:4-10`).

### 4.7 Where our M1 code carries `device_id`

| Step | Place | Value today |
|---|---|---|
| marker field | MDK `crates/marmot-account/src/home.rs:146` | null |
| first login writes the marker | `crates/marmot-app/src/runtime/mod.rs:9405` | **hard-coded `None`: the place to change** |
| key request | `runtime/mod.rs:9380-9382` | from the marker, so null at first login |
| signer | `crates/marmot-app/src/lib.rs:5538-5543`, `external_signer.rs:370` | from the marker |
| NIP-46 params | `crates/marmot-app/src/nip46.rs:989` | `""` = none, always the last param |
| km-bunker | KB `src/bunker.rs:384`, :405 | refuses non-empty |
| km-nostr-client | KA `crates/km-nostr-client/src/lib.rs:150` | hard-coded null |
| phone | NSH:201-209 | ignored |

## 5. Rene's side: shared leaf and bbeaf6ec

### 5.1 What the docs say about shared mode [doc]

- Every device is the same leaf. Only one should commit at a time (DOC `keyvault-mls-design.md:125-132`).
- Sending at nearly the same time can make messages undecryptable (:502-520; `key-management-overview.md:142-150`).
- Epoch secrets and ratchet state can't be derived from the mnemonic and must be stored and backed up
  (`key-management/account-creation-flow.md:475-479`). That limits the claim in `keyvault-mls-design.md:128` that any
  device can decrypt history and continue sessions.
- The docs say no device-to-device sync channel is needed, but only for the HPKE **index** (`keyvault-mls-design.md:313-317`).
  I found no description of how two devices share MLS group state.

### 5.2 What bbeaf6ec does [code]

- Adds the flag `allow_own_message_decryption`, default `false` (OML `openmls/src/tree/sender_ratchet.rs:41`, :50).
- With the flag, a message from the own leaf is no longer refused (`openmls/src/framing/validation.rs:112-116`), and the
  key comes from the own encryption ratchet (`openmls/src/tree/secret_tree.rs:341-365`).
- It works only if both computers already have the same epoch state. The commit doesn't provide that state.

### 5.3 What it doesn't cover

- **Commits from the shared leaf.** Computer B refuses A's commit: `OwnCommit`
  (OML `openmls/src/group/mls_group/staged_commit.rs:164-169`, :211-216). bbeaf6ec doesn't change that file. Removing the
  check wouldn't be enough: the new path secrets are encrypted to the other members, not to the committer's own leaf, so B
  can't compute the new epoch. [analysis from `ref/rfc9420.txt:2349-2356`; upstream's code comment says the same, UOML
  `group/mls_group/processing.rs:1108-1117`] After each commit by A, B needs A's new state.
- **Late messages.** An older generation fails with `TooDistantInThePast` (`secret_tree.rs:349-351`), and skipped
  generations are thrown away (:358-361). MDK allows 100 out-of-order messages for other senders
  (MDK `crates/cgka-engine/src/wire_format.rs:53`), but that tolerance doesn't apply here.
- **Sending at the same time.** Both computers take the next generation from their own copy (`secret_tree.rs:375-393`), so
  they can use the same one. Receivers then lose one of the two messages. The reuse guard makes a nonce repeat unlikely,
  not impossible. [`ref/rfc9420.txt:1780-1792`] Upstream describes the same problem for shared leaves
  (MDK `docs/explorations-of-multi-device.md:370-373`).
- **Welcomes.** In M1 the HPKE init keys are local and random, so only the computer that made the key package can join.
  Shared init keys would need the phone's HPKE methods, which were outside M1.

### 5.4 Use and upstream fit

- I found no code in `src/mdk`, `src/wn-kv-test` or `src/dwdc-whitenoise-linux` that turns the flag on. They only pin the
  version (for example `src/mdk/Cargo.lock:3284`).
- Upstream MDK uses openmls 0.9.0 at rev 6100df3f (MDK `Cargo.toml:54`); the fork is tagged v0.8.1-dwdc.4. Our M1 notes
  say bbeaf6ec doesn't apply to it as it is (`notes/m1-sequence-walkthrough.md:216`).
- Upstream looked at shared leaves (MLS Virtual Clients) and calls them "not a good baseline for Marmot today"
  (MDK `docs/explorations-of-multi-device.md:352-353`). It also says never to copy live MLS state between devices
  (:18-19, :386-393).

### 5.5 Upstream OpenMLS has its own shared-leaf feature (found 14 Dec, log 72)

Feature flag `virtual-clients-draft`, in the rev MDK pins. It implements the MLS Virtual Clients draft. [code]

- **Own messages:** a ratchet for the own leaf that can encrypt and decrypt, and **keeps skipped generations**
  (UOML `tree/dual_use_ratchet.rs:20-27`, :194-200). bbeaf6ec throws them away (5.3).
- **Commits from the shared leaf:** a sibling's commit is recognised and can be processed, if the sibling has the shared
  derivation material (UOML `group/mls_group/processing.rs:1077-1101`, :1434-1451). With bbeaf6ec it is refused.
- **Nonce reuse:** it has its own reuse-guard code (UOML `ciphersuite/reuse_guard.rs`); not read yet.
- **Unfinished:** the component id is temporary (UOML `components/vc_derivation_info.rs:34-39`) and the draft's
  `Signature Key` derivation is left for later (:45-46).
- **MDK doesn't use it:** no mention in its `.rs`, `.toml` or `.md` files; it enables only `extensions-draft`
  (MDK `Cargo.toml:54`). That flag doesn't pull it in: the dependency goes the
  other way (`ref/openmls-6100df3/openmls/Cargo.toml:92-101`, :116-127; log 73). So it is **off** in upstream's build. Upstream's
  opinion on the model is in 5.4.
- **Consequence [analysis]:** design b has two possible bases, bbeaf6ec and this one. Both still need the two computers to
  coordinate, and neither fits MDK as it is. M2.D3 must compare b in its stronger form too.

## 6. Not known

- The phone's installed build, and whether the Android app restores realms after a restart (not in our clone).
- `key-derivation.md`, the authority for the frozen paths, belongs to another folder, **`keymaster-wks`**:
  `keymaster/doc/X509.md:92`, :125 and :692 link to `../../keymaster-wks/doc/key-derivation.md`, so it would be
  `src/keymaster-wks/doc/key-derivation.md` here. Not in `src/`. Also named in KMC `Identity.java:13`,
  `IdentityPaths.java:12`, `Realm.java:46`, `RealmPaths.java:8`.
- net.h3 is not relevant to M2 (Eni, 14 Dec).
- Linking two NIP-46 accounts in upstream: no test found, not tried.
- Upstream's OpenMLS: only the parts cited as UOML were read. MDK `Cargo.lock:3703-3705` pins 0.9.0, rev
  6100df3fb1d8c3eeab53e349fcbd621f98c44fe2. Path on this laptop, recorded in M1 (`notes/m1-sequence-walkthrough.md:27`):
  `~/.cargo/git/checkouts/openmls-5f1d9effd259731d/6100df3`.

## 7. Questions for Rene

None now.
