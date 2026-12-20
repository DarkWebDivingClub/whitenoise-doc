# Raw key generation in detail: mnemonic to key bytes

**Status: reference (sections 3-10) and proposal (section 11).** Sections 3-10 describe the published standards,
checked against their official test vectors, and how the KeyVault applies them today according to
[keyvault-mls-design.md](keyvault-mls-design.md) and [key-management-overview.md](key-management-overview.md).
Section 11 fills in the exact derivation for the one-seat keys of
[0007-fix option A](../m2-multi-device/one-seat/0007-fix-self-path-secret.md) section 4.3: **proposed, not built**.
The KeyVault source (`Bip32KeyDerivator`, `Bip32KeyVault`) has **not** been checked yet: every such point is marked
[to confirm].

**Marks:** [std] from the named standard. [doc] from the KeyVault design docs. [to confirm] needs the KeyVault
source. [analysis] follows from the above, not tested. [proposed] a choice made here, to be agreed with KeyMaster.
[computed] worked out from a public test mnemonic, after reproducing the standards' own test vectors.

## 1. What this is

Every key KeyMaster uses today is **derived**, not generated at random: one mnemonic gives every key of every
protocol, and the same mnemonic always gives the same keys. This file follows one key from the words to the bytes,
step by step, and shows where the KeyVault's choices sit:

1. Mnemonic → 64-byte seed (BIP-39).
2. Seed → master key and chain code. This is where **the string on top** comes in: `"Bitcoin seed"` (BIP-32),
   `"ed25519 seed"` (SLIP-0010), `"Symmetric key seed"` (SLIP-0021).
3. Master → child → … → leaf, one hardened step per path level.
4. The KeyVault path: what each of the 5 levels encodes.
5. Leaf → the actual key: Ed25519, X25519, secp256k1 Schnorr.
6. Raw secrets that are not curve keys.
7. The proposed one-seat keys (section 11): every exact detail of the init keys, L' and ps0 in option A, with test
   vectors.

## 2. Abbreviations

| Short | What |
|---|---|
| **BIP-39** | Bitcoin Improvement Proposal 39: mnemonic words → seed |
| **BIP-32** | hierarchical deterministic (HD) keys for secp256k1 |
| **SLIP-0010** | SatoshiLabs Improvement Proposal 10: BIP-32 generalised to other curves, including Ed25519 |
| **SLIP-0021** | HD derivation of symmetric (raw, non-curve) keys |
| **HMAC-SHA512** | keyed hash, 64-byte output; the core of every step below |
| **k, c** | a node's private key (32 bytes) and chain code (32 bytes) |
| **i'** | a hardened index: `i + 2³¹` |
| **n** | the secp256k1 group order, `0xFFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141` |
| **leaf** | the 32-byte private key at the end of the path |
| **clamp** | RFC 7748 bit fixing: clear the low 3 bits, clear bit 255, set bit 254 |

## 3. Overview

```mermaid
flowchart TD
    W["mnemonic, 12 or 24 words"] -->|"BIP-39: PBKDF2-HMAC-SHA512, 2048 rounds"| S["seed, 64 bytes"]
    S -->|"HMAC-SHA512, key = the string on top"| M["master: k and c"]
    M -->|"44 hardened"| L1["purpose"]
    L1 -->|"coin type hardened"| L2["protocol"]
    L2 -->|"mangle(identity) hardened"| L3["identity"]
    L3 -->|"alg, variant, role hardened"| L4["algorithm"]
    L4 -->|"csprng, index hardened"| LF["leaf, 32 bytes"]
    LF -->|"RFC 8032"| ED["Ed25519 key: MLS signing"]
    LF -->|"SHA-512 and clamp, RFC 7748"| X["X25519 key: HPKE init and enc"]
    LF -->|"BIP-340"| SC["secp256k1 Schnorr key: Nostr"]
```

## 4. Step 1: mnemonic → seed (BIP-39)

**Words.** The mnemonic encodes 128 bits (12 words) or 256 bits (24 words) of entropy, drawn once at random when the
identity is created. The last word also carries a checksum: the first `entropy_bits / 32` bits of SHA-256(entropy).
Each word is 11 bits, an index into the 2048-word list [std: BIP-39].

**Seed.**

```
seed = PBKDF2(PRF        = HMAC-SHA512,
              password   = NFKD(mnemonic sentence),
              salt       = NFKD("mnemonic" || passphrase),
              iterations = 2048,
              length     = 64 bytes)
```

- The **passphrase** is optional (empty by default). A different passphrase gives a completely different seed, so a
  different set of keys. Whether KeyMaster uses one is [to confirm].
- The checksum is **not** an input: PBKDF2 takes the sentence as text. A wrong word still gives a seed, just the
  wrong one; only the checksum check catches typos.
- This is the **only random step in the whole chain**. Everything below is deterministic.

## 5. Step 2: seed → master key, "the string on top"

```
I = HMAC-SHA512(key = <string>, data = seed)
k_master = I[0:32]        c_master = I[32:64]
```

The `<string>` is a fixed ASCII text that names the scheme. It is **domain separation**: the same seed gives
unrelated trees for different schemes, so a key from one can never be confused with a key from another.

| String | Standard | Used for | Extra rule |
|---|---|---|---|
| `"Bitcoin seed"` | BIP-32 | secp256k1 keys | `k_master` must be in `1 … n-1`, else the seed is invalid |
| `"ed25519 seed"` | SLIP-0010 | Ed25519 keys | none: any 32 bytes are a valid Ed25519 seed |
| `"Nist256p1 seed"` | SLIP-0010 | NIST P-256 keys | retry with `I` as data if `k_master` is not in `1 … n-1` |
| `"curve25519 seed"` | SLIP-0010 | X25519 keys | none; hardened only, like Ed25519 |
| `"Symmetric key seed"` | SLIP-0021 | raw symmetric keys | the key is the **second** half of each node (section 9) |

**KeyVault:** the docs describe "BIP-32 hierarchical derivation" for all protocols, Ed25519 included, built on
bitcoinj [doc]. That points to **`"Bitcoin seed"` for every tree, Ed25519 too**, not SLIP-0010's `"ed25519 seed"`
[to confirm].

## 6. Step 3: one hardened step per level

KeyVault hardens every level [doc]. A hardened step uses the **private** parent key, so a leaked public key or chain
code reveals nothing about siblings or the parent.

### 6.1 BIP-32 (secp256k1)

```
I        = HMAC-SHA512(key = c_parent, data = 0x00 || ser256(k_parent) || ser32(i + 2³¹))
k_child  = (parse256(I[0:32]) + k_parent) mod n
c_child  = I[32:64]
```

Invalid (skip to the next index) if `parse256(I[0:32]) ≥ n` or `k_child = 0`. The chance is below 2⁻¹²⁷ [std: BIP-32].

### 6.2 SLIP-0010 for Ed25519

```
I        = HMAC-SHA512(key = c_parent, data = 0x00 || k_parent || ser32(i + 2³¹))
k_child  = I[0:32]            (no addition, no mod n)
c_child  = I[32:64]
```

Hardened only: SLIP-0010 has no non-hardened step for Ed25519 [std: SLIP-0010].

### 6.3 The difference that matters

| | BIP-32 | SLIP-0010 Ed25519 |
|---|---|---|
| Master string | `"Bitcoin seed"` | `"ed25519 seed"` |
| Child key | `I_L + k_parent mod n` | `I_L` |
| Non-hardened steps | yes | no |
| Can fail | yes, negligibly | never |
| Same mnemonic, same path | **different leaf** | **different leaf** |

Both are secure for Ed25519: the leaf is 32 unpredictable bytes either way. The difference is **compatibility**: a
tool that follows SLIP-0010 (most HD wallets for Ed25519 chains) derives different keys from the same mnemonic and
path than a BIP-32 implementation would. Section 10.3 shows both for one path.

## 7. Step 4: the KeyVault path

```
m / 44' / coin_type' / identity' / algorithm' / config'
```

| Level | Bits | Encoding | MLS signing key | MLS HPKE key #3 |
|---|---|---|---|---|
| purpose | 31 | fixed 44 | `44'` | `44'` |
| coin_type | 31 | protocol number: MLS 1242, Nostr 1237 | `1242'` | `1242'` |
| identity | 31 | `mangle(identity string)` | `1955269225'` | `1955269225'` |
| algorithm | 31 | `alg << 16 \| variant << 8 \| role` | `ED25519(1), 0, SIGN(0)` = `65536'` | `ED25519(1), 0, HPKE(1)` = `65537'` |
| config | 31 | `csprng << 24 \| index` | `0, 0` = `0'` | `0, 3` = `3'` |

[doc], with the numbers [computed].

**mangle:** the first 4 bytes of SHA-256(identity string), big-endian, top bit cleared:

```
mangle("alice@atlanta.com") = SHA-256("alice@atlanta.com")[0:4] & 0x7FFFFFFF = 0x748B0A69 = 1955269225
```

This matches the value `0x748b0a69` in [keyvault-mls-design.md](keyvault-mls-design.md) [computed]. Two identity
strings collide with probability 2⁻³¹ per pair; a collision would give two identities the same keys [analysis].

**Device-bound mode** changes only the identity string: `mangle("alice@atlanta.com:cpu_xyz")` [doc].

**The `csprng` field** (7 bits) is named in the docs but its use is not described [to confirm]. Whatever it does,
it is fed from the leaf, so it is deterministic too.

## 8. Step 5: leaf → the actual key

### 8.1 Ed25519 (MLS signing key) [std: RFC 8032 §5.1.5]

```
h      = SHA-512(leaf)                    64 bytes
a      = clamp(h[0:32])                   the secret scalar, little-endian
prefix = h[32:64]                         mixed into every signature nonce
A      = a · B                            B = the Ed25519 base point
public key = encode(A)                    32 bytes: y-coordinate, sign of x in the top bit
```

The leaf itself is the "private key" in RFC 8032's sense; `a` is never stored.

### 8.2 X25519 (HPKE init and enc keys) [std: RFC 7748]

KeyVault uses the **same** leaf construction for X25519: "SHA-512 hash with clamping" [doc]:

```
a          = clamp(SHA-512(leaf)[0:32])   the same scalar as 8.1
public key = a · 9                        the Curve25519 base point, u = 9
           = the Montgomery form of A:    u = (1 + y) / (1 - y) mod 2²⁵⁵ - 19
```

So an X25519 public key from the HPKE branch could be checked against an Ed25519 public key from the same leaf
[computed: section 10.3]. The roles keep them apart: `SIGN` and `HPKE` are different paths, so different leaves, so
no key is used both to sign and for key agreement.

### 8.3 secp256k1 Schnorr (Nostr) [std: BIP-340]

```
d' = parse256(leaf)                      must be 1 … n-1
P  = d' · G
d  = d'       if P.y is even,   n - d' otherwise
public key = x(P)                        32 bytes, "x-only"
```

## 9. Raw secrets that are not curve keys

Some secrets are just 32 bytes, with no curve: a symmetric key, or ps0 in option A of
[0007-fix](../m2-multi-device/one-seat/0007-fix-self-path-secret.md). Taking them from a curve branch works but mixes
key types. There are two standard-shaped ways:

1. **A raw root of its own, derived like SLIP-0010** (the choice of option A, section 11): a master string of its own
   and the SLIP-0010 hardened step; the value is the left half of the last node. It keeps numeric indices, so the
   commit hash can be spread over path levels.
2. **SLIP-0021** [std], shown here for comparison:

```
master = HMAC-SHA512(key = "Symmetric key seed", data = seed)
child  = HMAC-SHA512(key = parent[0:32], data = 0x00 || label)      label is a text, e.g. "MLS"
key    = node[32:64]
```

- Children are named by **labels**, not numbers, so a path reads like `m/"MLS"/"one-seat"`.
- The key is the **second** half of a node; the first half only derives children. Handing out a key reveals nothing
  about its children.

SLIP-0021 names children by text labels, which suits fixed purposes ("MLS", "one-seat") but not a 256-bit hash.

**In option D, ps0 is not derived at all.** It is drawn from the OS random generator on the phone and stored briefly
([0007-fix-option-d](../m2-multi-device/one-seat/0007-fix-option-d.md) section 6), so the seed alone computes no ps0.

| Value | Today [doc] | Option A (section 11) [proposed] | Option D |
|---|---|---|---|
| MLS signing key | `…/ED25519\|0\|SIGN'/0'`, BIP-32 [to confirm], RFC 8032 | unchanged | unchanged |
| HPKE init keys | `…/ED25519\|0\|HPKE'/N'`, converted from Ed25519 | `…/1'/N'` on the SLIP-0010 curve25519 root | as A or today |
| Leaf key L' | random on the device | `…/2'/g'/h_1'/…/h_8'`, curve25519 root | as A, or the next derived key |
| ps0 | random on the device | `…/3'/g'/h_1'/…/h_8'`, raw root | **random** on KeyMaster, stored briefly |
| Nostr key | `m/44'/1237'/…`, BIP-32, BIP-340 | unchanged | unchanged |

## 10. Worked example

**Never use this mnemonic for real keys.** It is the public BIP-39 test mnemonic; anyone can derive these keys.

```
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
```

### 10.1 Checks against published vectors

Before computing anything else, the values below were reproduced [computed]:

| Vector | Value checked |
|---|---|
| BIP-39, the mnemonic above, passphrase `TREZOR` | seed `c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553…` |
| BIP-32 test vector 1, seed `000102…0f` | master k `e8f32e72…8436b35`, c `873dff81…37d508` |
| SLIP-0010 Ed25519 test vector 1, seed `000102…0f` | master k `2b4be7f1…eb19e7`, `m/0'` k `68e0fe46…ade7a3`, public `8c8a13df…5d350c` |
| mangle | `mangle("alice@atlanta.com") = 0x748B0A69` |

### 10.2 Seed (no passphrase)

```
5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1
9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4
```

### 10.3 MLS signing key, path `m/44'/1242'/1955269225'/65536'/0'`

| Step | BIP-32 (`"Bitcoin seed"`) | SLIP-0010 (`"ed25519 seed"`) |
|---|---|---|
| master k | `1837c1be8e2995ec11cda2b066151be2cfb48adf9e47b151d46adab3a21cdf67` | `560f9f3c94558b6551928bb781cf6092c6b8800b4fc544af2c9444ed126d51aa` |
| `44'` | `cd46049fb82a4fccbd967c5234e61152f4df87d01d1ef833420814c67ee4b7ea` | `707ac40870131063f58076f2f3f4e05c660c0e7e0de6f57ec6238a32b513a0c5` |
| `1242'` | `fcd766eebf82eba0634e62e6615e3d18b4dae68f883d7fd6a3e46525327f4a23` | `bb22f2378b759643c5c9e2a95abb3f3a1e47cce37e334ce4c1786a412be18502` |
| `1955269225'` | `c7fd9a2347bd6cb304e6e7adea9445d1cd3ef620266f248af844187154d63469` | `8ff7a9fcc1ec6d1d85aec5478bfeb39aa392efb987040bb6739c85d4fc3c4fdb` |
| `65536'` | `a431afa7bbcded3ee9a0adf7d0e465084d911befbb1ce55405e0d11b0b65ab84` | `c1a0e23a1db688290f7291f198e56952481d71357746d869146f9337fc05d14c` |
| `0'` = **leaf** | `e38ca01ec73a6ae141a11f68859ec4729d875bed83d7d98bcbaa3078558a1bb1` | `abd1e9b90f1fadea2f5cc9a2ce87d057a7a3cf00fc899401c6478d934dc7cef9` |
| SHA-512(leaf)[0:32] | `8dcad33567732b8c51eef145271cfe6e1d4cedd7977b09bbb5d4cfe80cc1c143` | `a4b608682313d5ac804ebffb101f15218c669d47bc12e6c457ae7b19fea38937` |
| clamped `a` | `88cad33567732b8c51eef145271cfe6e1d4cedd7977b09bbb5d4cfe80cc1c143` | `a0b608682313d5ac804ebffb101f15218c669d47bc12e6c457ae7b19fea38977` |
| **Ed25519 public** | `4ca19f1c0e26bf943e0719303180276f9e420a4a489427696320db975d5369df` | `b83f941bb7609777358135b6415048a60a30c4546ec2acca235a31d3a0cdb515` |
| X25519 public, same leaf | `4413ddab440d07620c87d6cf6c30ed998035055c51a57eaaae1038b827623e67` | `f3509bc27ca7b3a35b94608b11e38effff816a158cdbe5d39510bf823ada2d4b` |

The X25519 public key in the BIP-32 column equals the Montgomery form of the Ed25519 public key above it, as section
8.2 says [computed]. (The X25519 row is shown for the same leaf only to check that; the real HPKE keys sit on the
`HPKE` role, section 10.4.)

**To confirm against KeyVault:** derive the MLS signing public key for this mnemonic and identity. If it is
`4ca19f1c…5369df`, KeyVault uses BIP-32 with the leaf as Ed25519 seed; if `b83f941b…cdb515`, SLIP-0010; anything
else means another step differs (for example a passphrase, or a different leaf-to-key rule).

### 10.4 HPKE key #3, path `m/44'/1242'/1955269225'/65537'/3'` (BIP-32)

```
leaf          5c3a2f505ce347768954ab806e8d79c85f526fcd27d742459d3c9c02007bd877
X25519 public f4e84da37516d664e5a10c3f07593b204e10a85d9e9f65aee52bfa3ba29b2f26
```

### 10.5 SLIP-0021, path `m/"MLS"/"one-seat"`

```
master key    c375d231c07e3758c13e7b1f823798b2c60648d34e91377c0152cf48b84b4f60
MLS/one-seat  48cac2820b5e421d5912b0b78b1e4e356ca478117c3af9bfbf7e62fbb9051398
```

### 10.6 How the values were computed

With a local script, not part of this repository, that first reproduces the published test vectors of BIP-39,
BIP-32, SLIP-0010 (Ed25519 and curve25519) and RFC 9180 (A.1), then computes the values in this file. Any
implementation can be checked against the values directly.

## 11. Proposed: the one-seat keys of option A

[0007-fix](../m2-multi-device/one-seat/0007-fix-self-path-secret.md) section 4.3 fixes the shape: init keys, L' and
ps0 on Alice's 1242 tree, X25519 keys from the SLIP-10 curve25519 root, ps0 from a raw root of KeyVault's own, the
commit hash h spread over 8 hardened levels. This section fills in every remaining detail, so that KeyMaster, the dev
vault (`sa-daemon`) and MDK can implement it independently and check each other with the vectors in 11.7. Everything
here is [proposed] unless marked otherwise.

### 11.1 The three roots

| Root | Master string (ASCII, no terminator) | Child step | Value at the end of the path | Used for |
|---|---|---|---|---|
| Ed25519 | unchanged from today [to confirm, section 5] | unchanged | unchanged | role 0: signing key S |
| **curve25519** | `"curve25519 seed"` (SLIP-0010) [std] | SLIP-0010 hardened step: `k_child = I[0:32]` (section 6.2) | `k`: the X25519 private key, clamped when used (RFC 7748) | role 1: init keys; role 2: L' |
| **raw** | `"KeyMaster raw seed"` | the same SLIP-0010 hardened step | `k`: **ps0**, 32 bytes, used as is | role 3: ps0 |

- **Why a string of its own for ps0:** SLIP-0010 defines no raw curve. A separate string makes the raw tree unrelated
  to every curve tree, so a ps0 can never equal a private key of another branch, even at the same numeric path.
- **Why the left half:** it is the rule of every SLIP-0010 curve, so all three roots run the same code. The right half
  is the chain code and never leaves the vault.
- **No public key for ps0:** nothing on the raw root is a curve point.

### 11.2 Paths

All levels hardened (`'`), every index below 2³¹.

| Role | Root | Path | Depth |
|---|---|---|---|
| 0 sign | Ed25519 | `m/44'/1242'/mangle(id)'/0'/0'` (unchanged) | 5 |
| 1 init | curve25519 | `m/44'/1242'/mangle(id)'/1'/index'` | 5 |
| 2 leaf (L') | curve25519 | `m/44'/1242'/mangle(id)'/2'/g'/h_1'/h_2'/h_3'/h_4'/h_5'/h_6'/h_7'/h_8'` | 13 |
| 3 path (ps0) | raw | `m/44'/1242'/mangle(id)'/3'/g'/h_1'/h_2'/h_3'/h_4'/h_5'/h_6'/h_7'/h_8'` | 13 |

- `mangle(id)` as in section 7.
- The role level is the plain number 0-3, as in 0007-fix. Today's design writes this level as
  `alg << 16 | variant << 8 | role` (section 7); which form KeyVault keeps is open (section 13).
- **Limits:** `0 ≤ index < 2²⁴` and `0 ≤ g < 2²⁴`, as in 0007-fix section 4.3.

### 11.3 The commit hash h and its 8 indices

```
proposals_hash = SHA-256( proposals )
h              = SHA-256( "KeyMaster MLS one-seat v1" || GroupContext[N] || proposals_hash )
x              = h >> 8                         h read as a 256-bit big-endian number; the last 8 bits are dropped
h_j            = (x >> (31 · (8 - j))) & 0x7FFFFFFF        for j = 1 … 8
```

- `proposals` is the `ProposalOrRef` vector of the Commit, TLS-serialized with its length prefix, exactly as it
  appears in the Commit. A commit without proposals (a self-update) hashes the single byte `0x00`.
- `GroupContext[N]` is the TLS-serialized group context of the epoch the commit is made **from** (RFC 9420 §8.1),
  as in 0007-fix section 4.1.
- The concatenation needs no separators: the label is fixed, `GroupContext` is self-delimiting (every variable field
  has a length prefix), and `proposals_hash` is always 32 bytes.
- `h_1` holds the **most significant** 31 bits of h. Together the 8 indices carry the first 248 bits of h.
- SHA-256 for every hash: KeyMaster accepts only the SHA-256 suites 0x0001 and 0x0003 (0007-fix section 4.3), where
  the suite hash is SHA-256 too.

### 11.4 From the leaf to the values

| Value | How | Size |
|---|---|---|
| init key #N, private | `k` at role 1, index N; clamped by X25519 when used | 32 bytes, never leaves the vault |
| init key #N, public | `X25519(clamp(k), 9)` | 32 bytes |
| L' private | `k` at role 2 | 32 bytes, never leaves the vault |
| L' public | `X25519(clamp(k), 9)` | 32 bytes, the `encryption_key` of Alice's new leaf |
| ps0 | `k` at role 3, unchanged | 32 bytes, the only exported secret |

### 11.5 Methods 12 and 13

Byte fields use the same encoding as the existing 11 methods. The prototype uses hex, the KeyMaster spec base64
(`signing-agent-api.md`, "Wire encoding note"); one choice for all 13 methods [open].

**12. `mls_derive_commit_secrets`**

| Parameter | Type | Check |
|---|---|---|
| `mls_pubkey` | 32 bytes | an identity this device may use |
| `suite` | uint16 | 0x0001 or 0x0003 |
| `group_context` | bytes, TLS-serialized | parses as a GroupContext; its `cipher_suite` equals `suite` |
| `proposals_hash` | 32 bytes | length only |

| Result | Type | Value |
|---|---|---|
| `generation` | uint32 | the current g |
| `commit_hash` | 32 bytes | h, computed by KeyMaster (11.3) |
| `path_secret` | 32 bytes | ps0 at `…/3'/g'/h_1'/…/h_8'` |
| `leaf_hpke_pub` | 32 bytes | L' public at `…/2'/g'/h_1'/…/h_8'` |

**13. `mls_leaf_decap`**

| Parameter | Type | Check |
|---|---|---|
| `mls_pubkey` | 32 bytes | an identity this device may use |
| `generation` | uint32 | not above the current g |
| `commit_hash` | 32 bytes | length only |
| `enc` | 32 bytes | an X25519 public key; refuse an all-zero DH result |

KeyMaster derives L' at `…/2'/generation'/h_1'/…/h_8'` (the indices from `commit_hash` as in 11.3) and returns the
DHKEM `shared_secret` of RFC 9180 §4.1, DHKEM(X25519, HKDF-SHA256):

```
dh            = X25519(L'.private, enc)
kem_context   = enc || L'.public
suite_id      = "KEM" || 0x0020
eae_prk       = HKDF-Extract(salt = "", ikm = "HPKE-v1" || suite_id || "eae_prk" || dh)
shared_secret = HKDF-Expand(eae_prk, info = 0x0020 || "HPKE-v1" || suite_id || "shared_secret" || kem_context, L = 32)
```

The client continues with the HPKE key schedule and AEAD as for any HPKE ciphertext.

- **Older generations:** a leaf made at generation g stays Alice's leaf key until her next commit, also after g is
  raised. Method 13 therefore accepts any `generation` up to the current g, for allowed devices only.
- **The `commit_hash` is not checked against anything:** KeyMaster can't know which commits exist. That is safe: the
  device only gets a DH result for a key it can already use, and a removed device gets no answer at all.

### 11.6 What KeyMaster must refuse

| Case | Reason |
|---|---|
| A device not allowed for the identity | lock-out (0007-fix section 7) |
| `suite` other than 0x0001 or 0x0003 | other suites need other hashes or curves |
| `group_context` that doesn't parse, or whose `cipher_suite` is not `suite` | the hash input must be exactly what the commit signs |
| `generation` above the current g | no keys exist there yet |
| Export from any node other than a full-depth role-3 node | nothing above a single ps0 leaves the vault |
| Export of any private key on roles 0, 1 or 2 | only public keys and DH results leave the vault |

### 11.7 Test vectors

The test mnemonic of section 10, no passphrase, identity `alice@atlanta.com` (`mangle` = 1955269225). Before these values,
the computation reproduced the SLIP-0010 curve25519 test vector 1 (master k `d70a59c2…0cd92c`, c `77997ca3…710768`) and the RFC
9180 A.1 DHKEM shared secret (`fe0e18c9…2ea1fc`) [computed].

**Init key #3** (role 1), path `m/44'/1242'/1955269225'/1'/3'`:

```
private   20c91b80fb61d70d096784cfb819ccf7583bd7f80b7565beaca8bd75b7f27d19
public    721e72b854019c5749a045e8c975f2fa1f94c656227c32aebf9c9725aa73ae1c
```

**A commit on a synthetic GroupContext** (version 1, suite 0x0001, `group_id` = 16 × `0x11`, epoch 5,
`tree_hash` = 32 × `0x22`, `confirmed_transcript_hash` = 32 × `0x33`, no extensions), with no proposals:

```
group_context   0001 0001 10 11111111111111111111111111111111 0000000000000005
                20 2222222222222222222222222222222222222222222222222222222222222222
                20 3333333333333333333333333333333333333333333333333333333333333333
                00
proposals       00
proposals_hash  6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d
h               785c0a84d6dd38aa83577f5e60474adc266f12af313498c8b63c9eaf446e5844
h_1 … h_8       1009648962, 901205546, 1349185515, 1711568045, 1630763157, 1019531875, 292321597, 793013848
```

| | g = 0 | g = 1 (after a lock-out) |
|---|---|---|
| L' private | `80448d996529b03410ffc51b34a4e9454ca93bddde7ba463247789677532587e` | `780cf8b9cbadc3d7af3d89b1e1bf7761346a80acf46879ded59a8f4ee13384c1` |
| L' public | `10e6e29faaebe4ab05aa113ffdd5c86b943727d4ee3684f1561f77013e344804` | `3a4d2a86ff0e5723dbeb7e122ba744daaa69e1f20b39b8ab298aaa4dff126a2f` |
| ps0 | `ce1a99a9ed4bb91e5c3c80603a40a4ec60d804a1c5f5f2b9560411bde5ffe84d` | `3df97ff67b4f3a5694b4ce143331ebb01779bf21eabbf258b425dafe790b2d9a` |

**Method 13** with g = 0 and an ephemeral private key `000102…1f` on the sender's side:

```
enc            8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f
dh             eec44a46ed174b2375df77ec014d54cfa3cdf529d2847fd3484b2b347f8d1355
shared_secret  028b03b187d8862dfb2df67980ea600d8078823e2dd13df9a6d18aa04885ce3f
```

The sender computes the same `dh` from its ephemeral key and L' public (checked when computing).

## 12. Requirements this gives for KeyMaster

| ID | Requirement | Why |
|---|---|---|
| KG-1 | Document which master string each tree uses: today's Ed25519 tree, `"curve25519 seed"`, `"KeyMaster raw seed"` | the keys depend on it; other implementations must match |
| KG-2 | Publish test vectors for every branch (seed, path, value, public key), like sections 10 and 11.7 | lets MDK, km-bunker and the dev vault check they derive the same keys |
| KG-3 | Keep every level hardened | a leaked value or chain code must not reveal its parent or siblings |
| KG-4 | Keep signing, init, leaf and path keys on different roles | no key is used for two purposes |
| KG-5 | Derive X25519 keys (roles 1 and 2) on the SLIP-0010 curve25519 root, not by converting Ed25519 keys | the standard derivation; one breaking release with republished KeyPackages (0007-fix section 4.3) |
| KG-6 | Derive ps0 on a raw root with a master string of its own; export only full-depth role-3 values | keeps raw secrets apart from every key tree |
| KG-7 | Compute h and its indices exactly as in 11.3, inside KeyMaster | MC1 and MC2 must get the same values; the device can't choose the path |
| KG-8 | Refuse the cases of 11.6 | lock-out, suite limits, no private key export |
| KG-9 | Return the DHKEM `shared_secret` from method 13, never the L' private key | no MLS private key in the White Noise process |
| KG-10 | Keep g in the identity metadata, never lower it, answer method 13 for any g up to the current one | lock-out without breaking current leaves |
| KG-11 | Say whether a BIP-39 passphrase is used | it changes every key |
| KG-12 | For option D only: draw ps0 from the OS random generator (for example Android `SecureRandom`), never derive it | the seed must not reveal it |

## 13. Open questions

- Which master string the KeyVault uses for the Ed25519 branch today, and whether the leaf is used directly as the
  Ed25519 seed [to confirm: `Bip32KeyDerivator`, `Bip32KeyVault`; section 10.3 gives the expected values for both].
- Whether the role level stays the `alg|variant|role` encoding of section 7 or becomes the plain role number of 11.2
  [open]. The vectors in 11.7 use the plain number; with the encoding, every value changes.
- The master string of the raw root: `"KeyMaster raw seed"` is a proposal [open].
- One byte encoding (hex or base64) for all methods [open].
- What the 7-bit `csprng` field of level 4 does [to confirm].
- Whether a BIP-39 passphrase is used [to confirm].
- `signing-agent-api.md` gives Nostr as coin type 1241, the other key-management docs as 1237 (1241 = WireGuard);
  one of them is out of date [to confirm].

## 14. References

| | |
|---|---|
| BIP-39 | Mnemonic code for generating deterministic keys |
| BIP-32 | Hierarchical Deterministic Wallets |
| BIP-340 | Schnorr Signatures for secp256k1 |
| SLIP-0010 | Universal private key derivation from master private key |
| SLIP-0021 | Hierarchical derivation of symmetric keys |
| RFC 8032 | Edwards-Curve Digital Signature Algorithm (EdDSA), §5.1.5 key generation |
| RFC 7748 | Elliptic Curves for Security (X25519), §5 clamping |
| RFC 9180 | Hybrid Public Key Encryption (HPKE), used by MLS; §4.1 DHKEM, A.1 test vector |
| RFC 9420 | The Messaging Layer Security (MLS) protocol; §8.1 GroupContext, §2.1.2 variable-size vectors |
