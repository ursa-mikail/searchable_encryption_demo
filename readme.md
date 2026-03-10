# Searchable Encryption Demo

A Python and Go implementation of glob matching over field-level encrypted data, based on [Piiano Vault's](https://www.piiano.com/) approach. The database never sees plaintext. Search still works.

---

## The problem it solves

When you encrypt a database column, every stored value becomes an unreadable blob of bytes. A query like:

```sql
SELECT * FROM users WHERE name LIKE '%Johnson%'
```

fails completely — the database is comparing your search string against encrypted garbage, not names.

The naive fix — decrypt everything first, then search — defeats the entire point of encrypting the column. If you decrypt the whole table to answer every query, an attacker who compromises the database at the wrong moment sees all the plaintext.

This demo implements a different approach: a **searchable index** that lets you find matching records without ever sending plaintext to the database. The database stores only encrypted blobs and returns only encrypted blobs. All decryption happens in a separate trusted service called **Vault**.

---

## Background concepts

Before the walkthrough, here is plain-language grounding for every term used throughout this document. Read this section first — the walkthrough assumes all of it.

---

### Vault and Database — the two-component model

The system is split into exactly two components:

**Vault** is a trusted backend service. It is the only component that holds encryption keys. It performs all encryption, decryption, and search logic. It keeps a copy of the search index in its own memory. It trusts nobody else and shares keys with nobody.

**Database** is an untrusted store. It holds encrypted blobs and nothing else. It has no keys. It cannot read any value it stores. If an attacker compromises the database, they get only ciphertext — no plaintext, no keys, no usable index data.

In this codebase, `Backend` is Vault and `Database` is the database. They communicate over a defined interface — the database only ever receives encrypted bytes and only ever returns encrypted bytes.

---

### Encryption keys — what they are and where they come from

An encryption key is a secret random sequence of bytes. When you encrypt data with a key, the result looks like random noise to anyone who does not have that key. When you decrypt with the same key, you get the original data back.

In this system, Vault generates all keys randomly at startup using a cryptographically secure random number generator. They are never derived from passwords or stored in the database. The database never sees them.

**How many keys are there, and why?**

This system uses *separate keys for every column and every purpose*. If you have two columns — `name` and `email` — you get:

```
name column:
  ecb_key_name    ← AES-ECB key for encrypting name Bloom filters
  gcm_key_name    ← AES-GCM key for encrypting name field values
  hmac_key_name   ← HMAC key for name exact-match lookups

email column:
  ecb_key_email   ← AES-ECB key for encrypting email Bloom filters
  gcm_key_email   ← AES-GCM key for encrypting email field values
  hmac_key_email  ← HMAC key for email exact-match lookups
```

That is 6 keys for 2 columns. These are all stored only inside Vault.

**Why separate keys per column?**

If one key were used for all columns, an attacker who somehow observed a pattern in one column's encrypted data could cross-reference it against another column. Separate keys mean each column's ciphertexts are completely independent — a pattern in `name` data reveals nothing about `email` data, even if both columns contain the same plaintext value.

**Why separate keys per purpose (ECB, GCM, HMAC) within the same column?**

Each key type is mathematically designed for a specific use. Using the same key for two different cryptographic algorithms can create subtle vulnerabilities where operations on one "bleed through" into the other. Keeping them separate is a standard cryptographic hygiene practice.

All of these keys together are bundled in the code under a `FieldConfig` object — one per column.

---

### AES-ECB — what it is and how it works here

AES (Advanced Encryption Standard) is a widely-used block cipher. A block cipher takes a fixed-size chunk of data (a "block") and scrambles it into an unreadable fixed-size output using a key. AES uses 128-bit (16-byte) blocks.

**ECB** (Electronic Codebook) is the simplest mode of AES. You feed it a block of data and a key, and it produces an encrypted block. That's it — no other inputs.

```
AES_ECB_encrypt(16-byte input, 16-byte key) → 16-byte output
AES_ECB_decrypt(16-byte input, 16-byte key) → 16-byte output
```

The Bloom filter in this system is exactly 128 bits = 16 bytes, so it fits in one AES block with no padding needed. This makes ECB a natural fit.

**ECB's key property:** It is *deterministic*. The same input + the same key always produces the same output. Encrypt the same Bloom filter twice with the same key, and you get identical ciphertext both times. This is a known weakness of ECB (two identical inputs are visible as two identical ciphertexts) but it is an accepted trade-off here — explained further in Step 1.5.

---

### AES-GCM — what it is and how it works here

**GCM** (Galois/Counter Mode) is a more sophisticated mode of AES used for encrypting actual field values. It has two important differences from ECB:

1. **It requires a nonce** — a random 12-byte value that is generated fresh for each encryption. The same plaintext encrypted twice with the same key produces different ciphertexts because the nonce differs. This prevents an attacker from detecting that two rows contain the same value.

2. **It produces an authentication tag** — a 16-byte checksum that proves the ciphertext was not tampered with. If anyone modifies the ciphertext, decryption fails.

```
nonce      = random 12 bytes (new every time)
ciphertext = nonce + AES_GCM_encrypt(plaintext, nonce, key) + 16-byte auth tag
```

The nonce is prepended to the ciphertext so that the decryptor can find it later:

```
nonce      = ciphertext[:12]
plaintext  = AES_GCM_decrypt(ciphertext[12:], nonce, key)
```

AES-256-GCM means AES-GCM with a 256-bit (32-byte) key, which is the strongest standard key length.

---

### Nonce — what it is and why it matters

A **nonce** (Number used ONCE) is a random value that is generated fresh for every encryption operation. It is not a secret — it is stored alongside the ciphertext — but it must never be reused with the same key.

Without a nonce (as in ECB), encrypting the same value twice always produces the same ciphertext. An attacker watching the database can see that `row 5` and `row 12` have identical ciphertext and conclude they contain the same value — even without knowing what that value is.

With a fresh nonce each time (as in GCM), the ciphertext for the same value looks completely different on every encryption. The attacker learns nothing from seeing two identical ciphertexts because it never happens.

---

### Salt — what it is and why it matters

A **salt** is a random value mixed into a hash or key derivation so that the same input produces different outputs in different contexts.

Without salt: `hash("johnson") = 0xabc123` — always the same, everywhere, for every deployment.

With salt: `hash(salt + "johnson") = 0x9f34d1` for one deployment, `0x2a81cc` for another, `0xe50032` for a third. Same input, different outputs depending on the salt.

In this system, salt is used when building Bloom filters. Without salt, the Bloom filter for `"johnson"` would always produce the same bitmask regardless of which column or deployment it belongs to. An attacker with data from two different systems could compare Bloom filters across them. Salt prevents this.

---

### Deployment salt and per-column salt — the two levels

This system uses salt at two levels:

**Deployment salt:** A single random 16-byte value generated when Vault starts up. It is unique to this installation. No two deployments share the same deployment salt (unless someone deliberately copies it, which would be a misconfiguration).

**Per-column salt:** Each column needs its own salt so that `"johnson"` in the `name` column and `"johnson"` in the `email` column produce different Bloom filters. But you don't want to store a completely independent random salt per column — that's harder to manage.

Instead, the per-column salt is *derived* from the deployment salt using XOR:

```
per_column_salt = deployment_salt XOR sha256(column_name)[:16]
```

XOR (exclusive OR) is a bitwise operation: for each pair of bits, the output is 1 if the bits differ, 0 if they match. It has a useful property: XORing the same value twice cancels out. Here it is used purely as a mixing operation — combining the deployment salt with a hash of the column name to produce a value that is unique to both this deployment and this column.

---

### HMAC — what it is and why it matters

**HMAC** (Hash-based Message Authentication Code) is a way of computing a fixed-size fingerprint of a piece of data using a secret key. It is like a hash, but only someone with the key can verify or reproduce it.

```
HMAC_SHA256(key, "alice johnson") = 0xc5c0217630572f1c...   (always the same for same key+input)
```

HMAC is deterministic — the same key + the same input always produces the same output. This makes it useful as a blind index for exact-match lookups: hash the query with the key, look up that hash, find the matching UID, fetch and decrypt only that row.

HMAC does not protect the data against an attacker who can observe the HMAC values in Vault memory, but since Vault is trusted and the HMAC values never leave Vault, this is acceptable.

---

### What "opaque" means from the database's perspective

Throughout this document, the database is described as receiving "opaque blobs." This means the database stores sequences of bytes that it has no ability to interpret — like receiving a sealed envelope. The database can store the envelope, retrieve it by address (UID), and return it, but it cannot open it, read what's inside, or even tell whether two envelopes contain the same letter.

This is the core security property: a compromised database gives an attacker nothing useful.

---

### Why a separate sync step exists

There are two separate things to understand here: what gets written during an insert, and what the in-memory index actually contains.

**What an insert does — and does not do**

When `store("Alice Johnson")` is called, Vault:
1. Builds the Bloom filter
2. Encrypts it
3. Sends the encrypted Bloom filter + ciphertext to the database

That's it. The insert does **not** update the in-memory index. After the insert, the database has the encrypted Bloom filter, but Vault's in-memory index does not yet contain it. A search run immediately after the insert would miss the new record.

**What sync does**

Sync is a separate operation that pulls all encrypted Bloom filters from the database, decrypts them in Vault memory, and loads them into the in-memory index. Only after sync does the new record become searchable.

**Why keep them separate?**

You could update the in-memory index during the insert and skip the sync entirely — for a single-server, always-on Vault, this would work fine. The sync step exists to handle three real-world situations:

- **Vault restarts.** The in-memory index is lost when the process exits. On restart, Vault has no index. Sync rebuilds it from the database's encrypted copies.
- **Multiple Vault instances.** If two Vault servers share one database, an insert on server A does not automatically update server B's in-memory index. Each server must sync independently to stay current.
- **Index rebuild.** If a key is rotated or the index is corrupted, sync provides a clean way to reconstruct the entire index from the database's encrypted source of truth.

**What "periodically" actually means**

In a production system, new records are continuously being inserted. Each insert reaches the database but not the in-memory index. Running sync every N seconds means newly inserted records are invisible to search for up to N seconds — this is called eventual consistency. The trade-off is: larger N means fewer sync operations (cheaper) but a longer window where new records are unsearchable.

The database holds the encrypted source of truth. Vault's memory holds the decrypted working copy. Sync is the process that keeps them in agreement.

---

## Step-by-step walkthrough

This section traces the complete lifecycle of one record: inserting `"Alice Johnson"` into a `name` column, then searching for `"*Johnson*"`. Every intermediate value is shown explicitly.

---

### Part 1 — Inserting a record

---

#### Step 1.1 — Vault generates all keys for the column at startup

Before any record is inserted, Vault initialises a `FieldConfig` for the `name` column. This happens once at startup. It generates five pieces of cryptographic material, all using a secure random number generator:

```
deployment_salt  = a9f3c12e8b047d56...  (random 16 bytes, same for all columns)

# Per-column salt (derived, not random)
col_hash         = sha256("name")[:16]  = 3b6e...
bloom_salt_name  = deployment_salt XOR col_hash

# Three independent random keys for the name column
ecb_key_name     = random 16 bytes     (AES-128-ECB key, for Bloom filters)
gcm_key_name     = random 32 bytes     (AES-256-GCM key, for field values)
hmac_key_name    = random 32 bytes     (HMAC-SHA256 key, for exact-match)
```

None of these are stored in the database. They live only inside Vault. If Vault is restarted, the keys must be reloaded from secure storage (a key management service, encrypted config file, etc.) — otherwise previously encrypted data becomes unreadable. This is intentional: losing the keys means losing the data, which is the correct security behaviour.

---

#### Step 1.2 — Generate trigrams from the plaintext value

When a record arrives, the first thing Vault does is break the value into overlapping 3-character chunks called **trigrams**. This is how substring search becomes possible without storing the actual string.

```
input:    "Alice Johnson"
lowered:  "alice johnson"

sliding window of 3:
  position 0:  "ali"
  position 1:  "lic"
  position 2:  "ice"
  position 3:  "ce "
  position 4:  "e j"
  position 5:  " jo"
  position 6:  "joh"
  position 7:  "ohn"
  position 8:  "hns"
  position 9:  "nso"
  position 10: "son"

trigrams: ["ali", "lic", "ice", "ce ", "e j", " jo", "joh", "ohn", "hns", "nso", "son"]
```

A string of length N produces N−2 trigrams. The value is lowercased first so that searches are case-insensitive.

**Why trigrams specifically?** If you search for `"Johnson"`, any string that contains `"Johnson"` must contain all of its trigrams: `joh`, `ohn`, `hns`, `nso`, `son`. All five must be present. A single character or pair would produce too many false matches; trigrams are granular enough to narrow candidates significantly while still being short enough to handle short substrings.

---

#### Step 1.3 — Hash each trigram into bit positions

The Bloom filter is a 128-bit integer (numbered bit 0 through bit 127). For each trigram, Vault derives 5 bit positions from it using SHA-256:

```
For trigram "joh":
  input to hash   = bloom_salt_name + "joh"
                  = (16 bytes of salt) + (3 bytes "joh")
  sha256 output   = 32 bytes, e.g. [214, 88, 43, 12, 91, 176, ...]
  take first 5 bytes:  [214, 88, 43, 12, 91]
  apply modulo 128:    [214%128, 88%128, 43%128, 12%128, 91%128]
                     = [86, 88, 43, 12, 91]
  → set bits 86, 88, 43, 12, 91 in the filter
```

The modulo 128 operation (`% 128`) maps any byte value (0–255) into the valid range of bit positions (0–127). Each trigram sets exactly 5 bits, chosen by hashing, not by position in the string.

The salt is prepended to the trigram before hashing. This means the same trigram `"joh"` produces completely different bit positions in the `name` column vs the `email` column (because `bloom_salt_name ≠ bloom_salt_email`), and different bit positions in a different deployment (because the deployment salt differs).

---

#### Step 1.4 — Build the Bloom filter

Start with a 128-bit integer set to all zeros. Work through every trigram from Step 1.2, and for each trigram set the 5 bit positions computed in Step 1.3:

```
filter = 0  (all 128 bits are 0)

process trigram "ali"  → set bits [99, 43, 52, 12, 91]
process trigram "lic"  → set bits [17, 88,  3, 121, 64]
process trigram "ice"  → set bits [...]
process trigram "ce "  → set bits [...]
process trigram "e j"  → set bits [...]
process trigram " jo"  → set bits [...]
process trigram "joh"  → set bits [86, 88, 43, 12, 91]    (overlaps are harmless)
process trigram "ohn"  → set bits [...]
process trigram "hns"  → set bits [...]
process trigram "nso"  → set bits [...]
process trigram "son"  → set bits [...]

final filter = 0xd889904180a4a84b7fa9116010129081
```

The result is one 128-bit integer that encodes which trigrams appeared in `"Alice Johnson"`, mapped to bit positions using the column's salt.

**What the filter guarantees and does not guarantee:**

- If `"Johnson"` is in the string, then all bits for `joh`, `ohn`, `hns`, `nso`, `son` are *guaranteed* to be set.
- If those bits are set, the string *probably* contains `"Johnson"` — but not definitely, because different trigrams may have collided onto some of the same bit positions by chance (false positives).

False positives are acceptable here because they are caught later in the exact glob match. False negatives (a real match being missed) are impossible by design.

---

#### Step 1.5 — Encrypt the Bloom filter with AES-128-ECB

The raw Bloom filter `0xd889904180a4a84b7fa9116010129081` is a structured bitmask. If it were stored directly in the database, an attacker could analyse bit patterns across millions of rows — "bit 43 is set in 60% of rows, so the trigram that maps to bit 43 is very common" — and use that to reverse-engineer what the data probably looks like.

To prevent this, Vault encrypts the Bloom filter using `ecb_key_name` — the dedicated 16-byte AES-ECB key for the `name` column — before sending it to the database:

```
raw_filter    = 0xd889904180a4a84b7fa9116010129081  (16 bytes = one AES block)
ecb_key_name  = e4a9...  (random 16-byte key, lives only in Vault)

encrypted_bloom = AES_ECB_encrypt(raw_filter, ecb_key_name)
                = 0xf96c017cef1e8273ba34f2d7ad408984
```

The output is 16 bytes of data that looks like random noise without the key. The database stores this.

**ECB's accepted weakness:** ECB is deterministic — the same filter + the same key always produces the same ciphertext. This means two rows containing `"Alice Johnson"` would have identical `encrypted_bloom` values, revealing that those two rows contain the same value. The article accepts this limitation. What ECB *does* prevent is the bit-frequency attack described above — the internal structure of the bitmask is completely hidden.

**Why ECB specifically for Bloom filters?** The 128-bit filter is exactly one AES block. ECB encrypts exactly one block with no overhead — no nonce, no padding, no authentication tag. For an index that may contain tens of millions of entries, this matters. GCM would add 28 extra bytes per entry (12-byte nonce + 16-byte tag), which is more than the filter itself.

---

#### Step 1.6 — Encrypt the field value with AES-256-GCM

The actual plaintext value is encrypted separately using `gcm_key_name` — the 32-byte AES-GCM key for the `name` column. Unlike the Bloom filter, this encryption generates a fresh random nonce every time:

```
plaintext     = "Alice Johnson"
gcm_key_name  = 7f3d...  (random 32-byte key, lives only in Vault)
nonce         = 2a79ca3b8e12...  (random 12 bytes, generated fresh NOW)

encrypted_body = AES_GCM_encrypt("Alice Johnson", nonce, gcm_key_name)
               = some encrypted bytes + 16-byte authentication tag

ciphertext = nonce + encrypted_body
           = 2a79ca3b8e12... + [encrypted bytes + tag]
             ←12 bytes→       ←variable length + 16 bytes→
```

The nonce is stored as the first 12 bytes of the ciphertext so Vault can find it during decryption.

**Why GCM for field values (not ECB)?** Field values need two properties that Bloom filters don't:

1. *Non-determinism:* Two rows with `"Alice Johnson"` must produce different ciphertexts so the database cannot detect duplicate values. The nonce achieves this.
2. *Authentication:* The auth tag proves the ciphertext was not tampered with. If the database (or an attacker) modifies the ciphertext, decryption will fail rather than silently returning corrupted data.

The Bloom filter does not need either property — it just needs to be fast and compact to store at scale.

---

#### Step 1.7 — Compute the blind index for exact-match lookups

In addition to the Bloom filter (for glob/substring search), Vault also computes an HMAC fingerprint of the value using `hmac_key_name` — the 32-byte HMAC key for the `name` column:

```
hmac_key_name = c9a1...  (random 32-byte key, lives only in Vault)
value_lowered = "alice johnson"

blind = HMAC_SHA256(hmac_key_name, "alice johnson")[:16]
      = 0xc5c0217630572f1c...
```

This fingerprint is stored in a lookup table in Vault's own memory:

```
blind_store["name"][0xc5c0...] = [uid=1]
```

It is never sent to the database. When a query like `WHERE name = 'Alice Johnson'` arrives, Vault computes the HMAC of the query, looks it up instantly in the blind_store, retrieves the matching UIDs, and fetches only those encrypted rows. The Bloom scan is bypassed entirely for exact matches.

---

#### Step 1.8 — Send to the database

At this point Vault has produced two encrypted values. These are the only things sent to the database:

```
uid             = 1
col             = "name"
encrypted_bloom = 0xf96c017cef1e8273ba34f2d7ad408984  (16 bytes, from Step 1.5)
ciphertext      = 2a79ca... [opaque bytes]             (variable length, from Step 1.6)
```

The database stores these as a row. It has no keys, so both values are opaque byte sequences it cannot read. The database does not know what column `name` means, what UID 1 represents, or what relationship exists between the two blobs it just received.

---

#### Step 1.9 — Sync: load the new record into the in-memory index

The insert in Step 1.8 wrote the encrypted Bloom filter to the database. But the in-memory index — the structure Vault scans during queries — does not yet contain this record. If you ran a search right now, `"Alice Johnson"` would not appear in results.

Sync is the step that closes this gap. Vault calls `sync_index()`, which pulls all encrypted Bloom filters from the database and decrypts them into memory:

```
State before sync:
  database:        uid=1 → encrypted_bloom=0xf96c...   (written in Step 1.8)
  in-memory index: (empty — uid=1 is not here yet)

Vault runs sync_index("name"):
  DB → Vault:  { uid=1: 0xf96c017cef1e8273ba34f2d7ad408984 }

  AES_ECB_decrypt(0xf96c..., ecb_key_name) = 0xd889904180a4a84b7fa9116010129081

  in_memory_index["name"][1] = BloomFilter(0xd889...)

State after sync:
  database:        uid=1 → encrypted_bloom=0xf96c...   (unchanged)
  in-memory index: uid=1 → BloomFilter(0xd889...)      (now present)
```

Only after this point will a query for `"*Johnson*"` find `"Alice Johnson"`.

The decrypted Bloom filters live only in Vault's memory — the database always holds only the encrypted copies. The in-memory index is a working cache. Sync is what keeps it current with whatever the database holds.

---

### Part 2 — Querying `*Johnson*`

The pattern `*Johnson*` means "return any record in the `name` column whose value contains the substring `Johnson`". The `*` is a wildcard meaning "zero or more of any character".

---

#### Step 2.1 — Extract the literal part of the glob

Wildcards (`*` = any characters, `?` = any single character) are not real text — they cannot be turned into trigrams. Strip them to recover the fixed literal characters that any match must contain:

```
pattern = "*Johnson*"
         ↑         ↑
         wildcards stripped

literal = "Johnson"
```

If the literal is shorter than 3 characters (e.g. `*Jo*`), there are no trigrams to build, and Vault falls back to scanning all records.

---

#### Step 2.2 — Generate trigrams from the literal

Identical process to Step 1.2, applied to the query string:

```
"johnson" (lowercased)

trigrams: ["joh", "ohn", "hns", "nso", "son"]
```

---

#### Step 2.3 — Compute the query mask

Apply the same salt and hash process from Steps 1.3–1.4 to produce a 128-bit **query mask**. Crucially, this must use `bloom_salt_name` — the exact same salt that was used when the record was inserted. If a different salt were used, the bit positions would be different and the matching logic would break.

```
bloom_salt_name = (same value computed in Step 1.1, still held in Vault memory)

For each trigram in ["joh", "ohn", "hns", "nso", "son"]:
  sha256(bloom_salt_name + trigram) → 5 bit positions
  set those bits

query_mask = 128-bit integer with bits set for all of Johnson's trigrams
```

The query mask represents the *minimum* set of bits that must be set in any stored Bloom filter for that record to possibly contain `"Johnson"`.

---

#### Step 2.4 — Scan the in-memory index

For every record in the in-memory index, Vault performs one bitwise AND check:

```
does (stored_filter AND query_mask) equal query_mask?
```

If yes, every bit in the query mask is set in the stored filter, meaning the record's Bloom filter contains all of Johnson's trigrams — it is a candidate.

If no, at least one trigram from `"Johnson"` is missing from the stored filter, so the record definitely does not contain `"Johnson"` — skip it.

```
uid=1  stored_filter=0xd889...  (0xd889... AND query_mask) == query_mask?  YES → candidate
uid=2  stored_filter=0x...      (...       AND query_mask) == query_mask?  NO  → skip
uid=3  stored_filter=0x...      (...       AND query_mask) == query_mask?  NO  → skip
...
```

This scans the entire index using only integer arithmetic — no decryption, no disk I/O, no string comparison. At 1 million records it completes in a few milliseconds.

**Why candidates, not confirmed matches?** The Bloom filter only knows which bits are set. It cannot distinguish between "this record contains Johnson" and "this record contains some other trigrams that happen to share all the same bit positions." The actual text verification happens in Step 2.7.

---

#### Step 2.5 — Fetch encrypted rows from the database

Vault sends only the candidate UIDs to the database. The database does a simple primary-key lookup — no search, no filtering:

```
Vault → DB:  "give me the 'name' ciphertexts for UIDs [1]"

DB → Vault:  { uid=1: 2a79ca... [opaque bytes] }
```

The database does not know what search triggered this fetch, why these UIDs were selected, or what column `name` means in terms of the actual data.

---

#### Step 2.6 — Decrypt the candidate values

Vault decrypts each returned ciphertext using `gcm_key_name`. Recall from Step 1.6 that the first 12 bytes of the ciphertext are the nonce:

```
ciphertext      = 2a79ca3b8e12... [opaque bytes]
nonce           = ciphertext[:12]  = 2a79ca3b8e12...
encrypted_body  = ciphertext[12:]

plaintext = AES_GCM_decrypt(encrypted_body, nonce, gcm_key_name)
          = "Alice Johnson"
```

Decryption happens entirely in Vault's memory. `"Alice Johnson"` is now available for the glob check but has not been sent anywhere.

---

#### Step 2.7 — Run the real glob match

Vault now applies the actual glob pattern to each decrypted value. This is the verification step that eliminates false positives that slipped through the Bloom scan:

```
does "alice johnson" match the pattern "*johnson*"?
  → yes, "johnson" is a substring of "alice johnson"  ✓ confirmed match
```

Example of a false positive being caught here:

```
hypothetical candidate: "abcxxxbcd"
  → its Bloom filter happened to pass the AND check
  → but does "abcxxxbcd" match "*johnson*"?  → no  ✗ discarded
```

Only confirmed matches are kept.

---

#### Step 2.8 — Paginate and return

The confirmed matches are sliced according to the requested page and page size:

```
page=1, page_size=10

total confirmed matches: 1
page 1 results:
  [{"uid": 1, "value": "Alice Johnson"}]

returned:
{
  "pattern":          "*Johnson*",
  "total_matches":    1,
  "candidates":       1,   ← how many passed the Bloom scan
  "false_positives":  0,   ← how many the Bloom scan got wrong
  "page":             1,
  "total_pages":      1,
  "results": [{"uid": 1, "value": "Alice Johnson"}]
}
```

---

### Complete picture

Everything that happened, in one place:

```
STARTUP (once):
  deployment_salt  = random 16 bytes
  bloom_salt_name  = deployment_salt XOR sha256("name")[:16]
  ecb_key_name     = random 16 bytes   ← AES-ECB key for Bloom filters
  gcm_key_name     = random 32 bytes   ← AES-GCM key for field values
  hmac_key_name    = random 32 bytes   ← HMAC key for exact-match

INSERT "Alice Johnson":
  trigrams("alice johnson")
    → ["ali","lic","ice","ce ","e j"," jo","joh","ohn","hns","nso","son"]

  for each trigram:
    sha256(bloom_salt_name + trigram) → 5 bit positions (each %128)
  set all those bits in a 128-bit integer
    → raw_filter = 0xd889904180a4a84b7fa9116010129081

  AES_ECB_encrypt(raw_filter, ecb_key_name)
    → encrypted_bloom = 0xf96c017cef1e8273ba34f2d7ad408984

  nonce = random 12 bytes
  AES_GCM_encrypt("Alice Johnson", nonce, gcm_key_name)
    → ciphertext = nonce + encrypted_body + auth_tag

  HMAC_SHA256(hmac_key_name, "alice johnson")[:16]
    → blind = 0xc5c0...
    → blind_store["name"][0xc5c0...] = [1]   (Vault memory only)

  DB.insert(uid=1, col="name",
    encrypted_bloom = 0xf96c...,    ← DB sees only this
    ciphertext      = 2a79ca...     ← and this
  )

SYNC (run after inserts, on restart, or periodically):
  # Insert wrote to the DB but NOT the in-memory index.
  # Sync is what makes uid=1 searchable.
  DB → Vault: { uid=1: 0xf96c..., uid=2: 0x..., ... }
  AES_ECB_decrypt(0xf96c..., ecb_key_name) → 0xd889...
  in_memory_index["name"][1] = BloomFilter(0xd889...)
  # uid=1 now in index — queries will find it

QUERY "*Johnson*":
  literal = "Johnson"   (strip wildcards)

  trigrams("johnson") → ["joh","ohn","hns","nso","son"]

  for each trigram:
    sha256(bloom_salt_name + trigram) → bit positions  (same salt as insert)
  set bits → query_mask

  scan in_memory_index["name"]:
    uid=1: (0xd889... AND query_mask) == query_mask? → YES → candidate
    uid=2: (0x...    AND query_mask) == query_mask? → NO  → skip
    ...

  DB.fetch(col="name", uids=[1])
    → { uid=1: 2a79ca... }

  AES_GCM_decrypt(ciphertext=2a79ca..., nonce=2a79ca...[:12], key=gcm_key_name)
    → "Alice Johnson"

  fnmatch("*johnson*", "alice johnson") → True ✓

  return [{"uid": 1, "value": "Alice Johnson"}]
```

---

## Architecture

```
┌────────────────────────────────────────────────────┐
│  VAULT (trusted — holds all keys, runs all logic)  │
│                                                    │
│  FieldConfig["name"]:                              │
│    bloom_salt_name  ← derived from deployment_salt │
│    ecb_key_name     ← random, AES-ECB              │
│    gcm_key_name     ← random, AES-GCM              │
│    hmac_key_name    ← random, HMAC                 │
│                                                    │
│  in_memory_index["name"]:                          │
│    uid=1 → BloomFilter(0xd889...)                  │
│    uid=2 → BloomFilter(0x...)                      │
│    ...                                             │
│                                                    │
│  blind_store["name"]:                              │
│    0xc5c0... → [1]                                 │
│    ...                                             │
└───────────┬────────────────────────────────────────┘
            │  INSERT: (uid, col, encrypted_bloom, ciphertext)
            │  FETCH:  (uids, col) → ciphertexts
            │  SYNC:   (col) → all encrypted_blooms
┌───────────▼────────────────────────────────────────┐
│  DATABASE (untrusted — stores opaque blobs only)   │
│                                                    │
│  uid │ col    │ encrypted_bloom  │ ciphertext      │
│  ────┼────────┼──────────────────┼──────────────── │
│  1   │ "name" │ 0xf96c...        │ 2a79ca...       │
│  2   │ "name" │ 0x...            │ ...             │
│  ...                                               │
└────────────────────────────────────────────────────┘
```

---

## Code structure

| Component | Class/Function | Role |
|---|---|---|
| Trigrams | `generate_trigrams()` | Splits a string into 3-char chunks |
| Bloom filter | `bloom_create()`, `bloom_query_mask()`, `bloom_matches()` | Build and query the 128-bit filter |
| Bloom encryption | `BloomEncryptor` | Wraps AES-128-ECB for one column's Bloom filters |
| Field encryption | `FieldEncryptor` | Wraps AES-256-GCM for one column's field values |
| Blind index | `blind_index()` | HMAC-SHA256 fingerprint for exact-match lookups |
| Per-field config | `FieldConfig` | Holds all 3 keys + salt for one column |
| Database | `Database` | Untrusted store — receives and returns only encrypted bytes |
| In-memory index | `InMemoryIndex` | Vault-side decrypted Bloom filters, scanned per query |
| Backend | `Backend` | Vault orchestrator — owns all FieldConfigs, drives all flows |

---

## Security properties

### Per-field keys and salts prevent cross-column correlation

Because each column has its own ECB key, GCM key, HMAC key, and bloom salt, a database attacker who observes patterns in one column's ciphertexts cannot correlate those patterns against another column. The `name` column's encrypted blooms are mathematically independent of the `email` column's encrypted blooms, even if the underlying values overlap.

### ECB encrypting the Bloom filter defeats bit-frequency analysis

Without ECB, the raw bitmask would be stored directly. An attacker with DB access could compute: "bit 43 is set in 70% of rows." Over time and with linguistic knowledge of what common trigrams look like, this leaks information about the data distribution. AES-ECB turns the bitmask into an opaque block — the internal structure is invisible.

### ECB's accepted limitation: value-level correlation is still visible

ECB is deterministic. Two rows with the same value produce the same raw Bloom filter, and encrypting with the same key produces the same ECB output. An attacker can tell that `row 5` and `row 12` in the `name` column contain the same value — even if they can't tell what it is. The article accepts this as a known trade-off.

### GCM for field values is non-deterministic

Each field value encryption uses a fresh random nonce, so two rows with `"Alice Johnson"` produce different ciphertexts. The database cannot detect duplicates in field values, only in Bloom filters.

### False positives are safe

A false positive in the Bloom scan means Vault decrypts and checks a record that doesn't match. The cost is one unnecessary decryption. The database learns nothing new — it was already going to return that ciphertext. The false positive is silently discarded in Step 2.7 before results are returned.

### Exact-match blind index never leaves Vault

The HMAC lookup table lives only in Vault memory. The database never receives HMAC values, UIDs-to-HMAC mappings, or any other exact-match index data.

---

## Demo sections

| Section | What it shows |
|---|---|
| A | Trigram generation for sample strings |
| B | Bloom filter → AES-ECB encrypt → decrypt round-trip |
| C | Same value produces different Blooms in different columns (salt effect) |
| D | Why salt alone is insufficient, and what ECB protects against |
| E | What the database actually stores vs what Vault holds in memory |
| F | Exact-match search via blind HMAC index |
| G | Full 7-step glob query algorithm, step by step |
| H | False positive: `ABCXXXBCD` matches `*ABCD*` at Bloom stage but is discarded |
| I | 1M-record performance benchmark matching Piiano's article log format |

---

## Performance

The article reports (real Vault, Go, M1 MacBook Pro):

```json
{"message": "Substring index query for property name took 5.2585ms. Found 8934 candidates"}
{"message": "DB query took 15.186875ms on iteration 0. Found 400 candidates, after filter left 318"}
```

The Python demo produces higher scan times (~90–125ms at 1M records) because Python's interpreted integer loop is ~20-30x slower than Go's compiled bitwise AND. The Go version in `main.go` should match the article's timing closely. The algorithm, candidate counts, and overall structure are identical across both implementations.

Storage: 128 bits × 1M rows × 5 columns ≈ **600MB** for the index, which is manageable for modern servers.
