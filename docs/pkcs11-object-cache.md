# PKCS#11 TA: token objects beyond the heap (design draft, 2026-12-07)

Queue item 9. Decided (2026-11-29): an LRU cache of token-object
attributes (a recency counter, a byte budget, eviction of the least recently
used objects that no operation uses; handles stay valid, attributes reload
from secure storage), so that the number of keys and certificates is not
bounded by the heap. This draft builds on the measurements of 2026-12-07
(VERIFICATION.md, "PKCS#11 TA memory per token object, and capacity").

## What the TA does today

- At token open, each stored object gets a `struct pkcs11_object` with its
  UUID and no attributes: 128 B per object.
- A search loads every object without attributes to match the template, and
  drops the ones that do not match; the matching ones, and every object
  created or used, keep their attributes until the TA instance ends.
- Using a key caches a TEE transient object (`obj->key_handle`) in the
  OP-TEE core heap, also until the end.
- All of it comes from the TA heap (128 kB default), together with the
  working buffers of the operations (signatures, CSRs, wrapping, search
  lists).

## What the measurements say

1. **Searches are the cost to fix first.** With 168 objects stored and not
   loaded, a search by CKA_ID took 63 s on QEMU, and so did every signature
   by ID (pkcs11-tool searches first): about 0.37 s per object loaded from
   the REE FS, for every search, since the non-matching objects are dropped
   right after. An LRU of whole attributes does not change that: any object
   not in the cache costs a load per search. Searches need an index that
   stays resident.
2. **Fragmentation, not size, ends the token.** Creation failed at 97.6 kB
   of a 128 kB heap, a listing after restart at 83 kB: long-lived attribute
   blobs of 0.5-8 kB between short-lived working buffers of several kB leave
   no contiguous block. A byte budget only holds if the cached blobs do not
   share the heap with the working buffers.
3. **A stored object costs 128 B even unloaded**: about 1000 objects at most
   in 128 kB before anything is loaded. That part never shrinks with a cache.
4. **The stack does not depend on the object count** (1.3 kB of 4 kB).
5. **The core-side key objects are small for P-256** (0.8 kB for the keys
   used), still to be measured for RSA-4096 and ML-DSA.
6. **Eviction can only happen between commands, and needs nothing pinned.**
   The TA is single instance and runs one command at a time; an active
   operation holds a copy of its key in the TEE operation
   (`TEE_SetOperationKey`), not a reference to the object; a search keeps
   handles. So an object's attributes are only needed during the command
   that reads them.

## Decisions (2026-12-07)

- **Target: tens of objects per token** (an IDevID, LDevIDs and some
  application keys). The drafted design, with its limits documented; no
  unbounded design for now (see "Limits" below for what it would take).

- **The stored objects do not change.** Object files and the token's
  object list keep their format: tokens created today keep working, and
  nothing in this design is a storage migration. A persisted index, if
  ever, is a separate object that can be dropped and rebuilt at any time.
- **A fixed arena with guards** (part 4): its own static area, with a
  build-time check that it holds the largest object the token can store,
  and a runtime assert that cached blobs lie inside it.
- **The cache is on by default**, with `CFG_PKCS11_TA_OBJ_CACHE_SIZE` to
  size it or turn it off (0). PQC objects set the size: an IDevID set of
  ML-DSA-65 key pair and certificate is about 13 kB, an ML-DSA-87 key pair
  8.5 kB.
- **The index is kept in memory first** (part 3): built by one full pass at
  the first search after the TA starts, then maintained on create, modify
  and destroy. No stale-index risk; the cost is one slow search per TA
  start. Persistence only if that turns out too slow on target hardware.
- **Index contents**: CKA_CLASS, CKA_KEY_TYPE, CKA_CERTIFICATE_TYPE, CKA_ID,
  CKA_LABEL, CKA_UNIQUE_ID, CKA_PRIVATE / CKA_TOKEN, and short hashes of
  CKA_SUBJECT, CKA_ISSUER and CKA_SERIAL_NUMBER as a pre-filter. An IDevID
  (private key, public key and certificate sharing ID and label) is told
  apart by the class: a `pkcs11:` URI `object=dev;type=private` is the
  template {CLASS, LABEL}, answered from the index alone.
- **CKA_ID and CKA_LABEL are kept in full up to 64 bytes**; a longer value
  as a hash, a match on the hash then loading the object to confirm. The
  PKCS#11 v3.2 text sets no length for either (CKA_LABEL an RFC 2279 string,
  CKA_ID a byte array; only the token label of CK_TOKEN_INFO is fixed, 32
  bytes), and the TA sets none either. 64 bytes holds an ID derived with
  SHA-1, SHA-256 or SHA-512 (the RFC 5280 subject key identifier is
  usually the 20-byte SHA-1), the short IDs of pkcs11-tool and the 20-32
  bytes of p11-kit and pkcs11-provider, and nearly any label; longer values
  stay correct, only slower.
- **The index follows C_SetAttributeValue too**: CKA_ID and CKA_LABEL of
  keys, CKA_ID, CKA_ISSUER and CKA_SERIAL_NUMBER of certificates can change
  after creation (v3.2 section 4.6), besides creation and destruction.

## The storage side (2026-12-07)

Most of the search time was the REE FS, not the TA: finding an object in
`dirf.db` read the directory one entry at a time, a 4 KiB block read and
decryption per entry. Reading it 32 entries at a time (optee_os
`ree-fs-dirfile-scan`) cut a search over 168 objects from 57.6 s to 5.0 s on
QEMU and made creation time independent of the object count (VERIFICATION.md
has the numbers). That helps every TA, is independent of this design, and
makes the first-search pass of an in-memory index about ten times cheaper,
which favours keeping the index in memory only. Keeping the directory in
memory in the core would cut the remaining cost further.

## Proposed design

Five parts, each its own commit, in this order:

### 1. One way to read an object's attributes (no behaviour change)

`obj->attributes` is read directly in 140 places in 16 files. Replace them
with an accessor, `object_attrs(obj)`, that loads the attributes if they are
not in memory and marks the object used in the current command. Mechanical,
no behaviour change; every later part depends on it. The places that already
call `load_persistent_object_attributes()` (search, C_GetAttributeValue
paths) fold into it.

### 2. Smaller bookkeeping (memory only)

Embed the TEE_UUID in `struct pkcs11_object` (one allocation instead of two,
one allocator header less). Done (optee_os 5d5b7b39a, in `pqc`): 112 B per
stored object instead of 128, measured at token open with 168 objects
stored. Session objects carry the unused 16 bytes. Not done: a slab of
fixed-size entries for the per-object structures (about 16 B more per
object, and less scattering): not worth an allocator of its own for tens
of objects.

### 3. A resident search index

Per token object, a compact record of the attributes searches use: class,
key type, token / private flags, CKA_ID and CKA_LABEL (stored up to a
length, longer values as a hash), CKA_UNIQUE_ID, and the attributes the
access check reads (CKA_PRIVATE). A search first matches the template
against the index:

- a template made only of indexed attributes (the common case: class, key
  type, ID, label) is answered from the index, loading nothing;
- otherwise the index rules out most objects and only the candidates are
  loaded (and dropped again if they do not match).

Where the index comes from: one pass loading every object, at the first
search after the TA starts (0.37 s × N on QEMU, a minute for 168 objects;
to measure on target hardware), then kept up to date on create, modify and
destroy. Size: tens of bytes per object plus ID and label, so a few kB for
hundreds of objects; it comes from the main heap with the bookkeeping.

Done (optee_os bb7728c8c, optee_test d6aa037 test 1065, in `pqc`). As
built, one allocation per token object: the class, CKA_PRIVATE for the
access check, CKA_KEY_TYPE, CKA_CERTIFICATE_TYPE, CKA_TOKEN, CKA_PRIVATE,
CKA_ID and CKA_LABEL in full up to 64 bytes (a 64-bit FNV-1a hash beyond),
and CKA_UNIQUE_ID, CKA_SUBJECT, CKA_ISSUER, CKA_SERIAL_NUMBER as a hash.
For an object not in memory the index finds it, rules it out, or leaves
the decision to the attributes (an attribute it does not hold, a hash
that matches), which are then loaded as before. Objects already in memory
are matched on their attributes as before. Built when an object's
attributes are loaded, created or written; a load keeps an existing index.
Without memory for it, the object has none and searches load it.

`CFG_PKCS11_TA_INDEX_CHECK=y` (test builds) compares the index's decision
with the attributes' for every token object in every search, loading them
if needed, and panics on a difference. The pkcs11 suite passed with it on
v8 and v7 (and without it), so every search of the suite checked the
index. That the check is live end to end was shown with an index broken
on purpose (inline values always matching): test 1065 then failed with
the TA panicking on "Search index says match, attributes say no match". One behaviour the index reproduces rather than fixes: the TA never
matches an attribute stored with an empty value, not even against an
empty template value (`get_attribute_ptr()` gives a NULL pointer for an
empty value, `attributes_match_reference()` rejects it). PKCS#11 matches
values, so an object with an empty CKA_LABEL should be found by an empty
CKA_LABEL: an upstream finding, separate from the cache.

Measured on QEMU v8 after a restart, 168 P-256 objects stored (probe
build, 128 kB heap):

| | Part 2 | Part 3 |
|---|---|---|
| First search after the TA starts (find by CKA_ID) | 5.18 s | 5.38 s |
| pkcs11-tool sign (searches by CKA_ID first) | 5.34 s | 0.54 s |
| The same again | 5.35 s | 0.47 s |
| List objects (failed, see below) | 4.03 s | 0.12 s |
| TA heap at token open | 21,296 B | 24,080 B |
| TA heap after the index is built | 21,296 B | 49,120 B |

Correction: the "list objects" runs above failed (`pkcs11-tool
--list-objects` exit status 1, no object listed), in part 2 as in part 3,
which the script did not report then. Listing keeps every listed object's
attributes in the heap, and 168 of them do not fit beside the rest: the
times measure a failing command. Part 4 makes the listing work (below).

Per stored object the index costs 148 B (ID and label of these objects
inline), and the pointer to it 16 B more in `struct pkcs11_object` after
allocator rounding (128 B instead of 112 unloaded): 276 B per stored
object with its index. A first version, with a 32-byte slot per attribute,
cost 245 B for the index alone and was compacted; a compact version with
32-bit hashes cost 116 B, and the 64-bit hashes chosen below add 32 B
(times measured the same).

Persisting the index would replace the first pass by one object read (about
0.4 s on QEMU), at the risk of an index out of date after a crash between an
object write and the index write. If it is needed: a separate object (the
stored objects do not change), with a dirty marker written before an object
changes and cleared after, so that a crash forces a rebuild.

A stored index starts with a header describing what it was built with, and
is used only if every field matches the running TA; otherwise it is
discarded and rebuilt from the objects, never an error (user request: trying
another configuration must not fail, only rebuild):

- a magic value and the index format version;
- the parameters that shape it: the full-length limit of CKA_ID and
  CKA_LABEL (64 bytes), the hash algorithm and length of longer values and
  of CKA_SUBJECT / CKA_ISSUER / CKA_SERIAL_NUMBER, and a bitmap of the
  indexed attributes;
- what it describes: the number of objects and a hash of the token's list
  of object UUIDs, so that objects added or removed without the index (an
  older TA, a crash) are caught;
- the dirty marker.

The arena size and the eviction settings are not in it: they change memory
use only, never what is stored. The same rule holds for any other stored
artefact derived from the configuration.

### 4. The attribute cache: its own arena, LRU eviction between commands

- Cached attribute blobs come from a separate allocator context
  (`raw_malloc_init_ctx()` / `raw_malloc_add_pool()`, which libutils offers
  TAs) on a static array of `CFG_PKCS11_TA_OBJ_CACHE_SIZE` bytes, outside
  the heap. A build-time check that it holds the largest object the token
  accepts (with margin), and an assert in the accessor that a cached blob
  lies inside the arena (`raw_malloc_buffer_is_within_alloced()`). The arena is the byte
  budget, and working buffers no longer fragment it (the pool approach of
  network stacks, at the granularity that fits blobs of very different
  sizes: one arena, not size classes; the churn measurement can revisit
  that).
- Recency: a counter per object, set from a TA-wide command counter when
  the accessor is used.
- When an allocation in the arena fails, or at the end of a command if the
  arena is above a high-water mark: drop the attributes of token objects not
  used in the current command, least recently used first, wiping them
  (`raw_free(..., wipe = true)`: private keys are in them). Session objects
  have no storage to reload from and are never evicted.
- An object larger than the free arena after eviction still loads, from the
  main heap, for the current command only.
- With `CFG_PKCS11_TA_OBJ_CACHE_SIZE` = 0, the TA behaves as today (no
  arena, nothing evicted), for comparison and as a fallback.

Attributes are written to storage when modified (today already), so there is
no dirty state to flush before eviction.

Done (optee_os adb50ca18, optee_test 10edbdf test 1066, in `pqc`). As
built: the arena is a static array (default 64 kB) with its own allocator
context; loads go there, LRU among objects not used by the current command
(a recency mark per command, set when a handle is used, an object is
loaded, created or found). Attributes of created or modified objects, and
loads that do not fit, are in the heap for the command and moved to the
arena at its end, or dropped. Dropped attributes are wiped. An object
stored without CKA_UNIQUE_ID is moved to the heap to get one (that
function reallocates). `CFG_PKCS11_TA_OBJ_CACHE_SIZE=0` behaves as
before; a non-zero arena must be at least 16 kB.

The pkcs11 suite passed with the default arena (v8, v7), a 16 kB arena
with the index check (v8, v7) and no arena (v8). Test 1066 stores 24 data
objects of 3 kB, more than the default arena holds, and reads, relabels,
reads and finds them all.

Measured on QEMU v8 after a restart, the same 168 P-256 objects:

| | Before part 4 | Part 4 |
|---|---|---|
| List all objects | fails (heap exhausted) | 168 objects, 12.2 s |
| List them again | fails | 12.3 s |
| pkcs11-tool sign | 0.54 s | 0.50 s |
| Key pairs created afterwards, until failure | 0 (token full at 84 pairs) | 60 (144 pairs, 288 objects) |
| TA heap at that failure | 128 kB heap exhausted | 81,328 B in use (82,272 B peak) |

Two observations. The 168 objects need about 94 kB of attributes, more
than the 64 kB arena: listing them all drops and loads them in turn, so a
second listing is no faster than the first; working sets that fit the
arena (a signature) stay fast. And creation still fails with 47 kB of the
128 kB heap free: a request larger than the largest free block, as the
heap holds 276 B of bookkeeping and index per object, interleaved with
the working buffers of the operations. Which allocation fails is for the
statistics of part 6 to show; the token's object list (`db_objs`, one
contiguous array reallocated on every creation) is the first suspect.

### 5. The core-side key objects

Free `obj->key_handle` together with the attributes, and also on its own
when the core-side count passes a limit, as the core heap is shared by all
TAs. To size after measuring RSA-4096 and ML-DSA keys.

The arena stays a static array, apart from the heap (decided,
2026-12-07: not carved from the heap).

Done (optee_os 1eb6c050f, in `pqc`). The TEE key object a token object
keeps for later operations is freed when the cache drops its attributes,
and at the end of each command beyond the `CFG_PKCS11_TA_TEE_KEYS_MAX`
token objects used last (default 4), least recently used first, with or
without arena. ML-DSA and ML-KEM keys were already never kept; session
objects keep theirs as before.

Core heap a kept key holds, measured on QEMU arm64 (four keys of each
type, `scripts/guest/pkcs11-keymem.sh`):

| Key | Core heap per kept key |
|---|---|
| AES-256 | 176 B |
| Ed25519 | 256 B |
| P-256 | 416 B |
| P-384 | 464 B |
| RSA-2048 | 1,744 B |
| RSA-4096 | 2,896 B |

Using these 24 keys left 23.8 kB of core heap held before part 5 (the
default core heap is 64 kB, for all TAs). With part 5 the core heap grew
by at most 11.6 kB (four RSA-4096 keys kept) and ended 0.7 kB above its
start (the four AES keys used last); with the limit at 0, by nothing.
The default of 4 bounds the worst case at about 12 kB and covers a
device's usual working set (identity key, TLS key, a few more); a key
beyond it is built again from its attributes when used. The pkcs11 suite
passed with the default (v8, v7) and with the limit at 0, a 16 kB arena
and the index check (v8).

#### The hash of the index (decided, 2026-12-07)

The index keeps values longer than 64 bytes, and the certificate values,
as a hash. The hash is a fingerprint of one value, not a bucket of a
hash table: a search scans the object list and compares each object's
record in memory, which takes microseconds for the tens to hundreds of
objects of this design; the time saved is the secure storage reads. A
hash table keyed by CKA_ID would only pay off with thousands of objects.

What the hash decides. It only rules objects out: a value whose hash
differs cannot be equal. When the hash matches, the index answers
"unknown" and the search loads the object and compares the real value.
A collision therefore costs one load, never a wrong search result (test
1065: two 100-byte CKA_ID values that differ only in the last byte each
find only their own object).

What OP-TEE offers. No hash table and no general hash function a TA can
use: collections are the `sys/queue.h` lists, the PKCS#11 handle database
is an array, CRC32 exists only in core libraries (LibTomCrypt, zlib), and
a TA gets SHA-256 only through the GP digest API, a call into the core.

The options considered:

| Option | Per object | Collisions | Cost |
|---|---|---|---|
| FNV-1a, 32-bit | 24 B | accidental: about 1 in 4·10^9 per object and search; crafted: trivial | 10 lines |
| **FNV-1a, 64-bit (chosen)** | 48 B | accidental: negligible; crafted: feasible | 10 lines |
| SipHash, random key per TA start | 48 B | cannot be crafted without the key | about 100 new lines; new to OP-TEE |
| SHA-256 (GP API), long values only | 32 B per long value | cannot be crafted; a match could be trusted without a load | a core call per long value when building, and once per search |

FNV-1a (Fowler–Noll–Vo, 1991, public domain) is a common non-cryptographic
hash for hash tables and quick comparison of names and identifiers: Go
ships it in its standard library (`hash/fnv`), Rust code uses the `fnv`
crate, and an IETF Internet-Draft describes it. Its known weakness is
that collisions can be crafted, which enables "hash flooding" of tables
fed by untrusted input: Python replaced its FNV-like string hash with
SipHash for that reason (PEP 456, 2013), and Linux uses SipHash where
network input feeds hash tables.

Why 64-bit FNV-1a. As every match is confirmed on the attributes, the
hash affects performance only. Collisions crafted on purpose need a
client able to create objects on the token, and gain it only slower
searches: each crafted object is loaded by the searches whose value it
collides with. That does not justify a keyed hash new to OP-TEE. 64 bits
instead of 32 make accidental collisions a non-question for 24 bytes per
object. SHA-256 would be the step up if certificate lookups by subject
or issuer should be decided without loading the certificate; callers
usually read the certificate value next, which loads it anyway.

A search hashes each value of its template once, not once per object.

## Limits with this design

The cache bounds the attributes held in memory; what stays in the TA heap
for every stored object, loaded or not:

| Per stored object | Bytes |
|---|---|
| Bookkeeping (`struct pkcs11_object` with its UUID, list entry, index pointer) | 128 (112 after part 2, 128 before it) |
| Entry in the token's object list (`db_objs`) | 16 |
| Search index record | 148 measured (P-256 objects); up to about 260 with 64-byte ID and label |
| Object handles | 4-8 per handle per session (objects a client has found) |

About 200-250 B per object: with the default 128 kB heap, after about 40 kB
of working buffers and the base token, roughly 350 stored objects; with
256 kB about 900. The arena is outside this budget. At the limit creation
fails with CKR_DEVICE_MEMORY, as it does today.

Secure storage, REE FS: each object is a file of 8 KiB + 8 KiB ×
⌈attribute bytes / 4096⌉ (two versions of the header and hash tree block,
two versions of each 4 KiB data block, for atomic updates): 16 KiB for an
AES key, an EC or RSA key or a certificate up to 4 KiB of attributes,
24 KiB for an ML-DSA-87 private key. Plus `dirf.db` (120 B per object, in
the same layout) and the token's own files. A 4 MiB ext4 partition holds
roughly 200-240 objects of 16 KiB after its own overhead.

Unbounded counts would need the per-object metadata to be evictable too:
`struct pkcs11_object` only for objects with a handle or in use, the search
index paged in secure storage, the object list in chunks so that creation
does not rewrite all of it. That brings back storage reads on searches and
the persistence questions of the index; not planned unless a product needs
thousands of objects.

## Sizing for more objects (2026-12-07)

The limits above are those of the default configuration and of the small
secure memory of the QEMU setup. A product that needs more objects raises
the configuration rather than the TA aiming for unbounded counts; on many
platforms secure memory is plentiful (the Zynq-7000 memory firewall
protects DDR in 64 MiB regions, so OP-TEE's share is far larger than the
TA needs).

| Knob | What it bounds | Rough effect |
|---|---|---|
| `CFG_PKCS11_TA_HEAP_SIZE` (TA_DATA_SIZE, default 128 kB) | per-object metadata (about 200-250 B), working buffers | about 350 stored objects at 128 kB, 900 at 256 kB, 4000 at 1 MB; plan with fragmentation, which took 25-40 % of the heap in the measurements |
| `CFG_PKCS11_TA_OBJ_CACHE_SIZE` (part 4) | attributes in memory at once | 64 kB: a few PQC identities or about 55 P-256 key pairs; only speed depends on it, not the count |
| TA memory of OP-TEE (the TA RAM / TZDRAM size of the platform) | heap and arena of the PKCS#11 TA, with the other TAs loaded at the same time | must hold the sum |
| `CFG_CORE_HEAP_SIZE` | cached key objects in the core (part 5), shared by all TAs | small per key (0.8 kB for P-256 keys in use) |
| The partition of the REE FS secure storage | the stored objects: 8 KiB + 8 KiB × ⌈attribute bytes / 4096⌉ each | 16 KiB per ordinary object; size it with the storage budget of part 6 plus file system overhead |

The statistics of part 6 show which limit a token approaches first.

## Statistics (proposed part 6)

Decided (2026-12-07): the OP-TEE-specific statistics through a
vendor interface of libckteec (PKCS#11 v3 C_GetInterface()), not an
exported function or a vendor-defined object; the CK_TOKEN_INFO memory
fields from the heap metadata budget now, the storage budget
(`CFG_PKCS11_TA_STORAGE_SIZE`) a later item.

So that user space can show, and partitions be sized from, how much the
token holds and can still hold:

1. **The standard CK_TOKEN_INFO fields.** ulTotalPublicMemory,
   ulFreePublicMemory, ulTotalPrivateMemory and ulFreePrivateMemory ("memory
   on the token in which objects may be stored", in bytes) are reported as
   CK_UNAVAILABLE_INFORMATION today. The aim (2026-12-07): a fill
   level a user can read as a percentage, used = 1 - free / total, from any
   PKCS#11 application through C_GetTokenInfo(), not an exact count of the
   objects that still fit (that is part 2).

   - With a configured storage budget, `CFG_PKCS11_TA_STORAGE_SIZE`: total
     = the budget in bytes, free = the budget minus what the objects take
     (the formula above, kept as a running sum); a creation that would go
     past it fails with CKR_DEVICE_MEMORY. Partition size = budget + file
     system overhead.
   - Without a budget: total = the room the TA heap has for the per-object
     metadata, free = what is left of it, in bytes.
   - Two limits, one fill level: when the other limit is closer to full,
     free is lowered to the same fraction of total, so that 90 % used
     means near full whichever runs out first.
   - One pool: the public and private fields show the same numbers.
2. **OP-TEE-specific details**, which the standard fields cannot express:
   the object count, the number of objects that still fit (the smaller of
   the storage and the TA-memory limits, for an object of a given size),
   the cache arena size and use, hits, misses and evictions. Proposed: a TA
   command and a libckteec function, with a small command-line tool; the
   alternative, a vendor-defined statistics object read with
   C_GetAttributeValue(), works with any PKCS#11 application but adds an
   object that is not one.

Done (optee_os 8ce9abec1, optee_client edb5363, optee_test 7aa19fd test
1067 and the update of 1001, in `pqc`):

- C_GetTokenInfo(): ulTotalPublicMemory = TA heap minus
  `CFG_PKCS11_TA_HEAP_RESERVE` (default 48 kB, so 80 kB of the default
  128 kB heap); ulFreePublicMemory = that minus an estimate of the
  metadata of the objects stored (each object's allocation and its
  index's, 16 B of allocator overhead each, and its UUID in the token's
  list; an object not indexed yet counts as the average indexed one). The
  private fields are the same; all tokens share it.
- `PKCS11_CMD_TOKEN_STATS` (versioned structure) and, in libckteec, the
  interface "Vendor OP-TEE" (function list 1.0, `C_OpteeGetTokenStats()`,
  header `pkcs11_optee.h`), reached through C_GetInterface() only: objects
  in the token and in all tokens, loaded, indexed; heap, reserve, metadata
  estimate, objects left; arena size, use, peak, hits, loads, evictions;
  TEE keys kept and their limit.

Test 1067 on QEMU (24 data objects of 3 kB, each read twice):

| | 64 kB arena | 16 kB arena | No arena |
|---|---|---|---|
| Loads from storage | 120 | 1,156 | 0 |
| Evictions | 124 | 168 | 0 |
| Arena peak | 64,700 B | 16,110 B | - |
| Metadata estimate, v8 (v7) | 5,808 B (5,040 B) | same | same |
| Objects left, empty / after 24, v8 (v7) | 341 / 314 (393 / 366) | same | same |

The estimate is optimistic by about 17 %: it puts the room at about 338
objects, and P-256 key pairs stopped at 288 objects (part 4), as it does
not see the fragmentation of the heap. A fill level reads about 85 % when
creation starts to fail. To refine, if wanted: a larger reserve, or a
margin in the estimate per object, after the fragmentation is
understood. Not done from the draft: the small command-line tool (the
vendor interface is there for one), and the storage budget (later item).

### The fragmentation, found (2026-12-08)

A temporary probe in the TA allocator (optee_os branch `fragprobe`, on
pqc 8ce9abec1; `scripts/objpersist-run.sh fragprobe`) prints, at a failed
allocation of the TA heap, the request, the free list and the block layout.
Both failures of the fill-and-reopen run are the token's object list,
`db_objs`, reallocated by `register_persistent_object()` to
20 + 16 × objects bytes:

| Run | Failed at | Request | Heap free | Largest free block |
|---|---|---|---|---|
| New token, P-256 key pairs | 220 objects (110 pairs) | 3,540 B | 67,264 B in 202 blocks | 3,536 B |
| After a restart, adding pairs | 282 objects | 4,532 B | 50,400 B in 76 blocks | 4,528 B |

Each reallocation frees the old array, a hole just smaller than the next
one, which the small allocations of the next objects then split; the array
always needs a block larger than any hole. `unregister_persistent_object()`
also holds a second full copy while it removes an entry. The number of
objects the heap holds is set by this one growing array, not by the
metadata.

Proposed fix: no array in memory. Registration appends the UUID to the
token's database file and updates the count; unregistration moves the last
UUID into the freed place and truncates; the uniqueness check of a new UUID
walks the token's object list, which holds every UUID. Then measure the
capacity and the estimate again.

### The object list in the file only (2026-12-08)

Done as proposed (optee_os c772ebbbc, on pqc and `pkcs11-obj-cache`),
except that unregistration does not truncate: entries past the count are
unused, and one write fewer per destruction. The order of the writes keeps
the file usable if the TA stops between two of them: an unused UUID past
the count, or the last UUID twice, which loading repairs. C_InitToken writes
a count of zero once. The file format is unchanged. xtest pkcs11 passes on
v8 (9,973 subtests) and v7 (9,761).

The same fill-and-reopen run (`scripts/objpersist-run.sh fragprobe2`,
the fix with the two probes on top):

| Run | Before | After | Failed request | Heap free | Largest free block |
|---|---|---|---|---|---|
| New token, P-256 key pairs | 220 objects | 424 objects (212 pairs) | 405 B | 18,512 B in 246 blocks | 272 B |
| After a restart, adding pairs | 282 objects | 482 objects (+29 pairs) | 337 B | 4,064 B in 42 blocks | 320 B |

The token now holds about 1.9 times as many objects (P-256 key pairs, 128 kB
heap). What stops it now is the metadata itself: 112.5 kB of the 128 kB
heap allocated, the rest in small holes. About 265 B per object, against
the estimate's 0.3 kB: the fill level the token reports is now pessimistic
rather than optimistic, and creation goes on past "full".

New finding: nothing keeps the reserve. After the restart, the first
search loads every object to build the index (19 s for 424 objects on
QEMU), and the heap is then so full that `C_FindObjectsInit()` fails
(CKR_DEVICE_MEMORY, a 4 kB request with 17 kB free, largest block
3.5 kB); signing still works. Before the fix, the array failed while
67 kB was still free and so kept room for operations by accident.
`CFG_PKCS11_TA_HEAP_RESERVE` is only used for the reported fill level.
Option: refuse the creation of a token object (CKR_DEVICE_MEMORY) once
the metadata estimate reaches the budget, so the reserve stays for the
operations. (Done, next section.)

### The reserve kept, and the heap kept in large blocks (2026-12-08)

Decision: enforce the reserve. optee_os b3990923f refuses a token
object with CKR_DEVICE_MEMORY when the statistics leave no room for one
more; session objects are not limited; a reserve of 0 gives the earlier
behaviour. optee_test ba5cac8 adds test 1068: create small token data
objects until refused, check the refusal came from the budget (objects
left 0) and not from a failed allocation, then that the full token still
searches all its objects, creates a session object, and takes a token
object again after one is destroyed.

The first run of 1068 failed on v8 and v7, and showed what a byte budget
alone does not give: large free blocks.

1. At the 129th object of one session, the client's handle table, one
   array doubled when full, needed 4 kB: the heap had 95 kB free, in
   blocks of at most 3.6 kB. Each creation had left a 1-3 kB free block
   before the object's two long-lived records (struct pkcs11_object,
   128 B in the heap map, and the index, 112 B): the template and the
   serialized attributes are allocated first in the command and freed at
   its end.
2. The failed handle allocation went to the error path of
   create_object(), which opened the storage file of a token object that
   had no UUID yet, with a NULL object ID. Upstream since 334316feab74
   (2020). Fixed on pqc (036cef929) and on a master branch of its own,
   `pkcs11-create-err-cleanup`, for a separate pull request.

Decision: a chunked handle table, then a slab for the per-object
records. A static region for the records (the heap cut to the reserve)
was not taken: operations on an empty token need more than the 48 kB
reserve (ML-DSA-87 47 kB, xtest 1007 73.5 kB, 1004 232 kB, table in
VERIFICATION.md).

- optee_os 51513e001: handles in chunks of 16 entries (256 B on arm64),
  added when all are in use, freed when none is.
- optee_os 3318e0931 (`ta/pkcs11/src/slab.c`): struct pkcs11_object and
  the index come from 2 kB heap pages of size classes 64 to 384 B; a
  larger index goes to the heap. A page is freed with its last record; a
  freed record is wiped. The heap map after 330 objects: 28 free blocks
  instead of 232, but each command's transients leave a 1,808 B block
  before the page it allocates, which a 2 kB page no longer fits once the
  rest is used (46 kB free, largest 2,000 B). So a page falls back to
  1 kB, then 512 B, when no 2 kB block is free. The statistics count each
  record's slot and its share of the page.
- optee_os 1101bf4a5: on armv7 (smaller records, 399 objects in the
  budget) the search of 1068 still failed: C_FindObjectsInit() collected
  the handles found in an array reallocated one entry larger per match.
  Now chunks of 62 handles.

Results (optee_os 1101bf4a5, optee_test ba5cac8): xtest pkcs11 v8 10,421
and v7 10,189 subtests, none failed. 1068 stops at the budget: v8 345
objects, v7 399, as many as the statistics give as room. The
fill-and-reopen run with the probes (`fragprobe5`, before the search
chunks; P-256 key pairs, 128 kB heap):

| Run | Before (array) | List in file | + reserve | + slab |
|---|---|---|---|---|
| New token | 220 objects | 424 | 348 | 344 |
| After a restart, adding | 282 | 482 | 348 (refused) | 344 (refused) |
| Listing after a restart | works | CKR_DEVICE_MEMORY | 348 objects, 25 s | 344 objects, 23 s |

The first search after a restart reads every object to build the index:
12.7-14.5 s for about 345 objects on QEMU (open question 2: persisting
the index).

Three arrays grown with each object were in the way, one after the other
(the object list of the token, the handle table, the search results);
the TA has no other per-object array left. A large request of an
operation can still fail on a heap that holds many objects, as the
reserve counts bytes; the slab keeps the free memory in fewer, larger
blocks.

## Security points

- **Rollback between loads.** Today an object, once loaded, stays in memory
  for the life of the TA instance, so a normal world that rolls the REE FS
  back to an older copy of an object file only affects the next TA start.
  With eviction, the same rollback takes effect at the next reload, within
  one session: for example an older version of an object whose
  CKA_EXTRACTABLE or CKA_WRAP_WITH_TRUSTED was changed since. Only rollback
  protection of the storage (RPMB-anchored REE FS, CFG_REE_FS_INTEGRITY_RPMB,
  or the RPMB FS) closes this; document it with the option, and consider
  keeping the index's copy of the security-relevant attributes as the
  reference to compare a reloaded object against.
- **Wiping.** Evicted attributes contain private keys: free them wiped.
- **Timing.** Whether an object is cached shows in the time of an operation
  (0.37 s on QEMU); another session could learn which keys were used
  recently. Minor, noted.
- The search index holds CKA_ID / CKA_LABEL of private objects: it must
  stay in TA memory and storage only, and searches keep applying the access
  check to it as to the objects.
- Later item: per-object access for named users (C_LoginUser), as
  vendor-defined owner and group attributes (VERIFICATION.md, C_LoginUser).
  The index would hold them with the other access attributes, so that
  searches stay correct per user without loading objects.

## Testing

- A pkcs11 xtest case with more objects than a small cache holds (a test
  build with a few kB of `CFG_PKCS11_TA_OBJ_CACHE_SIZE`): create, search by
  each indexed attribute and by a non-indexed one, use each key, modify,
  destroy, and check results and handles stay right throughout.
- The measurement scripts of 2026-12-07 again: capacity, unloaded cost,
  search and signature times cold and warm, across a restart.
- A churn workload for fragmentation: create / destroy mixed sizes for a
  while, watching the largest free block of each allocator context.

## Open questions

1. The default arena size: proposed 64 kB (a few PQC identities, or about
   55 P-256 key pairs), after the 256 kB capacity measurement.
2. The first-search time on target hardware (IMX93EVK, i.MX 6SoloX), which
   decides whether the index needs persisting.
3. Whether part 2 (smaller bookkeeping) goes upstream on its own first.
