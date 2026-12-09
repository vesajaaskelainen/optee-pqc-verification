# REE FS secure storage: where the time goes, and further optimizations

2026-12-07. Found while measuring the PKCS#11 TA with many token objects
(VERIFICATION.md, "PKCS#11 TA memory per token object, and capacity"); for
the discussion in the upstream PR (PR 9j of the upstreaming plan) or an issue, on how
far to go beyond it.

## Measured

QEMU v8, 168 PKCS#11 token objects (84 P-256 key pairs) stored and not
loaded; a temporary counter in `tee_fs_htree_read_block()` gives block reads
and time per TA command (`harness/patches/ree-fs-block-counter.patch`, split
by directory open and lookup in the measurement branch).

- One REE FS block read (4 KiB): about 380 µs for the request to
  tee-supplicant and 820 µs for the AES-GCM decryption and tag check. QEMU
  emulates the AES instructions; on hardware with crypto extensions the
  decryption should cost far less, and the world switch and
  tee-supplicant's file access dominate. To be measured on IMX93EVK and
  i.MX 6SoloX.
- Before PR 9j the directory was read one 120-byte entry per block read:
  a search over the 168 objects took 36,450 block reads, 57.6 s; creating
  a key pair 757, growing with every object stored.
- PR 9j reads the directory 32 entries at a time: 2,484 block reads and
  5.0 s per search, 63 per key pair creation, flat. Full regression and
  pkcs11 suites clean on v8 and v7.

Where the 2,484 block reads of a search go now:

| Part | Block reads | Share | Why |
|---|---|---|---|
| Reopening the directory | ~1,467 | 59 % | the directory handle is closed when its reference count drops to zero, between objects; each reopen (`tee_fs_dirfile_open()`) scans the whole directory to rebuild the bitmap of file numbers: about 0.8 reopens per object, 11 block reads each |
| Looking the object up | ~750 | 30 % | `tee_fs_dirfile_find()` scans from the start until it finds the entry |
| The object's own file | ~267 | 11 % | header, hash tree and data: about 1.6 per object |

A reopen reads 11 blocks of a directory of about 6 (174 entries × 120 B):
batches of 3,840 B do not line up with the 4 KiB blocks, so most of them
read two blocks.

## Further optimizations

Each with its expected effect on the search above (QEMU block reads per
object: 15 now).

1. **Block-aligned batches** (small, no caching). Read the directory from
   block boundaries in whole blocks, carrying an entry that straddles two
   blocks over. A reopen then reads about 6 blocks, not 11: per object
   about 10.5 instead of 15. Could go into PR 9j itself.
2. **Reuse verified directory state across operations.** Keep the bitmap
   of file numbers, which OP-TEE has verified, after the handle closes,
   tied to the directory's root hash and counter. A reopen reads and
   authenticates the hash tree header as today (one or two blocks); if the
   root and counter match, it skips the full scan. Removes most of the 59 %;
   memory N/8 bytes.
3. **A compact lookup map.** Per directory entry a 4-byte hash of (TA
   UUID, object ID) and its index, kept with the state of idea 2: a lookup
   reads the one block holding the entry, a match confirmed against the
   entry as now. Removes most of the 30 %; 8 bytes per entry (8 kB for 1000
   objects), with a configurable cap above which lookups fall back to the
   batched scan.
4. **A cache of one or two decrypted directory blocks** (4-8 kB), for the
   scans that remain (the free-slot search on creation).

With 2 and 3 a search would cost about 3-4 block reads per object, about
four times less than now (about 1.2 s instead of 5 s on QEMU for 168
objects), approaching the floor of the object files themselves.

Not proposed: the whole directory in memory. At 120 B per entry it is
120 kB for 1000 objects, in a core heap that all TAs share and that is
often 64-128 kB in total. Whatever is cached must be bounded and
independent of the number of objects, or capped.

## Constraints for any caching in the REE FS

- **Survive a tee-supplicant restart.** The REE FS holds tee-supplicant's
  file descriptor numbers (`fdp->fd`) only while a file is open; a new
  tee-supplicant process does not know them, or has reused the numbers for
  other files (the hash tree then fails the reads). Cache only contents
  OP-TEE has verified, never descriptors: the directory is still opened
  through tee-supplicant for each operation. Any failed request drops the
  cache. (Whether tee-supplicant can be restarted at all is itself open:
  VERIFICATION.md, "Upstream issues found on the way", item 2.)
- **Formatting and rollback behave as today.** Cached state is valid only
  for the directory root hash and counter it was built from; any mismatch,
  failed hash check or missing file drops it and reopens the directory from
  storage, which takes the same decision as today: with a monotonic counter
  above zero, a missing dirf.db is `TEE_ERROR_SECURITY` unless
  `CFG_REE_FS_ALLOW_RESET`. A cache must never make a formatted or rolled
  back storage look valid.
- **OP-TEE is the only writer.** Its own updates keep the cache coherent;
  external changes are caught by the root hash and counter.
- **Bounded memory**, with the cache optional or capped.

## Measurements the discussion can ask for

- Per-object block reads and time per search and creation, for N = 10,
  50, 170 objects, before and after each idea (the counter patch, and
  `scripts/guest/pkcs11-objpersist.sh` fill / reopen across a QEMU
  restart, built with `MEASURED_BOOT_FTPM=n`).
- The same on IMX93EVK (ELE) and i.MX 6SoloX (CAAM), where the request and
  the decryption weigh differently from QEMU.
- xtest regression 6000-6020 (secure storage) for each step.
- Core heap use with idea 3 at its cap.
