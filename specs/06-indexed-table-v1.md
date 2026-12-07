# SAC1 indexed integer table profile v1

The optional snapshot profile `sac.indexed_table.v1`, application version 1,
represents a finite mapping from unsigned 32-bit integers to byte strings.
Presence is independent of value length. The profile uses existing SAC1
frames, codecs, and child locators and adds no core kinds or required features.
Resource directory semantics are independent of the table.

## Routing

A snapshot declares the ordinary kind-8 record
`["sac.indexed_table.v1", "root", 1, bitmap]`. Nodes below it use the same
record with type `"branch"`. The four-byte payload is a little-endian
presence bitmap. Set bits correspond to children ordered by increasing bit
index, with exactly one child per set bit.

Beginning with the root, branch shifts are 29, 24, 19, 14, 9, 6, and 3.
The corresponding slot counts are 8, 32, 32, 32, 32, 8, and 8.
At each branch, the slot is `(key >> shift) & (slot_count - 1)`.
Bits at or above the slot count are reserved and must be clear. A missing
slot proves absence for that prefix. Present slots in the shift-3 branch
reference value pages. Other present slots reference the next branch.
The root may be empty. Other branches must contain at least one child.
Pages and branches with identical bytes and child IDs may
be shared by different prefixes.

## Value pages

The shift-3 branch references a schema-1 kind-7 byte object whose canonical
size, including the eight-byte object prefix, is at most 128 KiB. The first
body byte is the presence bitmap for the key's three low bits, followed by
eight little-endian cumulative end offsets into the body. Data begins at
offset 33 and values are concatenated in slot order. Offsets must be
nondecreasing and within the body, and the last equals the body length. An
absent slot cannot advance the offset. Present slots may be empty. A page
must contain at least one present slot.

Readers authenticate each visited frame and validate its role and payload
before returning values or misses from that frame. A lookup need not visit
unselected branches. All references use normal SAC1 child IDs and locators,
so existing closure copying and relocation preserve the table.

## Dense layout

A root payload starting with the ASCII bytes `DEN1` denotes a dense table.
It contains a little-endian u32 first key and u64 row count, followed by
one 36-byte directory commitment per shard. Keys cover exactly the declared
consecutive range, which must fit within u32. The table has at most 512
shards. Each shard contains up to 256 blocks of 32 rows, with only the
final shard and block possibly short. An empty table has no shards or children.

There are two ordered kind-7 schema-1 children per shard, the block directory
and the data slab. Each root commitment contains the slab body length
as a little-endian u32 and the 32-byte SHA-256 digest of the directory body.
The directory has one 36-byte record per block, containing the block start
within the slab as a little-endian u32 and the SHA-256 digest of the encoded
block. The slab begins at the first block and ends at the last. Block lengths
are differences between consecutive starts, using the slab length for the
last block.

The first four bytes of a block store the little-endian decoded block length.
The high bit marks LZ4 block encoding and is removed from that length. With
the high bit clear, the remaining bytes are exactly the decoded block body.
A decoded block is at most 30 KiB and starts with one u16 cumulative end
offset per row, relative to the start of the value bytes after those offsets.
Offsets must be nondecreasing and the final offset must equal the length of
the value bytes. Empty values are present rows with equal start and end
offsets.

The root authenticates the directory bytes, which authenticate each encoded
block before it can be decompressed or interpreted. A reader can borrow
or read selected ranges of a stored slab after validating its physical
frame envelope. In this path, the profile commitments authenticate those
ranges. Positional readers may coalesce adjacent stored frames. Standard
full-frame decoding is used for compressed outer frames. An archive-wide
closure check still verifies the canonical object IDs for every slab and
directory. Relocating or recompressing the outer frames keeps the profile
commitments valid.
