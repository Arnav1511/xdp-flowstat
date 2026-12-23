# xdp-flowstat

[![CI](https://github.com/Arnav1511/xdp-flowstat/actions/workflows/ci.yml/badge.svg)](https://github.com/Arnav1511/xdp-flowstat/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

An XDP program that counts ingress packets by address family, IP protocol and
source address before the kernel network stack sees them. A Go loader serves
the protocol counters as Prometheus metrics and the busiest sources as JSON.

It is small on purpose. The interesting part is not the counting — it is where
the counting happens, and what the kernel makes you prove before it will let you
do it there.

```
xdp_flowstat_packets_total{family="ipv4",protocol="icmp"}   15
xdp_flowstat_packets_total{family="ipv6",protocol="icmp"}    8
xdp_flowstat_packets_total{family="non_ip",protocol="other"} 9
```

![Packets enter the XDP program, which updates three BPF maps and passes every packet to the network stack. The Go process reads the maps when /metrics or /topn is requested.](docs/architecture.svg)

To follow one packet through each check and map update, open
[docs/index.html](docs/index.html) in a browser after cloning. It is a single
page with no dependencies.

- [Quick start](#quick-start)
- [How it works](#how-it-works) — XDP's position, CO-RE, the verifier, complexity
- [Top talkers](#top-talkers): the LRU map, eviction, floods, read cost
- [Throughput](#throughput): what was measured, where, and how to repeat it
- [Design decisions](#design-decisions)
- [What it does not do](#what-it-does-not-do)
- [Reference](#reference)

---

## Quick start

```bash
make build              # clang -target bpf + bpf2go + go build
make up                 # create an isolated veth pair in its own netns (runs sudo itself)
sudo ./bin/flowstat -iface veth-fs0 -mode native

# elsewhere
sudo ip netns exec flowstat ping -c 5 10.200.0.1
curl -s localhost:2112/metrics | grep xdp_flowstat
curl -s localhost:2112/topn
```

Ctrl-C detaches. `make down` removes the harness.

The loader **refuses to attach to any interface carrying a default route** —
every one of them, IPv4 (`/proc/net/route`) and IPv6 (`/proc/net/ipv6_route`),
skipping reject routes — unless you pass `-force`. "Every" matters: with wired
and Wi-Fi both up there is a default route on each, and guarding only the first
one listed can leave the interface carrying your SSH session exposed. A faulty XDP program on
the NIC carrying your SSH session will lock you out of the machine, and a rule
enforced only by care is a rule that fails at 1am.

---

## How it works

### Where XDP sits

XDP runs inside the driver's NAPI poll loop, on the raw DMA'd buffer, **before
the kernel allocates an `sk_buff`**. Everything else about its performance
follows from that one fact.

```
NIC DMAs frame into the RX ring
   │
   ├─► XDP                    raw buffer. no sk_buff exists yet.
   │
   ├─► alloc_skb()            ~200B of metadata, cache misses
   ├─► GRO coalescing
   ├─► ingress qdisc  ─► tc BPF     sk_buff exists, GRO done
   ├─► netfilter PREROUTING (iptables / nftables)
   ├─► routing decision
   └─► netfilter INPUT ─► socket demux
```

Consequences:

- **`XDP_DROP` costs a pointer bump.** The page returns straight to the driver's
  recycle ring; you never paid for the `sk_buff`. That is a structural claim
  about work skipped, not a throughput measurement — see the note below.
- **`struct xdp_md` is almost empty** — `data`, `data_end`, `data_meta`,
  `ingress_ifindex`, `rx_queue_index`, `egress_ifindex`. No protocol fields, no
  metadata, because none has been computed yet. That austerity *is* the
  performance story, visible in the type.
- **`XDP_TX` and `XDP_REDIRECT`** can bounce or forward a packet without the
  stack ever seeing it. Load balancers and DDoS scrubbers live here.

**`XDP_DROP` is not measured here.** This program only ever passes packets, so
[Throughput](#throughput) measures what *observing* costs. The argument above
rests on where the hook sits, not on a benchmark.

### What XDP cannot do that tc BPF can

| | XDP | tc BPF |
|---|---|---|
| Direction | **ingress only** | ingress **and** egress |
| `sk_buff` metadata | none — no `mark`, `priority`, cgroup, socket | full access |
| GRO | runs **before** it, sees wire frames | runs after, sees coalesced segments |
| Interface support | needs driver support for native mode | anything: veth, tunnels, bonds, `lo` |
| Packet growth | `bpf_xdp_adjust_head/tail`, limited by headroom | grows freely, skb handles fragmentation |

Both limitations trace back to the same sentence: *before `sk_buff` allocation,
receive only*. "Which process generated this traffic" is structurally
unanswerable from XDP, because the socket association does not exist yet.

The usual caveat: `BPF_XDP_DEVMAP` and `BPF_XDP_CPUMAP` programs (5.8+) do run
on the egress side of an `XDP_REDIRECT`. Neither is a general TX hook — you
cannot attach one to an interface and observe locally-generated traffic.

### CO-RE, and why there are no kernel headers here

`bpf/xdp_flowstat.c` includes `vmlinux.h` and nothing from `<linux/...>`. That
file is generated from the running kernel's own BTF:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h  # make vmlinux
```

3.4 MB, ~167k lines, every type the kernel knows about — reconstructed from the
type information the kernel ships about itself (`CONFIG_DEBUG_INFO_BTF=y`).

Without CO-RE, reading a field 40 bytes into a struct compiles to
`load 4 bytes from (pointer + 40)`, with `40` baked into the instruction stream.
Ship that to a kernel built with one extra `#ifdef` earlier in the struct and
you silently read the neighbouring field. No error. Wrong data.

`vmlinux.h` opens with:

```c
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
```

which makes clang emit a **relocation record** instead of a constant: *"this
instruction reads the field named `protocol` in `struct iphdr` — patch in
whatever offset it has here."* At load time the loader reads the target kernel's
BTF, resolves the field by name, and rewrites the instruction before the
verifier sees it.

**CO-RE is dynamic linking for struct field offsets.** You ship unresolved
symbols; the loader resolves them against the kernel it finds.

What breaks it: a kernel without BTF (nothing to resolve against); a field
genuinely renamed or removed, unless guarded with `bpf_core_field_exists()`; and
the nasty one — a field whose *meaning* changed while its layout did not. CO-RE
fixes layout, not semantics, so that loads fine and reports garbage.

**Scope note.** This program does not actually need CO-RE. `struct
xdp_md` is stable UAPI and `ethhdr`/`iphdr`/`ipv6hdr` are wire formats; none of
them move. Compiling with and without `preserve_access_index` yields identical
offsets (`0xc`, `0xe`, `0x22`, `0x9`). CO-RE earns its keep when you read
*internal* kernel structs from tracing programs. Knowing where the boundary sits
matters more than invoking the acronym.

### What the verifier is actually doing

The verifier is an abstract interpreter that walks every reachable path through
the program's control flow graph before the kernel will run it. Per register it
tracks:

- a **type** — `SCALAR_VALUE`, `PTR_TO_CTX`, `PTR_TO_PACKET`,
  `PTR_TO_PACKET_END`, `PTR_TO_MAP_VALUE_OR_NULL`, `PTR_TO_STACK`, …
- for scalars, a **known-bits mask** plus signed and unsigned min/max bounds
- for packet pointers, a **range** (`r`) — how many bytes past this pointer are
  *provably* readable

Fresh out of `ctx->data`, a packet pointer is `pkt(r=0)`: you have proven
nothing. Reading `eth->h_proto` is `off=12 size=2`, and the test `off + size <= r`
gives `12 + 2 <= 0`. Rejected.

What widens the range is **comparing a derived pointer against `data_end`**. The
verifier splits its analysis at the branch and, on the fall-through path,
records that those bytes exist:

```
0: (61) r2 = *(u32 *)(r1 +4)      ; R2=pkt_end()
1: (61) r1 = *(u32 *)(r1 +0)      ; R1=pkt(r=0)
2: (bf) r5 = r1                   ; R5=pkt(r=0)
3: (07) r5 += 14                  ; R5=pkt(off=14,r=0)     ← range still zero
4: (2d) if r5 > r2 goto pc+178    ; R5=pkt(off=14,r=14)    ← range now 14
```

Nothing was loaded. No packet arrived. **The comparison itself is the proof.**
That is why eBPF packet-parsing code looks paranoid: the checks are not runtime
guards, they are the only way to convince a static analyser that a pointer is
safe before a single packet exists.

Two things that catch people out: the range attaches to a *specific register*,
so re-reading `ctx->data` resets it; and any helper that can move the packet
(`bpf_xdp_adjust_head`) invalidates every packet pointer you hold.

Map lookups fail differently. `bpf_map_lookup_elem` returns
`PTR_TO_MAP_VALUE_OR_NULL`, a type that is not dereferenceable at all. The NULL
check narrows the **type**, not a range.

What that check is *for* depends on the map. An array lookup with an in-range
key can never return NULL at runtime, so there the check only satisfies the
verifier. A hash lookup returns NULL whenever the key is absent, so in
`count_src` it is ordinary, necessary control flow.

### The proof chain, measured

`scripts/verifier-lab.sh` removes each safety check in turn, compiles, and tries
to load. **Every variant compiles cleanly** — the verifier is a load-time gate,
not a compile-time one. Measured with clang 19.1.1 on a GitHub-hosted runner,
kernel 7.0.0-1020-azure, by the
[Measure workflow](.github/workflows/measure.yml). `make lab` repeats it locally,
and gave the same result for every row on the development laptop (kernel
7.0.0-44-generic):

| Check deleted | `off` | `r` proven | processed | states |
|---|---|---|---|---|
| NULL (source lookup) | — | — | 75 | 7 |
| NULL (source re-lookup) | — | — | 114 | 11 |
| NULL (protocol counter) | — | — | *loads* | |
| NULL (insert counter) | — | — | *loads* | |
| zeroing the IPv4 key | — | — | *loads* | |
| ethernet header | 12 | **0** | 5 | 0 |
| VLAN header | 16 | 14 | 26 | 2 |
| IPv4 header | 31 | 22 | 45 | 4 |
| IPv6 header | 30 | 22 | 152 | 15 |
| IPv6 option header | 63 | 62 | 203 | 19 |
| IPv6 fragment header | 70 | **0** ⚠ | 314 | 30 |
| *baseline, all present* | — | — | **1585** | **147** |

Every `off` reconciles against the parse position. `off=31` is 14 (ethernet) +
4 + 4 (two VLAN tags) + 9 (`ip->protocol`) — the verifier followed the VLAN loop
through both iterations and knows exactly where it ended up.

`r` climbs `0 → 14 → 22 → 62` as each surviving check adds to what is proven.
Each rejection is the *next* thing wanting more range than the *previous* check
established.

**The fragment-header row is the interesting one.** Every other rejection reads
`id=0`; that one reads `R5(id=9, off=70, r=0)` — a fresh pointer id, and a
proven range back to zero. The cause is one line in the extension-header walk:

```c
cur += ((__u32)opt->hdrlen + 1) * 8;   // hdrlen comes from the packet
```

After adding a **runtime value** to a packet pointer, the verifier can no longer
track a static offset. It assigns a new id and resets the range to zero, because
it genuinely does not know where `cur` landed — only an upper bound. So the next
check is not defensive repetition: after a variable advance you are proving
things from scratch, every iteration. If you ever see `id=N` with `r=0` deep in
a program, that is the tell.

### What the verifier does not catch

Three variants load. Each one is worth understanding.

**The two array NULL checks.** When the verifier can see that an array key is a
constant within bounds, it knows the lookup cannot fail and drops the NULL
requirement. Whether it *can* see that depends on where the compiler put the
key. Stage 5 of this program stored it at `fp-12`, halfway into an 8-byte stack
slot, where constants are not tracked, and deleting the check was rejected. The
current build stores it at `fp-24`, which is aligned, and the same deletion
loads. Both were tested on the same kernel version. The checks stay: a proof
that depends on the compiler's stack layout is not one to rely on.

**Zeroing the source key.** Passing uninitialised stack to a helper used to be
rejected for everyone. This kernel allows it for a privileged loader, so the
variant loads and would hash leftover stack bytes into the key, letting one
source show up as several. That is a correctness bug, and the verifier only
promises safety.

### Complexity

Two limits, and they are the *same constant* used twice:

```c
if (attr->insn_cnt == 0 ||
    attr->insn_cnt > (bpf_capable() ? BPF_COMPLEXITY_LIMIT_INSNS : BPF_MAXINSNS))
        return -E2BIG;
```

- **Program size** — `BPF_COMPLEXITY_LIMIT_INSNS` (1,000,000) privileged,
  `BPF_MAXINSNS` (4,096) unprivileged. A static count of instructions.
- **Complexity budget** — the same 1,000,000, but counting `insn_processed`:
  how many instructions the verifier *walks* while exploring paths.

Because verification is path-sensitive, the second grows faster than the first.
Adding VLAN and IPv6 parsing took the program from **57 to 196 instructions**
and to **1,220 processed**. Per-source counting took it to **292 instructions**
and **1,585 processed**, a bit over 5× the static size. A few-hundred-instruction program with heavy branching can exhaust
a million verifier steps while nowhere near the size limit, and fails with
`BPF program is too large. Processed N insn`.

What keeps it tractable is **state pruning**: the verifier caches states at
branch points and stops when it reaches one it has already proven equivalent or
more general. This program peaks at `max_states_per_insn 5` across 147 states.
Code that defeats pruning — unrolled loops with varying constants, many distinct
register states — is what actually burns the budget. The fixes are making code
uniform, `bpf_loop()`, or splitting into tail calls or global subprograms that
verify independently.

### Reading a load failure

| errno | Meaning | What to do |
|---|---|---|
| `EPERM` | missing `CAP_BPF` / `CAP_NET_ADMIN` | you are not root enough |
| `EACCES` | caps fine, **the verifier refused** | read the verifier log |
| `EINVAL` / `E2BIG` | malformed `bpf_attr`, oversized `insn_cnt` | usually never reached verification — look at your loader or ELF |

A verifier rejection surfacing as a *permissions* error sends people hunting for
capabilities they already have. Knowing which layer rejected you is the
diagnostic skill: the loader rejects before any syscall (wrong section name →
wrong program type inferred, fails instantly, no register dump), while the
verifier rejects inside `BPF_PROG_LOAD` with a wall of register states.

### Why cilium/ebpf and not libbpf

**Because libbpf means cgo, and cgo poisons the Go deployment story.** Cross
compilation breaks, static linking against musl becomes a fight, the container
image needs `libbpf.so` and a matching glibc, builds slow, and delve/pprof get
worse.

cilium/ebpf is pure Go — it implements the `bpf()` syscall and ELF loading
natively. `bin/flowstat` is a single static binary with the bytecode embedded
via `go:embed`; it needs no clang, no headers, no shared library at runtime. The
API is Go you already know: `signal.NotifyContext`, `errors.As`, `io.Closer`.

Reach for libbpf when your userspace is C anyway, when you need a kernel feature
the week it lands (libbpf is upstream and tracks the kernel; cilium/ebpf
reimplements and lags), or for the more exotic surfaces — USDT, `struct_ops`,
BPF iterators.

---

## Top talkers

`GET /topn` returns the busiest source addresses, IPv4 and IPv6 together:

```json
{
  "generated_at": "2026-12-23T04:30:00Z",
  "by": "packets",
  "map_entries": 2,
  "map_capacity": 4096,
  "inserts_total": 2,
  "top": [
    { "addr": "10.200.0.2", "packets": 7, "bytes": 686 },
    { "addr": "fd00:200::2", "packets": 5, "bytes": 590 }
  ]
}
```

`?n=5` overrides `-topn` for one request, and `?by=bytes` ranks by bytes. Bytes
are whole Ethernet frames as XDP sees them, without the FCS.

**One 16-byte key for both families.** IPv4 is stored IPv4-mapped
(`::ffff:a.b.c.d`). An IPv6 packet whose source is literally such an address
shares a counter with that IPv4 host. Those addresses should not appear on the
wire, and a test pins the behaviour.

**No new packet bounds checks.** Both source fields lie inside headers the
program had already proven readable.

**Two CPUs, one new source.** Both can miss the lookup at the same moment. The
insert uses `BPF_NOEXIST`, so exactly one succeeds and is counted in
`src_inserts`. The other looks the entry up again and adds to its own copy. If
the entry has already been evicted by then, that one sample is dropped.

### What eviction does

An LRU map never refuses a new source; it evicts an old one. Three consequences:

- **It is approximate.** The kernel tracks "referenced recently" with a flag per
  entry, not a strict order.
- **It starts before the map is full.** Free entries are handed to CPUs in
  batches, so some sit reserved on one CPU while another has to evict. In the
  integration test, 256 sources sent through a 64-entry map left **49** entries,
  not 64. Treat `-src-map-size` as an upper bound and size it with headroom.
- **An evicted source loses its history.** If it returns, it starts from one, so
  counts are "since last inserted", not "since start".

### Under a spoofed flood

An attacker who randomises source addresses makes almost every packet a new
source. Memory stays bounded and the nine protocol counters stay exact, but
`/topn` degrades: real sources can be evicted between their own packets, and
each spoofed packet pays for an insert, the slower path.

You can see it happening. `rate(xdp_flowstat_src_inserts_total[1m])` jumps to
near the packet rate. When it does, stop trusting `/topn` and use the protocol
counters. A larger map helps with many real clients. It does not help against
random sources, because the IPv6 address space is always larger.

### What per-CPU costs

Writes are cheap: each CPU adds to its own copy, with no atomics. Reads and
memory pay for it.

- **Memory** is `entries × possible CPUs × 16 bytes` of values plus per-entry
  overhead: 512 KiB of values for 4,096 entries on 8 CPUs. LRU maps are
  preallocated, so this is reserved at load.
- **Reads** copy every CPU's value for every entry on each `/topn` request, then
  a heap of size N picks the winners in `O(entries × log N)`.

Reads use `BPF_MAP_LOOKUP_BATCH`. Walking key by key restarts if the current key
is evicted mid-walk, which could count a source twice. A batch read moves by
hash bucket and cannot be rewound. It is still not a snapshot, since counters
keep moving during the read.

---

## Throughput

What does attaching the program cost? One CPU sends and receives 64-byte UDP
frames over the veth pair as fast as it can, with the program detached, then in
each mode.

| Mode | Received pps, median of 3 (min–max) | Against detached | Drops | CPU busy, all 4 | Program ns/packet |
|---|---|---|---|---|---|
| detached | 275,663 (275,590–284,757) | | 0 | 25.9% | |
| generic | 246,564 (246,546–246,717) | −10.6% | 0 | 25.3% | 129.7 |
| native (veth) | 234,955 (234,954–235,103) | −14.8% | 0 | 25.3% | 133.0 |

```bash
make build && make up
sudo ./scripts/bench.sh -d 5 -r 3 -s 64
```

| Environment | |
|---|---|
| Machine | GitHub-hosted VM, AMD EPYC 7763, 4 CPUs |
| Kernel | 7.0.0-1020-azure |
| Interface | `veth-fs0`, driver `veth` |
| Date | 2026-12-22 |

**How to read it**

- **These are single-core figures.** On veth the receive path runs on the CPU
  that sent the packet, so one saturated core (25% of four) does both jobs. Use
  the numbers to compare modes, not as a packet rate for real hardware.
- **The program takes about 130 ns per packet**: parsing, two map lookups and
  the updates, across about 250 sources already in the map. That comes from the
  kernel's own `bpf_stats`, in a separate pass because collecting it adds
  overhead. It does not include the cost of inserting new sources.
- **The hook costs more than the program.** Per packet, generic adds about
  430 ns in total and native about 630 ns.
- **Native is slower than generic here, the reverse of what a NIC should show.**
  A veth packet is already an `sk_buff`, so native mode has nothing to skip and
  has to convert the packet into an XDP buffer first. That explanation comes
  from how the driver works; the benchmark does not isolate it.

### The same benchmark on a laptop

Two runs on the development laptop: Intel i5-8250U, 8 CPUs, kernel
7.0.0-44-generic, `powersave` governor, 2026-12-23. Same veth pair, no drops.

| Mode | Run 1: median pps (min–max) | Against detached | ns/packet | Run 2: median pps (min–max) | Against detached | ns/packet |
|---|---|---|---|---|---|---|
| detached | 178,920 (178,828–201,327) | | | 188,139 (176,548–188,201) | | |
| generic | 166,775 (160,067–182,039) | −6.8% | 127.0 | 167,283 (161,577–167,432) | −11.1% | 145.7 |
| native (veth) | 164,523 (148,650–176,032) | −8.0% | 152.8 | 151,046 (150,883–161,485) | −19.7% | 150.1 |

```bash
sudo ./scripts/bench.sh -d 5 -r 3 -s 64    # run 1
sudo ./scripts/bench.sh -d 3 -r 7 -s 64    # run 2
```

**Trust the order, not the percentages.** Both runs put the medians in the same
order as the VM, and the program again costs roughly 130–150 ns per packet. But
the CPU was thermally throttling and a remote desktop session was running, so
the ranges overlap in run 1 and the overhead changes a lot between runs. The VM
figures above are the steadier ones.

**Not measured: native mode on a physical NIC.** The development laptop has a
Realtek `r8169` port with no cable and a Wi-Fi card that carries its SSH
session, so there was nothing suitable to test. The results above say nothing
about how native mode performs on a NIC.

> **Warning.** pktgen shares each packet it sends by default. Combined with
> generic XDP on veth, that hung a 7.0 kernel VM within 1,000 packets.
> `bench.sh` turns sharing off and refuses to run if it cannot. If you write
> your own pktgen setup, set `flag !SHARED`.

---

## Design decisions

**`-mode` is explicit, never defaulted.** cilium/ebpf's zero value means "try
driver, silently fall back to generic." Fine in production, wrong for
understanding what you built — you would never know which you got. Passing
`XDPDriverMode` means the kernel *errors* rather than falling back, so a
successful attach is evidence of native mode rather than a hope.
`generic` runs after `alloc_skb()`: same API, none of the benefit, testing only.

**`BPF_MAP_TYPE_PERCPU_ARRAY`, not `ARRAY` with atomics.** XDP runs in NAPI
context with preemption disabled, so a CPU cannot race with itself. Each CPU
increments its own copy with a plain `*val += 1` — no `__sync_fetch_and_add`, no
cache line bouncing between cores at line rate. The cost is paid once on the
read side, summing across CPUs.

**The map is read inside `Collect()`, on scrape.** A background ticker copying
into gauges would mean every scrape sees data up to one tick stale, and work
happening when nobody is asking.

**`CounterValue`, not `GaugeValue`.** These only increase. Prometheus needs the
type to handle a counter reset — the process restarting — correctly in `rate()`.

**A private registry, not `DefaultRegisterer`.** Nothing is exported unless this
binary asks for it, so a dependency cannot silently add series. Go runtime and
process collectors are registered explicitly.

**Cardinality is fixed at ten series.** Nine protocol counters and one insert
counter. Per-source counts are served as JSON instead of labels. Capping them at
"N labelled series" would not bound them either: every address that passes
through the top N leaves a series behind in Prometheus until it ages out, and a
flood of random sources would create them as fast as it is scraped. The cost of
this choice is that Prometheus keeps no history of individual talkers.

**The collector reads through a `counterSource` interface, not `*ebpf.Map`.**
That is what makes the exposition unit-testable with no kernel, no root and no
attached program (`make test`).

---

## What it does not do

Deliberate bounds, not oversights. The verifier requires every loop to be
bounded, so "how deep do we walk" is a design decision that must be made
explicitly rather than discovered.

| Limit | Effect |
|---|---|
| `MAX_VLAN_DEPTH = 2` | a frame with three or more tags counts as `non_ip` |
| `MAX_EXT_HDRS = 4` | a longer IPv6 extension chain counts as `ipv6`/`other` |
| ESP / AH not decoded | encrypted payloads count as `ipv6`/`other` |
| IPv4 options ignored | `ip->protocol` sits at a fixed offset, so `ihl` is not decoded |
| Truncated headers | a frame too short for its headers passes uncounted; if only an IPv6 extension header is cut off, the source is counted but the protocol is not |
| Per-source history | `/topn` is a point-in-time answer, and eviction resets a source |
| Access control | `/metrics` and `/topn` have no authentication, and `/topn` lists source addresses. The default `:2112` listens on every interface; use `-metrics-addr 127.0.0.1:2112` on a shared network |

The slot count is defined in both C (`SLOT_MAX`) and Go (`slotMax`). That is
not on this list, because `TestSlotCountMatchesBPFMap` reads the compiled map
definition out of the embedded ELF and fails if the two disagree — no kernel or
root required, since parsing the object makes no `bpf()` syscall.

`XDP_PASS` does not mean *delivered* — it means *handed to the stack*. Between
this hook and a socket sit `alloc_skb`, tc ingress, netfilter, routing and
socket demux, any of which can drop the packet. The gap between "counted here"
and "reached the application" is itself a useful diagnostic signal.

---

## Reference

### Requirements

- Linux 5.9+ with `CONFIG_DEBUG_INFO_BTF=y` (any modern distro kernel)
- clang 15+ and LLVM (`clang-19 llvm-19 libbpf-dev` on Ubuntu/Mint)
- Go 1.25+ (the floor set by cilium/ebpf and client_golang)
- root to attach (`kernel.unprivileged_bpf_disabled` is 2 on most distros)

`vmlinux.h` and `cmd/flowstat/flowstat_bpfel.{go,o}` are committed, so a fresh
clone builds without BTF or clang on the build host. Regenerate with
`make vmlinux` and `make generate`.

### Build

```bash
make build              # go generate (clang) + go build
make test               # unit tests — no root, no kernel
make itest              # integration tests — root, builds its own veth pair
make generate-docker    # build in a container if the host has no clang
```

### Test harness

XDP is ingress-only, so the program attaches to the **host** end of the pair.
Traffic originating in the namespace arrives on `veth-fs0`'s ingress; attaching
to `veth-fs1` would show you the opposite direction.

```
 ┌─ netns: flowstat ─┐              ┌─ host netns ──────────┐
 │  veth-fs1 ────────┼──────────────┼──── veth-fs0          │
 │  10.200.0.2/24    │              │     10.200.0.1/24     │
 └───────────────────┘              │        ▲              │
                                    │        └── XDP here   │
                                    └───────────────────────┘
```

```bash
make up      # create netns + veth pair (the target runs sudo itself)
make down    # tear down, detaching any XDP program first
```

### Tests

| Command | Root | What it proves |
|---|---|---|
| `make test` | no | exposition, key encoding, top-N order and ties, `/topn` parameters, default-route parsing, and that the C map definitions match the Go types |
| `make itest` | yes | the real program on a veth pair, generic and native: exact packets and bytes for four known sources, and LRU behaviour when overfilled |
| `make lab` | yes | what the verifier says when each check is removed |
| `make bench` | yes | throughput and CPU cost per mode |

CI runs the first two on every pull request, and fails if the committed eBPF
object is not what the C source compiles to.

### Flags

| Flag | Default | |
|---|---|---|
| `-iface` | *(required)* | interface to attach to |
| `-mode` | `native` | `native` or `generic` |
| `-metrics-addr` | `:2112` | listen address for `/metrics` and `/topn` |
| `-src-map-size` | `4096` | most sources tracked at once, up to 1,048,576 |
| `-topn` | `10` | sources returned by `/topn` |
| `-force` | `false` | allow attaching to a default-route interface |

### The full exposition

Ten series, fixed. Values below are from a veth carrying only IPv6 neighbour
discovery — which Stage 4 counted as `other` until the IPv6 parser separated it
out.

```
# HELP xdp_flowstat_packets_total Ingress packets observed by the XDP program, by address family and IP protocol.
# TYPE xdp_flowstat_packets_total counter
xdp_flowstat_packets_total{family="ipv4",protocol="icmp"} 0
xdp_flowstat_packets_total{family="ipv4",protocol="other"} 0
xdp_flowstat_packets_total{family="ipv4",protocol="tcp"} 0
xdp_flowstat_packets_total{family="ipv4",protocol="udp"} 0
xdp_flowstat_packets_total{family="ipv6",protocol="icmp"} 8
xdp_flowstat_packets_total{family="ipv6",protocol="other"} 0
xdp_flowstat_packets_total{family="ipv6",protocol="tcp"} 0
xdp_flowstat_packets_total{family="ipv6",protocol="udp"} 0
xdp_flowstat_packets_total{family="non_ip",protocol="other"} 0
# HELP xdp_flowstat_src_inserts_total Source addresses inserted into the per-source LRU map, including re-inserts after eviction.
# TYPE xdp_flowstat_src_inserts_total counter
xdp_flowstat_src_inserts_total 2
```

Go runtime and process collectors are also registered, so `go_*` and
`process_*` series appear alongside these.

### Verifying an attach

```bash
ip link show veth-fs0          # "xdp" = driver mode, "xdpgeneric" = fallback
sudo bpftool prog show | grep xdp_flowstat
```

`xlated NN B` is the BPF bytecode size; `jited NN B` is the same logic as native
machine code. The BPF link is refcounted against the loader process, so even
`SIGKILL` detaches it — the kernel does that, not the deferred `Close()`.

### The verifier lab

```bash
make lab            # full logs: every register state, every rejection
make lab-summary    # one screen: each check deleted, and what the kernel said
```

Line numbers are derived from the source at runtime, so the lab does not rot
when the program changes.

`bpf/testdata/` additionally holds two programs that fail at **different
layers** — `xdp_no_bounds_check.c` (verifier: range) and `xdp_wrong_section.c`
(loader: `SEC("tc")` infers `SchedCLS`, so it never reaches the verifier).

---

## Licensing

Userspace (`cmd/`, `scripts/`) is Apache-2.0. The eBPF program under `bpf/` is
GPL-2.0, which is not a stylistic choice: it declares
`char _license[] SEC("license") = "GPL"`, and the kernel checks that string
before allowing GPL-only BPF helpers. See [NOTICE](NOTICE).

## Roadmap

- **Stage 2** ✅ attach and detach cleanly
- **Stage 3** ✅ per-protocol counters in a `BPF_MAP_TYPE_PERCPU_ARRAY`
- **Stage 4** ✅ Prometheus exporter
- **Stage 5** ✅ VLAN and IPv6 parsing
- **Stage 6** ✅ per-source counters in a `BPF_MAP_TYPE_LRU_PERCPU_HASH`, top-N
  on `/topn`
- **Stage 7** ✅ throughput rig: detached, generic and native

Not planned here, but the natural next questions: `XDP_DROP` against
`iptables -j DROP`, native mode on a physical NIC, and the cost of the insert
path under a spoofed flood.
