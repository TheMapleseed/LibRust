.. image:: LibRust.png
   :alt: LibRust

==========
LibRust
==========

**LibRust** (crate family **purelibc**) is a Linux C standard library written in
Rust on raw system calls. It is a **drop-in replacement for the system libc**
for freestanding Linux programs: ISO C, POSIX, and the common Linux userspace
ABI, delivered as a **static archive** — no glibc, no musl, and no ``libc``
crate in the final link.

Purpose
=======

LibRust exists so C and ``#![no_std]`` Rust programs can link a **complete,
auditable Linux libc** without depending on the host’s glibc or musl:

- Ship a **static** ``libpurelibc_c.a`` + freestanding headers under ``include/``.
- Match the **public** Linux/glibc userspace contract programs actually call
  (ISO C, POSIX, pthreads, stdio, resolv/NSS ``files``/``dns``/``compat``,
  ``dlopen`` for in-process DSOs, …).
- Prefer **fail-closed** security behavior (credentials, ``AT_SECURE``, NSS
  reload, resolver sticky state, spawn/fd hygiene) over silent mixed state —
  rules live in ``docs/security-policy.kdl``.
- Validate continuously with Docker-hosted gates (``scripts/check.sh``), and
  drive long-term behavioral parity with the **GNU C Library testsuite**.

It is **not** a Rust ``libc`` crate substitute, not a musl fork, and not a
dynamic ``libc.so.6`` / ``ld.so`` replacement.

Status
======

- **Maturity:** active development — production-minded static Linux libc under
  continuous review, **not** an auditor-certified glibc substitute.
- **Target OS / arches:** Linux only — ``aarch64`` and ``x86_64``.
- **Completeness goal:** public Linux libc drop-in (ISO C + POSIX + common
  Linux userspace; not glibc-private ``_IO_*`` / RPC / loadable NSS ``.so``
  plugins). Headers under ``include/``; required-symbol contract in
  ``abi/drop-in-required.kdl`` (growing checklist, not behavioral proof).
- **Host OS for development:** any machine with Docker (including macOS).
  Purelibc has no macOS/Windows syscall ABI; builds and tests run in Linux
  containers or on Linux CI runners.
- **Formal compliance driver:** the **GNU C Library testsuite**
  (``scripts/run-glibc-tests.sh``) — upstream glibc ``tst-*.c`` / ``test-*.c``
  against purelibc. That is the bar for glibc behavioral compliance.
- **Engineering gate (merge bar):** ``scripts/check.sh`` — rustfmt, clippy
  ``-D warnings``, workspace unit tests, freestanding ELF purity, archive +
  drop-in ABI audit, multi-file C11 ``purelibc-cc`` probe, glibc crt startup,
  fortify abort diagnostics, ``[patch.crates-io] libc`` consumer.
- **Optional portable suite:** `libc-test`_ (``scripts/run-libc-test.sh``) —
  useful ISO/POSIX signal, **not** a substitute for the glibc suite.
- **Compilers / platforms exercised:** GCC and Clang; ``linux/arm64`` and
  ``linux/amd64`` via ``scripts/in-docker.sh`` / the matrix runner.
- **Latest verified local battery** (2026-12-11, Docker ``linux/arm64``,
  ``PURELIBC_CC_HOST=gcc``), recorded in ``TEST_RESULTS.kdl``:

  =============== ============================================================
  Suite           Result
  =============== ============================================================
  ``check.sh``    **PASS** (full gate, including 115 ``purelibc`` unit tests)
  ``libc-test``   **23 FAIL** (known gaps; ``popen`` fixed; not the merge bar)
  glibc suite     **Not green** — harness advanced past module link; run phase
                  incomplete this pass (OrbStack ``/bin/sh`` exec failures after
                  heavy parallel link). Assembled partial: **334 PASS**,
                  **103 FAIL**, large **BUILD-FAIL** residue (math/elf/…);
                  formal compliance remains WIP.
  =============== ============================================================

.. _libc-test: https://repo.or.cz/libc-test.git
.. _glibc: https://sourceware.org/glibc/

What you get
============

======= ================================================================
Surface What it is
======= ================================================================
Headers ``include/`` — freestanding C ABI headers (no glibc/musl includes)
Archive ``libpurelibc_c.a`` — static library with C symbols + CRT ``_start``
Wrapper ``scripts/purelibc-cc`` — compile/link C as if it were a system CC
Rust API ``purelibc`` crate — callable from ``#![no_std]`` Rust as well
======= ================================================================

A C program linked with ``purelibc-cc`` should have:

- no ``DT_NEEDED`` shared libraries,
- no ``PT_INTERP`` dynamic loader,
- no ``GLIBC_*`` / ``libc.so`` / ``ld-linux`` / ``ld-musl`` strings,
- no undefined ``U`` symbols in ``nm``.

Non-goals
=========

- Native macOS, iOS, Windows, or WASI libc.
- Shipping a dynamic ``libc.so`` / ELF interpreter as the primary product.
- glibc-private surfaces: ``_IO_*``, RPC/NIS, loadable NSS plugin ``.so``
  modules (``nsswitch.conf`` ``files``/``dns``/``compat`` are honored), versioned
  ``GLIBC_*`` binary drop-in of ``libc.so.6``.
- Bit-identical glibc/musl internals. The product is a **Linux libc drop-in**
  for C programs (headers + archive + test gates), not a Rust ``libc`` crate
  substitute and not a musl fork.

Repository layout
=================

::

   crates/
     pure-syscall/       Raw Linux syscalls by architecture
     purelibc-core/      Safe algorithms (math, printf guts, strings, …)
     purelibc-alloc/     Heap + spinlocks
     purelibc-arch/      Asm, TLS, setjmp, fenv, CRT pieces
     purelibc/           C ABI surface (stdio, pthread, net, dlfcn, …)
     purelibc-archive/   Builds libpurelibc_c.a (export-symbols + crt)
     libc-pure/          Thin packaging / re-exports as needed
   include/              Public C headers
   scripts/              check, libc-test, Docker, compiler wrapper, matrix
   tools/librust-matrix/ Host matrix runner (Tokio + Rayon; not in libc workspace)
   docker/               Debian Bookworm + Rust + gcc/clang image
   examples/             Freestanding Rust hello / smoke binary
   docs/                 Security policy (``.kdl``) and related notes
   abi/                  ABI notes / audit helpers
   TEST_RESULTS.kdl      Last matrix summary (auto-generated)
   .github/workflows/    CI (this repo + reusable consumer workflow)

Requirements
============

Local (recommended path)
------------------------

- Docker (OrbStack, Docker Desktop, or engine) with ability to
  ``--cap-add=SYS_ADMIN`` (needed for libc-test ``pivot_root``).
- Git, for cloning ``libc-test`` on first run.

Inside the image (provided by ``docker/Dockerfile``)
---------------------------------------------------

- Rust toolchain (``rustc`` / ``cargo``, edition **2024**)
- ``rustfmt``, ``clippy``
- ``gcc`` and ``clang``
- ``binutils`` (``readelf``, ``nm``)

Quick start
===========

Build the static archive
------------------------

On macOS or Linux with Docker::

   ./scripts/in-docker.sh cargo build -p purelibc-archive --release

The archive lands at ``$CARGO_TARGET_DIR/release/libpurelibc_c.a``
(default volume: ``/cargo-target`` inside the container).

Compile a C program (no glibc/musl)
----------------------------------

::

   ./scripts/in-docker.sh sh -c '
     export PURELIBC_CC_HOST=gcc   # or clang
     cat > /tmp/hi.c <<EOF
   #include <stdio.h>
   int main(void) {
       puts("hello from purelibc");
       return 0;
   }
   EOF
     /work/scripts/purelibc-cc -O2 -o /tmp/hi /tmp/hi.c
     /tmp/hi
   '

``PURELIBC_CC_HOST`` selects the host C compiler that ``purelibc-cc`` drives
(``gcc`` or ``clang``). Headers come only from ``include/``; the link is
``-nostdlib -static`` against ``libpurelibc_c.a``.

Rust freestanding example
-------------------------

::

   ./scripts/in-docker.sh cargo build -p freestanding-hello --release
   ./scripts/in-docker.sh sh -c '/cargo-target/release/freestanding-hello'

Architecture choice
-------------------

::

   # native arm64 container (default on Apple Silicon hosts)
   ./scripts/in-docker.sh …

   # x86_64 container (Rosetta / qemu as provided by your Docker engine)
   PLATFORM=linux/amd64 ./scripts/in-docker.sh …

Testing
=======

Run the full local battery (what Status above summarizes)::

   ./scripts/in-docker.sh sh scripts/check.sh
   PURELIBC_CC_HOST=gcc ./scripts/in-docker.sh sh scripts/run-libc-test.sh
   PURELIBC_CC_HOST=gcc ./scripts/in-docker.sh sh scripts/run-glibc-tests.sh

Full in-tree check (merge bar)
------------------------------

``scripts/check.sh`` runs fmt, clippy (``-D warnings``), unit tests, freestanding
ELF audits, multi-file C11 integration via ``purelibc-cc``, and related gates::

   ./scripts/in-docker.sh sh scripts/check.sh
   PLATFORM=linux/amd64 ./scripts/in-docker.sh sh scripts/check.sh

GNU C Library testsuite (formal compliance)
-------------------------------------------

::

   PURELIBC_CC_HOST=gcc   ./scripts/in-docker.sh sh scripts/run-glibc-tests.sh
   PURELIBC_CC_HOST=clang ./scripts/in-docker.sh sh scripts/run-glibc-tests.sh

Clones upstream `glibc`_ into ``$CARGO_TARGET_DIR/glibc`` (first run), compiles
its ``tst-*.c`` / ``test-*.c`` sources with ``purelibc-cc`` plus the support
shim under ``scripts/glibc-test/``, and writes ``PASS`` / ``FAIL`` /
``BUILD-FAIL`` / ``UNSUPPORTED`` lines to
``$CARGO_TARGET_DIR/glibc-test-run/REPORT``. Prefer a native Linux runner when
OrbStack intermittently fails to exec ``/bin/sh`` after heavy parallel links.

Optional: portable libc-test
----------------------------

::

   PURELIBC_CC_HOST=gcc   ./scripts/in-docker.sh sh scripts/run-libc-test.sh
   PURELIBC_CC_HOST=clang ./scripts/in-docker.sh sh scripts/run-libc-test.sh

Portable ISO/POSIX suite (historically maintained alongside musl). Useful, but
**not** a substitute for the glibc testsuite above.

Full matrix (what ``TEST_RESULTS.kdl`` records)
-----------------------------------------------

::

   ./scripts/run-test-matrix.sh

The script prefers the host-side Rust runner ``tools/librust-matrix``:

- **Tokio** — concurrent Docker cells (bounded by ``JOBS``, default ``2``)
- **Rayon** — parallel fail-log detail extraction and KDL assembly

That tool lives outside the ``no_std`` purelibc workspace (host ``std`` only).
If ``cargo`` cannot build it, the script falls back to a sequential shell loop.

Default matrix:

- platforms: ``linux/arm64``, ``linux/amd64``
- compilers: ``gcc``, ``clang``
- suites: ``check``, ``glibc-tests`` (add ``libc-test`` optionally)

Override with environment variables::

   PLATFORMS="linux/amd64" COMPILERS="clang" SUITES="glibc-tests" JOBS=4 \
     ./scripts/run-test-matrix.sh

Results are written to **``TEST_RESULTS.kdl``** at the repository root.

Continuous integration (GitHub Actions)
=======================================

This repository
---------------

Workflows under ``.github/workflows/``:

============= ============================================================
Workflow      Role
============= ============================================================
``ci.yml``    Runs on push / pull_request to ``main`` (and manual dispatch)
``reusable-ci.yml``
              Reusable workflow other repositories can ``workflow_call``
============= ============================================================

Jobs cover ``linux/amd64`` and ``linux/arm64`` runners where available, with
``gcc`` and ``clang``, running ``check`` and ``libc-test``. Artifacts include
``TEST_RESULTS.kdl`` when the matrix job produces one.

**Billing:** GitHub Actions minutes are charged to **whoever owns the
repository that runs the workflow** (this fork, or your org). Public
repositories on GitHub-hosted runners follow GitHub’s current public-repo
policy; private repositories consume the owner’s plan minutes. LibRust does
not proxy or bill CI for you — use your own GitHub org, GitHub Enterprise,
or self-hosted runners and pay GitHub (or your cloud) directly.

Using LibRust CI from another repository
----------------------------------------

Point a workflow in **your** repo at the reusable workflow. Authentication is
ordinary GitHub Actions: public reusable workflows need no special token; private
source repos need a token/PAT with ``actions:read`` (or org access) that **you**
configure as a secret.

Example (public LibRust, your app repo). A copy-paste template also lives at
``examples/github-consumer-ci.yml``::

   # .github/workflows/purelibc.yml  (in YOUR repository)
   name: purelibc gate

   on:
     push:
     pull_request:
     workflow_dispatch:

   jobs:
     librust:
       uses: TheMapleseed/LibRust/.github/workflows/reusable-ci.yml@main
       with:
         librust_repository: TheMapleseed/LibRust
         librust_ref: main          # pin a tag or commit SHA for releases
         run_check: true
         run_libc_test: true
         compilers: "gcc clang"
         # Optional: restrict arches / runners you pay for
         # runner_platforms: ubuntu-latest|linux/amd64
       secrets:
         # Optional — only if your runners hit Docker Hub rate limits
         DOCKERHUB_USERNAME: ${{ secrets.DOCKERHUB_USERNAME }}
         DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}

Pin the reusable workflow itself as well as ``librust_ref``::

   uses: TheMapleseed/LibRust/.github/workflows/reusable-ci.yml@<commit-sha>

Self-hosted / paid runners
--------------------------

Pass your runner label as the left-hand side of ``runner_platforms``::

   jobs:
     librust:
       uses: TheMapleseed/LibRust/.github/workflows/reusable-ci.yml@main
       with:
         librust_ref: main
         runner_platforms: self-hosted|linux/amd64

Or run ``scripts/run-test-matrix.sh`` / ``scripts/in-docker.sh`` on any Linux
agent with Docker. Registry logins, caches, and private submodules use **your**
``${{ secrets.* }}`` — LibRust never needs them for the default public path.

Caches and credentials checklist
--------------------------------

- **GitHub Actions cache / OIDC / package registries:** configure in *your*
  workflow or org settings; the reusable workflow does not embed third-party
  cloud keys.
- **Private fork of LibRust:** grant the calling workflow access under GitHub →
  Settings → Actions → General → Access, and pass a fine-scoped token if
  required by your org policy.
- **Docker Hub rate limits:** use a personal or org Docker Hub login secret on
  *your* runners if pulls are throttled; the default image is built from
  ``docker/Dockerfile`` (``rust:1-bookworm`` + clang).

Crate map (Rust)
================

================== ========================================================
Crate              Responsibility
================== ========================================================
``pure-syscall``   Architecture-specific syscall numbers and wrappers
``purelibc-core``  ``#![forbid(unsafe_code)]`` algorithms and constants
``purelibc-alloc`` ``malloc`` family, ``GlobalAlloc``, locks
``purelibc-arch``  TLS, setjmp, fenv, CRT ``_start``, asm shims
``purelibc``       Public C ABI modules (stdio, pthread, net, ``dlfcn``, …)
``purelibc-archive`` Emits ``libpurelibc_c.a`` with ``export-symbols`` + ``crt``
``libc`` (``libc-pure``)
                   Compatibility naming / re-export package as needed
================== ========================================================

Important feature flags on ``purelibc``:

- ``export-symbols`` — export real C names (``malloc``, ``write``, …). Enable
  only in the final archive or freestanding binary; **never** in unit tests
  that still link the host libc.
- ``crt`` — provide process ``_start``.

Environment variables
=====================

==================== ======================================================
Variable             Meaning
==================== ======================================================
``PLATFORM``         Docker platform for ``in-docker.sh`` (default
                     ``linux/arm64``)
``CARGO_TARGET_DIR`` Cargo target directory (container default
                     ``/cargo-target``)
``PURELIBC_CC_HOST`` Host C compiler for ``purelibc-cc`` (``gcc`` / ``clang``)
``PURELIBC_REBUILD`` Set to ``1`` to force rebuilding ``libpurelibc_c.a``
``LIBC_TEST_DIR``    Override libc-test checkout path
``PLATFORMS`` / ``COMPILERS`` / ``SUITES``
                     Matrix overrides for ``run-test-matrix.sh``
``JOBS``             Max concurrent matrix cells for ``librust-matrix``
                     (default ``2``)
==================== ======================================================

Design notes
============

- **Edition:** Rust 2024; workspace ``rust-version`` is set in the root
  ``Cargo.toml``.
- **Panic:** ``abort`` in ``dev`` and ``release`` (no unwinding across the C ABI).
- **Dynamic linking:** in-process ELF ``dlopen`` / ``dlsym`` / TLS (including
  TLSDESC paths used by Clang on aarch64) enough for libc-test DSOs — not a
  full glibc ``ld.so`` replacement.
- **Rosetta / VirtualApple:** soft anonymous ``PROT_NONE`` budgeting and
  ``RLIMIT_DATA`` handling exist so OOM probes return ``ENOMEM`` instead of
  trapping under Apple’s x86_64 emulation. Real Linux kernels keep the normal
  syscall path.

Security / fail-closed
======================

House rules live in ``docs/security-policy.kdl``. Product paths prefer aborting
or returning ``EAGAIN`` over leaving mixed credentials, wiping a trusted
``nsswitch.conf`` on a single I/O glitch, or freeing live resolver state.

======= ================================================================
Area    Policy summary
======= ================================================================
setxid  Create-gate + ``/proc/self/task`` census; orphan ``(tid,cookie)``
        tickets; abort after ``direct()`` if a sibling still holds old
        credentials. No ``/proc`` → ``EAGAIN`` (no single-thread fast path).
NSS     ``ConfProbe::{Present,Missing,Unknown}``; blank a previously loaded
        config only after dual-confirmed ``ENOENT``/``ENOTDIR`` streaks
        (``NSS_MISSING_CONFIRM``). Transient ``stat`` errors never credit
        deletion. ``__nss_configure_lookup`` denied under ``AT_SECURE``.
resolv  Per-thread ``__res_state`` (TLS + sticky ``tid``/cookie table).
        Reclaim only on cookie mismatch or listing-proven task absence;
        mid-publish (``cookie == 0``) is never freed. ``fork`` child resets
        sticky slots (TLS-owned pointer kept).
fork    Async cancel disabled across the library-lock bundle so cancel cannot
        orphan module ``lock_raw`` holds (pwd/grp/shadow/netdb/nss/…).
fds     ``closefrom`` / spawn fail closed on non-``EBADF``; corrupt dents →
        ``EINVAL``. ``fexecve`` is ``execveat(AT_EMPTY_PATH)`` only.
signals User APIs cannot inject or permanently block ``SIGCANCEL`` /
        ``SIGSETXID`` (internal mask stripped from temporary masks).
AT_SECURE
        CRT builds fail closed until the auxiliary vector is installed;
        once latched from ``AT_SECURE``, sticky for the process. Non-CRT
        builds (unit tests) do not treat a missing vector as permanent
        secure execution. ``uid``/``gid`` mismatch is re-checked live.
======= ================================================================

Contributing / development loop
===============================

1. Prefer ``./scripts/in-docker.sh`` for all builds and tests.
2. Keep warnings denied (``RUSTFLAGS=-D warnings``, clippy ``-D warnings``).
3. Keep ``docs/security-policy.kdl`` in sync when changing setxid, NSS,
   resolv sticky state, fork lock bundling, spawn/closefrom, or ``PURELIBC_*``
   trust boundaries.
4. After behavioral changes, run at least::

     ./scripts/in-docker.sh sh scripts/check.sh
     PURELIBC_CC_HOST=gcc ./scripts/in-docker.sh sh scripts/run-libc-test.sh

5. For a release-quality signal, run ``./scripts/run-test-matrix.sh`` and commit
   the updated ``TEST_RESULTS.kdl`` when you intend to publish a status snapshot.

Known gaps
==========

- No dynamic ``libc.so`` / ELF interpreter as the primary product.
- In-process ``dlopen`` is a static-image loader (no full unload;
  ``RTLD_NEXT`` unsupported).
- Rosetta / VirtualApple soft ``PROT_NONE`` / ``RLIMIT_DATA`` paths are
  host-specific workarounds, not general Linux semantics.
- **``libc-test`` (optional):** 23 known failures as of 2026-12-11, including
  ``basename``, ``memstream``, ``pthread_cancel`` / cancel races, ``strftime``,
  ``wordexp``, ``ilogb``, ``malloc-brk-fail``, ``clocale_mbfuncs``,
  ``api/main``. ``popen``/``pclose`` after unread pipe buffer is fixed.
- **glibc testsuite (formal bar):** not yet green; many ``BUILD-FAIL`` entries
  (especially ``math`` / ``elf`` / ``iconvdata``) and remaining runtime
  ``FAIL`` s. Harness also hits intermittent OrbStack ``/bin/sh`` exec
  failures after large parallel link waves — re-run on native Linux CI for a
  cleaner signal.
- Treat production use as a **Linux static libc under active review**, not as
  an auditor-certified glibc substitute.

License
=======

LibRust is free software licensed under the **GNU General Public License
version 3 or later** (``GPL-3.0-or-later``). See ``LICENSE`` for the full text.

Links
=====

- Source: https://github.com/TheMapleseed/LibRust
- Upstream libc-test: https://repo.or.cz/libc-test.git
- Matrix results: ``TEST_RESULTS.kdl``
