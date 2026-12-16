# syntax=docker/dockerfile:1.7
#
# Commit-image Dockerfile (SMALL form, PREFERRED) — builds ON TOP of the org C/C++ base
# image (ghcr.io/savantenvs/base). The base already provides debian + clang/llvm +
# libFuzzer/afl++ + the identities + the build-contract ENV, so this only adds the
# per-commit build (built on top of the prebuilt base, rather than building the toolchain in-image).
#
# Build (from the repo root):
#   DOCKER_BUILDKIT=1 docker build -f mayhem/Dockerfile \
#       --build-arg COMMIT=$(git rev-parse HEAD) \
#       [--build-arg SOURCE_DATE_EPOCH=$(date +%s)] \
#       -t mytag .

# The org base, pinned to a fixed DATE-tagged base (YYYYMMDD; shared by all integrations
# minted against it). Use the current dated tag; pin by digest in production: ...base@sha256:<digest>.
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
# SOURCE_DATE_EPOCH stays an ARG (available to build.sh); do NOT bake it as an ENV — an
# empty value breaks clang ("must be a non-negative decimal integer") both here and for
# any in-image rebuild. build.sh unsets it when empty.
ARG SOURCE_DATE_EPOCH

# Sanitizer override: the base exports SANITIZER_FLAGS (ASan+UBSan, halting) as the default.
# To change it for a build (e.g. ASan-only, or add MSan): --build-arg SANITIZER_FLAGS="...".
# Declare it WITHOUT a default (no '='): an undefaulted ARG lets the base ENV flow through to
# build.sh when not passed, and an explicit --build-arg overrides it. (An empty default — `=` —
# would instead shadow the base ENV and silently wipe the sanitizers.)
ARG SANITIZER_FLAGS
# Coverage (optional, off by default): instrument the TEST build to measure how much of the project
# the suite exercises — --build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping".
# Empty by default (no effect on the normal oracle build); build.sh appends it to the test build only.
ARG COVERAGE_FLAGS=
# Build parallelism (optional). build.sh falls back to nproc when unset: --build-arg MAYHEM_JOBS=8
ARG MAYHEM_JOBS=

# If mayhem/build.sh needs EXTRA apt packages, install them as root before the build
# (re-pin to SOURCE_DATE_EPOCH first for reproducibility — repro-sources-list.sh ships
# in the base):
#   USER root
#   RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
#       apt-get update && apt-get install -yq --no-install-recommends <pkgs> \
#    && rm -rf /var/lib/apt/lists/*
#   USER mayhem

# Anything the upstream build would download, or a library apt lacks or ships at the wrong version, is
# built once from pinned source into a static prefix under /opt/toolchains/deps/<name>-<version>/
# (root-owned, world-readable, no .so); build.sh just points at it, e.g. via PKG_CONFIG_PATH
# (SPEC §6.2 item 19). The source stays in $d/src and the build runs out of tree with -gdwarf-3, so
# backtraces show /opt/toolchains/deps/... paths and the harness binary stays DWARF <= 3. Example:
#   USER root
#   ARG JANSSON_VER=2.14.1
#   ARG JANSSON_SHA256=<sha256 of the tarball>
#   RUN d=/opt/toolchains/deps/jansson-${JANSSON_VER} && mkdir -p "$d/src" /tmp/dep-build \
#    && curl -fsSL -o /tmp/dep.tgz \
#         https://github.com/akheron/jansson/releases/download/v${JANSSON_VER}/jansson-${JANSSON_VER}.tar.gz \
#    && echo "${JANSSON_SHA256}  /tmp/dep.tgz" | sha256sum -c - \
#    && tar -xzf /tmp/dep.tgz --strip-components=1 -C "$d/src" && cd /tmp/dep-build \
#    && "$d/src/configure" --prefix="$d" --disable-shared --enable-static CFLAGS="-O2 -g -gdwarf-3" \
#    && make -j"$(nproc)" install \
#    && cd / && rm -rf /tmp/dep-build /tmp/dep.tgz && chmod -R a+rX "$d"
#   USER mayhem

# Libraries fptn's packet/protocol code needs, from the (SOURCE_DATE_EPOCH-pinnable) Debian archive.
USER root
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends \
      libboost-dev libboost-locale-dev libspdlog-dev libfmt-dev libprotobuf-dev protobuf-compiler \
      libidn2-dev libgtest-dev pkg-config libprotoc-dev libssl-dev nlohmann-json3-dev libbrotli-dev \
      libre2-dev libcpp-httplib-dev \
 && rm -rf /var/lib/apt/lists/*

# YaFF (fptn-project/yaff): the protoc plugin that generates fptn's YaFF wire code (upstream fetches
# main.zip through a local Conan recipe). Pinned by commit + sha256, built once from $d/src against
# Debian's protobuf 3.21: the three seds are API-compat fixes for 3.21 (upstream targets protobuf 5.29;
# Conan's recipe patches the same sources). Result: $d/bin/protoc-gen-yaff plus the runtime headers
# in $d/include (header-only runtime). Uninstrumented, -gdwarf-3.
ARG YAFF_COMMIT=d6f74675374b587ce24112c284abd54a92090221
ARG YAFF_SHA256=904f06b460c82e60b0303a73c7f53f2735c795adb7de8e5d1327fb0ac2987576
RUN d=/opt/toolchains/deps/yaff-${YAFF_COMMIT} && mkdir -p "$d/src" "$d/bin" "$d/include/yaff" /tmp/yaff-build \
 && curl -fsSL -o /tmp/yaff.tgz https://github.com/fptn-project/yaff/archive/${YAFF_COMMIT}.tar.gz \
 && echo "${YAFF_SHA256}  /tmp/yaff.tgz" | sha256sum -c - \
 && tar -xzf /tmp/yaff.tgz --strip-components=1 -C "$d/src" \
 && sed -i '/compiler\/cpp\/helpers.h/d; s/compiler::cpp::StripProto/compiler::StripProto/; s/printer(stream.get())/printer(stream.get(), 0x24)/' \
      "$d/src/src/protoc-plugin/protoc_plugin.cpp" \
 && cp -r "$d/src/include/." "$d/include/" \
 && sed 's/@PROJECT_VERSION_MAJOR@/0/;s/@PROJECT_VERSION_MINOR@/1/;s/@PROJECT_VERSION_PATCH@/0/;s/@YAFF_VERSION_NUMBER@/100/;s/@PROJECT_VERSION@/0.1.0/' \
      "$d/src/include/yaff/version.h.in" > "$d/include/yaff/version.h" \
 && protoc -I"$d/src/include" --cpp_out="$d/include" "$d/src/include/yaff/proto/options.proto" \
 && cd /tmp/yaff-build \
 && for s in "$d/include/yaff/proto/options.pb.cc" "$d"/src/src/compilation/*.cpp "$d"/src/src/protoc-plugin/*.cpp; do \
      clang++ -std=c++20 -O1 -g -gdwarf-3 -include sstream -include optional -include cstdint \
        -include google/protobuf/io/printer.h -I"$d/include" -I"$d/src/src" -c "$s" -o "$(basename "$s").o" || exit 1; \
    done \
 && clang++ *.o -lprotoc -lprotobuf -lpthread -o "$d/bin/protoc-gen-yaff" \
 && cd / && rm -rf /tmp/yaff-build /tmp/yaff.tgz && chmod -R a+rX "$d"

# jwt-cpp (header-only; upstream takes it from Conan as jwt-cpp/0.7.2): pinned tag tarball + sha256.
ARG JWTCPP_VER=0.7.2
ARG JWTCPP_SHA256=6e815d86c168eb521a27937d603747dec0ca3c39ffc12d6fa72e2cf78a5b02d2
RUN d=/opt/toolchains/deps/jwt-cpp-${JWTCPP_VER} && mkdir -p "$d/src" \
 && curl -fsSL -o /tmp/jwt.tgz https://github.com/Thalhammer/jwt-cpp/archive/refs/tags/v${JWTCPP_VER}.tar.gz \
 && echo "${JWTCPP_SHA256}  /tmp/jwt.tgz" | sha256sum -c - \
 && tar -xzf /tmp/jwt.tgz --strip-components=1 -C "$d/src" \
 && cp -r "$d/src/include" "$d/include" && rm -f /tmp/jwt.tgz && chmod -R a+rX "$d"
# tobiaslocker/base64 (header-only; upstream FetchContent-downloads the unpinned master.zip, and the
# repo has no tags): pinned commit tarball + sha256. Used by ConfigFile::Parse (fuzz_config_token).
ARG BASE64_COMMIT=8d96a2a737ac1396304b1de289beb3a5ea0cb752
ARG BASE64_SHA256=82052eff2e63d07399cfabc78f0af101aba8c080e2996fd77bcd231acd502b6d
RUN d=/opt/toolchains/deps/base64-${BASE64_COMMIT} && mkdir -p "$d/src" \
 && curl -fsSL -o /tmp/b64.tgz https://github.com/tobiaslocker/base64/archive/${BASE64_COMMIT}.tar.gz \
 && echo "${BASE64_SHA256}  /tmp/b64.tgz" | sha256sum -c - \
 && tar -xzf /tmp/b64.tgz --strip-components=1 -C "$d/src" \
 && cp -r "$d/src/include" "$d/include" && rm -f /tmp/b64.tgz && chmod -R a+rX "$d"
USER mayhem

# Source enters from the build CONTEXT (the CI checkout): the FULL repo (incl. .git
# history) is copied to /mayhem as `mayhem`; build.sh builds in place.
USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

# Anything a Dockerfile step materializes into the tree (downloaded fixtures, generated headers,
# vendored deps) MUST be committed or (re)created by build.sh: rlenv's patch grader runs
# `git clean -ffdX` before every graded build, so a gitignored, untracked file is gone by then and
# every honest patch scores zero (SPEC §6.2 item 16; verify-repo.sh checks it).
#
# OPTIONAL compile-cache pre-fill (SPEC §6.2 item 18). Bases minted with /opt/mayhem/ccache/prefill
# run the build under rlenv's pinned ccache, so the patch grader's first (otherwise cold) rebuild is
# warm — this is what keeps large C/C++ targets inside the build time limit. Older bases fall back to
# the plain build; a missing or stale pre-fill only costs a cold cache. Never enable ccache in
# build.sh or via ENV/PATH, and keep the compiler resolving by name (CC=clang) or nothing is cached.
RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

# Run the project's functional tests at build time IF the repo ships them (mayhem/test.sh is
# optional — omit it only when the repo has no tests meaningful for RL). A failing suite fails the
# image build, so the commit image is guaranteed to build AND pass its own tests.
RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh — repo ships no functional tests"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
