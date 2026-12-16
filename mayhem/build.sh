#!/usr/bin/env bash
#
# mayhem/build.sh — build this repo's fuzz harness(es). EDIT per repo.
#
# Runs inside the commit image (mayhem/Dockerfile) as `mayhem` in /mayhem. The base image
# (ghcr.io/savantenvs/base) already exports the build contract — use these, don't redefine:
#   CC, CXX             stock clang / clang++
#   LIB_FUZZING_ENGINE  -fsanitize=fuzzer   (link into each harness that has a LLVMFuzzer entry)
#   SANITIZER_FLAGS     -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
#                       (ASan + UBSan, both set to HALT — so Mayhem catches memory AND UB defects)
#   DEBUG_FLAGS         -g -gdwarf-3   (DWARF debug info — always on for fuzz/standalone builds,
#                       independent of the sanitizer off-switch; DWARF version must be < 4)
#   RUST_DEBUG_FLAGS    -C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3
#                       (thread through RUSTFLAGS on every cargo-fuzz build)
#   GO_DEBUG_FLAGS      -gcflags=all=-N -l
#                       (thread through go build / go-fuzz-build so the linked ELF keeps symbols)
#   SRC                 /mayhem (the repo source)
#
# Contract: build EVERYTHING here — one runnable binary per fuzz harness, AND the project's test
# suite (so mayhem/test.sh only has to RUN it, never compile). Keep it ADDITIVE (build upstream as
# upstream documents; don't edit upstream files). IMPORTANT: build the PROJECT ITSELF with
# $SANITIZER_FLAGS and $DEBUG_FLAGS (not just the harness) so the fuzzed code is instrumented
# AND carries DWARF < 4 symbols — otherwise ASan/UBSan only see the harness, not the library
# you're trying to find bugs in, and backtraces won't resolve project source lines. Build the TEST
# suite with the project's NORMAL flags (a clean, independent build) so test.sh stays an honest
# functional oracle and won't false-fail on benign UB. Leave the test binary/runner where test.sh
# expects it.
set -euo pipefail

# clang rejects SOURCE_DATE_EPOCH='' (empty) — it must be unset or a valid integer.
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

# Build knobs come from the ENVIRONMENT (overridable), with sane defaults — no if-statements,
# just parameter-expansion fallbacks. Default sanitizers are the base's ASan+UBSan (halting); override
# per build via the Dockerfile's `--build-arg SANITIZER_FLAGS="..."`.
# NB: SANITIZER_FLAGS uses `=` (no colon) on purpose — `=` only fills when the var is UNSET, so an
# explicit EMPTY value (`--build-arg SANITIZER_FLAGS=`) is honored and builds with NO sanitizers
# (useful when you want the program's natural crash / full backtrace, not an ASan report). The other
# knobs use `:=` (default on empty too). MAYHEM_JOBS sets build parallelism (falls back to nproc).
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
# DEBUG_FLAGS carries DWARF debug info INDEPENDENTLY of the sanitizer off-switch (so an empty
# SANITIZER_FLAGS still yields DWARF symbols). DWARF MUST be < 4 (Mayhem triage can't read >=4); clang-19's
# plain `-g` emits DWARF-5, so `-gdwarf-3` is explicit. Apply $DEBUG_FLAGS to the fuzz/harness/standalone
# builds (NOT the test/oracle build). Rust/Go carry the same intent via their language flags below.
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${RUST_DEBUG_FLAGS:=-C debuginfo=2 -C force-frame-pointers=yes -C llvm-args=-gdwarf-3}"
: "${GO_DEBUG_FLAGS:=-gcflags=all=-N -l}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
# COVERAGE_FLAGS: empty by default → no effect on the normal oracle build. Set it via the Dockerfile's
# `--build-arg COVERAGE_FLAGS="-fprofile-instr-generate -fcoverage-mapping"` to instrument the TEST
# build for source-coverage measurement (how much of the project the test suite actually exercises —
# a quality signal for the oracle; complements the anti-reward-hack sabotage check). APPEND it to the
# test build's compile+link flags in step 3 (NOT the fuzz build); after `test.sh` runs, merge with
# `llvm-profdata` and report with `llvm-cov`. Empty value is honored (`=`, not `:=`).
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS RUST_DEBUG_FLAGS GO_DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# fptn's own build is CMake + Conan 2 (boost 1.90, protobuf 5.29, BoringSSL, a custom yaff protoc
# plugin) with unpinned FetchContent zips at configure time. The fuzzed code here is the packet layer
# (src/common/network, header-only), the protobuf wire deserializer and the "tls" obfuscator of
# src/fptn-protocol-lib; those translation units build against the pinned Debian -dev packages, so we
# compile exactly those upstream sources (the same files fptn-protocol-lib's CMakeLists.txt lists)
# with the project's compile definitions, instead of running the network-bound Conan build.
B="$SRC/mayhem/build"            # gitignored by upstream's `build/` rule
mkdir -p "$B/proto" "$B/obj" "$B/test"

DEFS=(-DFPTN_WITH_LIBIDN2 -DFPTN_VERSION=\"0.0.0\" -DFPTN_DEFAULT_MTU_SIZE=1420
      -DFPTN_DEFAULT_SNI=\"google.com\" -DFPTN_IP_PACKET_MAX_SIZE=1400 -DFPTN_ENABLE_PACKET_PADDING=1
      -DFPTN_PROTOBUF_PROTOCOL_VERSION=0x01 -DFPTN_USER_OS=\"Linux\"
      -DFPTN_CLIENT_DEFAULT_SPLIT_TUNNEL_DOMAINS=\"ru,su,рф,xn--p1ai,vk.com,yandex.com,userapi.com,yandex.net,clstorage.net\"
      -DFPTN_CLIENT_DEFAULT_BLACKLIST_DOMAINS=\"solovev-live.ru,ria.ru,tass.ru,1tv.ru,ntv.ru,rt.com,lenta.ru\"
      -DFPTN_SERVER_DEFAULT_BLACKLIST_DOMAINS=\"solovev-live.ru,ria.ru,tass.ru,1tv.ru,ntv.ru,rt.com,lenta.ru\"
      -DJWT_DISABLE_PICOJSON -DBOOST_ASIO_HAS_CO_AWAIT -DBOOST_ASIO_HAS_CO_SPAWN -DBOOST_ASIO_HAS_COROUTINES)
YAFF="$(ls -d /opt/toolchains/deps/yaff-* | head -1)"   # pinned YaFF plugin + runtime headers (Dockerfile)
JWTCPP="$(ls -d /opt/toolchains/deps/jwt-cpp-* | head -1)"   # pinned header-only jwt-cpp (Dockerfile)
BASE64="$(ls -d /opt/toolchains/deps/base64-* | head -1)"     # pinned header-only base64 (Dockerfile)
INC=(-I"$SRC/src" -I"$B/proto" -I"$YAFF/include" -I"$JWTCPP/include" -I"$BASE64/include")
SPD_CFLAGS=$(pkg-config --cflags spdlog)
LIBS=($(pkg-config --libs spdlog) -lprotobuf -lidn2 -lboost_locale -lssl -lcrypto -lpthread)

# Generated protobuf code (regenerated only when the .proto changes; protoc is the pinned apt one).
if [ ! -f "$B/proto/protocol.pb.cc" ] || [ "$SRC/src/fptn-protocol-lib/protocol/protocol.proto" -nt "$B/proto/protocol.pb.cc" ]; then
  protoc -I"$SRC/src/fptn-protocol-lib/protocol" --cpp_out="$B/proto" "$SRC/src/fptn-protocol-lib/protocol/protocol.proto"
fi
# Generated YaFF code from the same .proto (what upstream's yaff_generate() does).
if [ ! -f "$B/proto/protocol.yaff.cpp" ] || [ "$SRC/src/fptn-protocol-lib/protocol/protocol.proto" -nt "$B/proto/protocol.yaff.cpp" ]; then
  protoc -I"$SRC/src/fptn-protocol-lib/protocol" -I"$YAFF/include" --plugin=protoc-gen-yaff="$YAFF/bin/protoc-gen-yaff" \
    --yaff_out="$B/proto" "$SRC/src/fptn-protocol-lib/protocol/protocol.proto"
fi

LIB_SRCS=(
  "$B/proto/protocol.pb.cc"
  "$B/proto/protocol.yaff.cpp"
  "$SRC/src/fptn-protocol-lib/protocol/yaff/yaff_serializer.cpp"
  "$SRC/src/fptn-protocol-lib/protocol/protobuf/protobuf_serializer.cpp"
  "$SRC/src/fptn-protocol-lib/https/obfuscator/methods/tls/tls_obfuscator.cpp"
)

# compile <outdir> <flags...> -- builds every LIB_SRCS file into <outdir>, echoes object paths.
compile_lib() {
  local out="$1"; shift
  mkdir -p "$out"
  local objs=() s o
  for s in "${LIB_SRCS[@]}"; do
    o="$out/$(basename "$s").o"
    $CXX -std=c++20 "$@" "${DEFS[@]}" "${INC[@]}" $SPD_CFLAGS -c "$s" -o "$o"
    objs+=("$o")
  done
  echo "${objs[@]}"
}

# 1) The project sources, instrumented with the sanitizers + DWARF 3 (and SanCov via -fsanitize=fuzzer-no-link).
FUZZ_FLAGS=($SANITIZER_FLAGS $DEBUG_FLAGS -O1)
FUZZ_OBJS=$(compile_lib "$B/obj/fuzz" "${FUZZ_FLAGS[@]}" -fsanitize=fuzzer-no-link)

$CXX ${SANITIZER_FLAGS} $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/obj/lsan_off.o"
$CC ${SANITIZER_FLAGS} $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/obj/standalone_main.o"

# The client's access-token parser (fptn-client/config/config_file.cpp, ConfigFile::Parse: base64 ->
# brotli -> nlohmann JSON). Its other members call the speed estimator (HTTPS api_client, BoringSSL-only
# TLS fingerprinting); fuzz_config_token never calls them, so the TU is compiled with -ffunction-sections
# and its harness linked with --gc-sections, which drops those unreferenced members instead of linking
# the client's networking stack.
$CXX -std=c++20 "${FUZZ_FLAGS[@]}" -fsanitize=fuzzer-no-link -ffunction-sections "${DEFS[@]}" "${INC[@]}" \
  -I"$SRC/src/fptn-client" $SPD_CFLAGS -c "$SRC/src/fptn-client/config/config_file.cpp" -o "$B/obj/config_file.o"

# 2) Harnesses: libFuzzer binary + run-once standalone reproducer each.
for h in fuzz_ip_packet fuzz_protobuf fuzz_tls_obfuscator fuzz_yaff fuzz_jwt fuzz_config_token; do
  EXTRA=()
  [ "$h" = fuzz_config_token ] && EXTRA=("$B/obj/config_file.o" -lbrotlidec -fuse-ld=lld -Wl,--gc-sections)
  $CXX -std=c++20 "${FUZZ_FLAGS[@]}" -fsanitize=fuzzer-no-link "${DEFS[@]}" "${INC[@]}" $SPD_CFLAGS \
    -c "$SRC/mayhem/harnesses/$h.cpp" -o "$B/obj/$h.o"
  $CXX "${FUZZ_FLAGS[@]}" $LIB_FUZZING_ENGINE "$B/obj/$h.o" "${EXTRA[@]}" $FUZZ_OBJS "$B/obj/lsan_off.o" \
    "${LIBS[@]}" -o "$SRC/$h"
  $CXX "${FUZZ_FLAGS[@]}" "$B/obj/$h.o" "$B/obj/standalone_main.o" "${EXTRA[@]}" $FUZZ_OBJS "$B/obj/lsan_off.o" \
    "${LIBS[@]}" -o "$SRC/$h-standalone"
done

# 3) Upstream's own gtest suites, with NORMAL flags (no sanitizers) — test.sh runs them. Each is built from
# the same sources upstream's tests/{common,server,fptn-client}/CMakeLists.txt list for it. Upstream
# includes cpp-httplib as <httplib/httplib.h> (Conan layout); Debian ships /usr/include/httplib.h, so a
# one-symlink include dir in the (gitignored) build tree bridges the path.
mkdir -p "$B/include/httplib"
ln -sf /usr/include/httplib.h "$B/include/httplib/httplib.h"
TEST_FLAGS=(-O1 $COVERAGE_FLAGS)
TEST_INC=(-I"$SRC/src/fptn-server" -I"$SRC/src/fptn-client" -I"$B/include")
TEST_OBJS=$(compile_lib "$B/obj/test" "${TEST_FLAGS[@]}")
FS="$SRC/src/fptn-server/filter"
DOMAIN_LIST=("$FS/domain_list/domain_list.cpp" -lcpp-httplib)
# build_test <name> <test source> [extra sources/libs...]
build_test() {
  local n="$1" t="$2"; shift 2
  $CXX -std=c++20 "${TEST_FLAGS[@]}" "${DEFS[@]}" "${INC[@]}" "${TEST_INC[@]}" $SPD_CFLAGS \
    "$SRC/tests/$t" "$@" $TEST_OBJS -lgtest -lgtest_main "${LIBS[@]}" -o "$B/test/$n"
}
# tests/common
build_test IPPacketTest              common/network/IPPacketTest.cpp
build_test IPv4GeneratorTest         common/network/IPv4GeneratorTest.cpp
build_test IPv6GeneratorTest         common/network/IPv6GeneratorTest.cpp
build_test IPv6UtilsTest             common/network/IPv6UtilsTest.cpp
build_test TokenManagerTest          common/jwt_token/TokenManagerTest.cpp
build_test ChannelTest               common/data/ChannelTest.cpp
build_test TlsServerHelloRestampTest common/network/TlsServerHelloRestampTest.cpp
build_test ClientStopRaceTest        common/network/ClientStopRaceTest.cpp
# tests/server
build_test AntiScanTest        server/filter/antiscan/AntiScanTest.cpp     "$FS/filters/antiscan/antiscan.cpp"
build_test AntiSpamTest        server/filter/antispam/AntiSpamTest.cpp     "$FS/filters/antispam/antispam.cpp"
build_test BitTorrentTest      server/filter/bittorrent/BitTorrentTest.cpp "$FS/filters/bittorrent/bittorrent.cpp"
build_test AdBlockTest         server/filter/adblock/AdBlockTest.cpp       "$FS/filters/adblock/adblock.cpp" "${DOMAIN_LIST[@]}"
build_test DomainBlacklistTest server/filter/domain_blacklist/DomainBlacklistTest.cpp \
  "$FS/filters/domain_blacklist/domain_blacklist.cpp" "${DOMAIN_LIST[@]}"
# tests/fptn-client
build_test AdBlockerTest            fptn-client/adblock/AdBlockerTest.cpp "$SRC/src/fptn-client/plugins/adblock/adblock.cpp" -lz
build_test SplitTunnelingTest       fptn-client/split/SplitTunnelingTest.cpp -lre2
build_test DomainBlacklistMatchTest fptn-client/blacklist/DomainBlacklistMatchTest.cpp -lre2
