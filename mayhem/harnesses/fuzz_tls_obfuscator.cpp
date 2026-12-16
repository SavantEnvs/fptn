// Fuzz the "tls" obfuscator, which de-frames the raw TCP byte stream of a
// connection before TLS (fptn-server selects it via GetObfuscatorByName("tls")
// and feeds it every chunk read from the socket). The input is split into
// socket-read-sized chunks: each chunk is prefixed by one length byte.
#include <cstddef>
#include <cstdint>

#include <spdlog/spdlog.h>

#include "fptn-protocol-lib/https/obfuscator/methods/tls/tls_obfuscator.h"

using fptn::protocol::https::obfuscator::TlsObfuscator;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  spdlog::set_level(spdlog::level::off);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  TlsObfuscator obf;
  (void)obf.CheckProtocol(data, size);
  std::size_t off = 0;
  while (off < size) {
    std::size_t len = data[off++];
    if (len > size - off) len = size - off;
    obf.AddData(data + off, len);
    off += len;
    // Deobfuscate consumes complete records; stop when it makes no progress.
    for (int i = 0; i < 64 && obf.HasPendingData(); ++i) {
      auto out = obf.Deobfuscate();
      if (!out) break;
    }
  }
  auto cloned = obf.Clone();
  (void)cloned;
  return 0;
}
