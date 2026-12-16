// Fuzz fptn's access-token parser, fptn::config::ConfigFile::Parse (src/fptn-client/config/config_file.cpp).
// The input is the token a user pastes into the client (`fptn://...` = base64 JSON, `fptnb://...` =
// base64 brotli JSON, from outside sources): it is sanitised, base64-decoded, brotli-decompressed for the
// fptnb form, then parsed with nlohmann JSON into the server list. Parse() reports every rejection by
// throwing std::runtime_error, which is caught here. Nothing in ConfigFile is shared between inputs.
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>

#include "fptn-client/config/config_file.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  fptn::config::ConfigFile cfg(std::string(reinterpret_cast<const char*>(data), size), "google.com",
      fptn::protocol::https::CensorshipStrategy::kSni);
  try {
    if (cfg.Parse()) {
      for (const auto& s : cfg.GetServers()) (void)cfg.GetServer(s.name);
      (void)cfg.GetVersion();
      (void)cfg.GetServiceName();
    }
  } catch (const std::exception&) {
  }
  return 0;
}
