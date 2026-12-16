// Fuzz JWT validation: fptn-server calls TokenManager::Validate on the access token of every
// WebSocket upgrade before the client is authenticated (pre-auth input). Validate decodes the token
// (base64url + JSON via jwt-cpp/nlohmann), reads the "username"/"bandwidth_bit" claims and checks the
// RS256 signature against the server key.
//
// State kept across inputs on purpose: one TokenManager built once from a generated key written to a
// scratch file in $TMPDIR (TokenManager only reads key files); it is never modified by Validate.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <spdlog/spdlog.h>

#include "common/jwt_token/token_manager.h"

namespace {
// A throwaway RSA key generated once per process (as tests/common/jwt_token/TokenManagerTest.cpp
// does), so no private key is committed. Fuzzed tokens never carry a valid signature for it, so every
// input takes the same decode + claim + verify path regardless of which key was drawn.
std::string GenerateKeyPem() {
  EVP_PKEY* pkey = EVP_RSA_gen(2048);
  if (pkey == nullptr) std::abort();
  BIO* bio = BIO_new(BIO_s_mem());
  PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
  char* mem = nullptr;
  const long n = BIO_get_mem_data(bio, &mem);
  std::string pem(mem, static_cast<std::size_t>(n));
  BIO_free(bio);
  EVP_PKEY_free(pkey);
  return pem;
}

std::unique_ptr<fptn::common::jwt_token::TokenManager> g_manager;

std::string WriteScratch(const char* data) {
  const char* dir = std::getenv("TMPDIR");
  std::string path = std::string(dir && *dir ? dir : "/tmp") + "/fptn_jwt_XXXXXX";
  int fd = mkstemp(path.data());
  if (fd < 0) std::abort();
  const std::string s(data);
  if (write(fd, s.data(), s.size()) != static_cast<ssize_t>(s.size())) std::abort();
  close(fd);
  return path;
}
}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  spdlog::set_level(spdlog::level::off);
  const std::string key = WriteScratch(GenerateKeyPem().c_str());
  g_manager = std::make_unique<fptn::common::jwt_token::TokenManager>(key, key);
  unlink(key.c_str());
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  std::string username;
  std::size_t bandwidth = 0;
  (void)g_manager->Validate(
      std::string(reinterpret_cast<const char*>(data), size), username, bandwidth);
  return 0;
}
