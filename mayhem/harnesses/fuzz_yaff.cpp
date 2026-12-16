// Fuzz the YaFF wire deserializers (fptn's default framing): every WebSocket binary frame the server
// receives from a (pre-validated but untrusted) client, and every frame the
// client receives from a server, goes through these functions; each returned
// payload is then parsed as an IP packet (fptn-server session.cpp).
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#include <boost/beast/core/flat_buffer.hpp>
#include <spdlog/spdlog.h>

#include "common/network/ip_packet.h"
#include "fptn-protocol-lib/protocol/yaff/yaff_serializer.h"

namespace yf = fptn::protocol::yaff;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  spdlog::set_level(spdlog::level::off);
  return 0;
}

static void ParsePayload(const fptn::protocol::ProtoPayload& p) {
  auto packet = fptn::common::network::IPPacket::Parse(p.data(), p.size());
  if (packet) {
    (void)packet->IsTCP();
    (void)packet->GetDnsDomain();
  }
}

// The first input byte picks the deserializer (a dispatch, not a filter: every value is used); the
// rest of the input is the frame. Even = DeserializeBatchIPPacket (the server's and client's IP-packet
// frames), odd = DeserializeIPAssignmentMessage (the frame a client receives from the server).
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  if (size == 0) return -1;
  const bool assignment = (data[0] & 1) != 0;
  ++data;
  --size;
  if (assignment) {
    try {
      (void)yf::DeserializeIPAssignmentMessage(
          std::string(reinterpret_cast<const char*>(data), size));
    } catch (const std::exception&) {
    }
    return 0;
  }
  boost::beast::flat_buffer buffer;
  if (size > 0) {
    auto mb = buffer.prepare(size);
    std::memcpy(mb.data(), data, size);
    buffer.commit(size);
  }
  try {
    for (const auto& p : yf::DeserializeBatchIPPacket(buffer)) ParsePayload(p);
  } catch (const std::exception&) {
  }
  return 0;
}
