// Fuzz the protobuf wire deserializers: every WebSocket binary frame the server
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
#include "fptn-protocol-lib/protocol/protobuf/protobuf_serializer.h"

namespace pb = fptn::protocol::protobuf;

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

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  boost::beast::flat_buffer buffer;
  if (size > 0) {
    auto mb = buffer.prepare(size);
    std::memcpy(mb.data(), data, size);
    buffer.commit(size);
  }
  try {
    for (const auto& p : pb::DeserializeBatchIPPacket(buffer)) ParsePayload(p);
  } catch (const std::exception&) {
  }
  try {
    if (auto p = pb::DeserializeIPPacket(buffer)) ParsePayload(*p);
  } catch (const std::exception&) {
  }
  try {
    (void)pb::DeserializeIPAssignmentMessage(
        std::string(reinterpret_cast<const char*>(data), size));
  } catch (const std::exception&) {
  }
  return 0;
}
