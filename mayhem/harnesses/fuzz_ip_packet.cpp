// Fuzz the tunnelled IP packet layer: every packet the server receives from a
// client (and the client from the server) is parsed with IPPacket::Parse and then
// inspected (ports, payloads, DNS, TLS SNI) by the server filters and client
// plugins. This harness drives that same public API on one packet per input.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <spdlog/spdlog.h>

#include "common/network/ip_packet.h"
#include "common/network/ip_utils.h"

using fptn::common::network::IPPacket;
namespace net = fptn::common::network;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  spdlog::set_level(spdlog::level::off);
  return 0;
}

static void InspectTls(const std::uint8_t* p, std::size_t n) {
  if (p == nullptr || n == 0) return;
  if (net::IsTlsClientHello(p, n)) {
    (void)net::GetTlsSNI(p, n);
    (void)net::GetTlsSessionId(p, n);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  auto packet = IPPacket::Parse(data, size);
  if (!packet) return 0;

  (void)packet->IsIPv4();
  (void)packet->IsIPv6();
  (void)packet->IsICMPv4();
  (void)packet->IsICMPv6();
  if (packet->IsIPv4()) {
    (void)packet->GetSrcIPv4Address().ToString();
    (void)packet->GetDstIPv4Address().ToString();
  } else if (packet->IsIPv6()) {
    (void)packet->GetSrcIPv6Address().ToString();
    (void)packet->GetDstIPv6Address().ToString();
  }
  if (packet->IsTCP()) {
    (void)packet->GetTcpSrcPort();
    (void)packet->GetTcpDstPort();
    const auto [payload, len] = packet->GetTcpPayload();
    InspectTls(payload, len);
    auto rst = packet->MakeTcpReset();
    (void)rst;
  }
  if (packet->IsUDP()) {
    (void)packet->GetUdpSrcPort();
    (void)packet->GetUdpDstPort();
    const auto [payload, len] = packet->GetUdpPayload();
    (void)payload;
    (void)len;
    (void)packet->IsQuicInitial();
  }
  if (packet->IsDns()) {
    (void)packet->GetDnsDomain();
    (void)packet->IsDnsMxQuery();
    (void)packet->GetDnsIPv4Addresses();
    (void)packet->GetDnsIPv6Addresses();
    auto nr = packet->MakeDnsNullRouteResponse();
    (void)nr;
    (void)packet->RewriteDnsAnswersToLoopback();
  }
  if (packet->IsIPv4()) {
    packet->SetSrcIPv4Address(net::IPv4Address("10.10.0.1"));
    packet->SetDstIPv4Address(net::IPv4Address("10.10.0.2"));
  } else if (packet->IsIPv6()) {
    packet->SetSrcIPv6Address(net::IPv6Address("fd00::1"));
    packet->SetDstIPv6Address(net::IPv6Address("fd00::2"));
  }
  packet->ComputeCalculateFields();
  return 0;
}
