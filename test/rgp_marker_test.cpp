// Synthetic RADV SQTT test for RGP marker decoding around user events.
#include "openrgp/sqtt_decode.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

using namespace openrgp;

namespace {

void put64(std::vector<uint8_t>& bytes, uint64_t value) {
   for (int i = 0; i < 8; ++i) bytes.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

void reg_write(std::vector<uint8_t>& bytes, uint16_t addr, uint32_t data) {
   const uint64_t token = 0b1001ull | (1ull << 4) | (uint64_t(addr) << 16) | (uint64_t(data) << 32);
   put64(bytes, token);
}

void marker(std::vector<uint8_t>& bytes, const std::vector<uint32_t>& dwords) {
   for (size_t i = 0; i < dwords.size(); i += 2) {
      reg_write(bytes, 0xc342, dwords[i]);
      if (i + 1 < dwords.size()) reg_write(bytes, 0xc343, dwords[i + 1]);
   }
}

std::vector<uint32_t> user_event(uint32_t type, const std::string& name) {
   if (type == 1) return {5u | (type << 12)};  // Pop has no length dword
   const uint32_t aligned = static_cast<uint32_t>((name.size() + 3) / 4 * 4);
   std::vector<uint32_t> words;
   words.push_back(5u | (type << 12));
   words.push_back(aligned);
   words.resize(2 + aligned / 4, 0);
   for (uint32_t i = 0; i < aligned; ++i) {
      const uint8_t ch = i < name.size() ? static_cast<uint8_t>(name[i]) : 0;
      words[2 + i / 4] |= static_cast<uint32_t>(ch) << (8 * (i % 4));
   }
   return words;
}

bool fail(const char* what) {
   fprintf(stderr, "%s\n", what);
   return false;
}

}  // namespace

int main() {
   std::vector<uint8_t> stream;
   put64(stream, 0x11ull | (4ull << 7));

   constexpr uint32_t cb = 0x1234;
   marker(stream, {1u | (cb << 7) | (3u << 27), 0xabcdu, 0xef01u, 0x5u});  // CB_START
   marker(stream, {0xcu | (1u << 7) | (cb << 8), 0xe062a1c0u, 0xd4c86f3cu});
   marker(stream, {(6u << 7) | (1u << 31), cb, 0x77u, 0x00002005u, 0x64636261u, 0x00002005u});
   marker(stream, user_event(2, "paged_flash_attention_decode_cm1"));
   marker(stream, user_event(1, ""));
   marker(stream, {2u | (cb << 7), 0xabcdu, 0x00002005u});  // CB_END
   // BARRIER_END reports two layout transitions; they arrive as separate LAYOUT_TRANSITION markers
   // and must not swallow the following user event.
   marker(stream, {4u | (cb << 7) | (2u << 16), 0x00020000u});
   marker(stream, user_event(1, ""));
   marker(stream, {0xbu, 0x00002005u});                      // reserved identifier
   marker(stream, {1u});                                     // truncated CB_START

   SqttDecode decode;
   std::string err;
   if (!decode_sqtt(stream.data(), stream.size(), 0, decode, &err)) {
      fprintf(stderr, "decode failed: %s\n", err.c_str());
      return 1;
   }
   if (decode.desync || decode.unknown_tokens != 0) {
      fprintf(stderr, "decode desynced with %llu unknown tokens\n",
              static_cast<unsigned long long>(decode.unknown_tokens));
      return 1;
   }
   if (decode.rgp_markers.size() != 5 || decode.rgp_markers_malformed != 1 ||
       decode.rgp_markers_unknown != 1) {
      fprintf(stderr, "got %zu markers, %llu malformed, %llu unknown\n", decode.rgp_markers.size(),
              static_cast<unsigned long long>(decode.rgp_markers_malformed),
              static_cast<unsigned long long>(decode.rgp_markers_unknown));
      return 1;
   }
   // The reserved-identifier payload looks like a user-event header; the decoder drops it while
   // keeping the two real pops and one real push.
   if (decode.user_events.size() != 3 || decode.user_events_dropped != 1) {
      fprintf(stderr, "got %zu user events, %llu dropped\n", decode.user_events.size(),
              static_cast<unsigned long long>(decode.user_events_dropped));
      return 1;
   }

   const auto& start = decode.rgp_markers[0];
   if (start.identifier != RgpMarkerIdentifier::CbStart || !start.has_cb_id || start.cb_id != cb ||
       !start.has_queue || start.queue != 3 || !start.has_device_id ||
       start.device_id != 0xef01abcdull || !start.has_queue_flags || start.queue_flags != 5) {
      return fail("unexpected CB_START marker");
   }
   const auto& bind = decode.rgp_markers[1];
   if (bind.identifier != RgpMarkerIdentifier::BindPipeline || !bind.has_cb_id || bind.cb_id != cb ||
       !bind.has_bind_point || bind.bind_point != 1 || !bind.has_pso_hash ||
       bind.pso_hash != 0xd4c86f3ce062a1c0ull) {
      return fail("unexpected BIND_PIPELINE marker");
   }
   const auto& event = decode.rgp_markers[2];
   if (event.identifier != RgpMarkerIdentifier::Event || !event.has_api_type || event.api_type != 6 ||
       !event.has_cb_id || event.cb_id != cb || !event.has_cmd_id || event.cmd_id != 0x77 ||
       !event.has_thread_dims || event.thread_dims[0] != 0x00002005u ||
       event.thread_dims[1] != 0x64636261u || event.thread_dims[2] != 0x00002005u) {
      return fail("unexpected EVENT marker");
   }
   const auto& end = decode.rgp_markers[3];
   if (end.identifier != RgpMarkerIdentifier::CbEnd || !end.has_cb_id || end.cb_id != cb) {
      return fail("unexpected CB_END marker");
   }
   const auto& barrier = decode.rgp_markers[4];
   if (barrier.identifier != RgpMarkerIdentifier::BarrierEnd || !barrier.has_cb_id ||
       barrier.cb_id != cb || !barrier.has_barrier_flags ||
       ((barrier.barrier_flags[1] >> 16) & 0xffff) != 2) {
      return fail("unexpected BARRIER_END marker");
   }
   if (decode.user_events[0].name != "paged_flash_attention_decode_cm1" ||
       decode.user_events[0].type != SqttUserEventType::Push ||
       decode.user_events[1].type != SqttUserEventType::Pop ||
       decode.user_events[2].type != SqttUserEventType::Pop) {
      return fail("user events changed");
   }

   printf("decoded %zu markers and %zu user events (%llu malformed, %llu unknown)\n",
          decode.rgp_markers.size(), decode.user_events.size(),
          static_cast<unsigned long long>(decode.rgp_markers_malformed),
          static_cast<unsigned long long>(decode.rgp_markers_unknown));
   return 0;
}
