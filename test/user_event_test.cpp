// Synthetic RADV SQTT test for RGP user-event marker decoding.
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

// T_REG token: prefix 1001, time delta bits 4..6, pipe bits 7..8, ME bits 9..10,
// CS bit 15, register index bits 16..31, data bits 32..63.
void reg_write(std::vector<uint8_t>& bytes, uint16_t addr, uint32_t data) {
    constexpr uint64_t prefix = 0b1001;
    constexpr uint64_t time_delta = 1;
    const uint64_t token = prefix | (time_delta << 4) | (uint64_t(addr) << 16) | (uint64_t(data) << 32);
    put64(bytes, token);
}

// RADV emits at most two marker dwords per register-write packet.
void marker(std::vector<uint8_t>& bytes, const std::vector<uint32_t>& dwords) {
    for (size_t i = 0; i < dwords.size(); i += 2) {
        reg_write(bytes, 0xc342, dwords[i]);
        if (i + 1 < dwords.size()) reg_write(bytes, 0xc343, dwords[i + 1]);
    }
}

std::vector<uint32_t> user_event(uint32_t type, const std::string& name) {
    const uint32_t aligned = static_cast<uint32_t>((name.size() + 3) / 4 * 4);
    std::vector<uint32_t> words;
    words.push_back(5u | (type << 12));
    words.push_back(aligned);
    words.resize(2 + aligned / 4, 0);
    for (uint32_t i = 0; i < aligned; ++i) {
        const size_t byte = i;
        const uint8_t ch = byte < name.size() ? static_cast<uint8_t>(name[byte]) : 0;
        words[2 + i / 4] |= static_cast<uint32_t>(ch) << (8 * (i % 4));
    }
    return words;
}

}  // namespace

int main() {
    // Version 4 SQTT header token: prefix 0010001, version in bits 7..12.
    std::vector<uint8_t> stream;
    put64(stream, 0x11ull | (4ull << 7));
    // EVENT_WITH_DIMS and BARRIER_END payloads contain fake user-event headers; skipping the whole
    // marker packet keeps them out of the decoded user-event stream.
    marker(stream, {0x80000000u, 0x00002005u, 4u, 0x64636261u, 0u, 0u});
    marker(stream, {0x00000004u, 0x00010000u, 0x00002005u, 4u});
    marker(stream, {0x00000006u});
    marker(stream, {0x00001015u});  // identifier 5 with a nonzero reserved field
    marker(stream, user_event(2, "paged_flash_attention_decode_cm1"));
    marker(stream, {5u | (1u << 12)});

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
    if (decode.user_events.size() != 2 || decode.user_events_dropped != 1) {
        fprintf(stderr, "got %zu user events, %llu dropped\n", decode.user_events.size(),
                static_cast<unsigned long long>(decode.user_events_dropped));
        return 1;
    }
    const auto& push = decode.user_events[0];
    if (push.type != SqttUserEventType::Push || push.name != "paged_flash_attention_decode_cm1" ||
        push.length != 32 || push.se != 0 || push.me != 0 || push.pipe != 0) {
        fprintf(stderr, "unexpected push record: type=%s name=%s length=%u\n",
                user_event_type_name(push.type), push.name.c_str(), push.length);
        return 1;
    }
    const auto& pop = decode.user_events[1];
    if (pop.type != SqttUserEventType::Pop || !pop.name.empty() || pop.length != 0) {
        fprintf(stderr, "unexpected pop record: type=%s name=%s length=%u\n",
                user_event_type_name(pop.type), pop.name.c_str(), pop.length);
        return 1;
    }
    printf("decoded %zu user events: %s, %s\n", decode.user_events.size(),
           user_event_type_name(push.type), user_event_type_name(pop.type));
    return 0;
}
