// SPDX-License-Identifier: GPL-3.0-or-later

// MapleDroid-Next 40ae255 (bywanfeng, cherry-picked from c439f53).
// Replay a panel stream with every short read size, including splits
// inside the longer device motion packets and at the reader buffer edge.
#include <algorithm>
#include <cstdio>
#include <vector>

#include "../../kernel/panel_reader.h"
#include "../../kernel/pointer_pacer.h"

using namespace idroid::hostlink;

static bool pointer_samples() {
  PointerPacer pacer(100);
  PointerPacer::Source source;
  std::vector<uint64_t> sent;
  auto emit = [&](const Input& in) { sent.push_back(in.time_ns); };
  auto send = [&](uint64_t us, uint32_t buttons = 0, uint32_t absolute = 1, uint64_t tick = 0) {
    Input point{};
    point.kind = Input::kPointer;
    point.a = buttons;
    point.b = absolute;
    point.time_ns = us * 1000;
    pacer.submit(source, point, us, emit, tick);
  };
  send(10000);
  send(12000);
  send(14000);
  send(16000);
  if (sent.size() != 1 || pacer.deadline(0) != 20000) return false;
  pacer.flush(emit);
  if (sent.back() != 16000000 || pacer.deadline(0)) return false;
  send(21000);
  send(22000, 1);
  send(23000, 1);
  send(24000);  // release
  send(25000, 0, 0);
  send(26000, 0, 0);
  if (sent != std::vector<uint64_t>{10000000, 16000000, 21000000, 22000000, 23000000,
                                     24000000, 25000000, 26000000}) return false;
  send(30000);
  send(34000);
  send(40100);
  send(49800);
  if (sent.size() != 11 || pacer.deadline(0)) return false;
  send(51000);
  Input wheel{};
  wheel.kind = Input::kWheel;
  pacer.submit(source, wheel, 0, emit);
  if (sent.size() != 13 || sent[11] != 51000000 || sent[12] || pacer.deadline(0)) return false;

  sent.clear();
  pacer = PointerPacer(100);
  source = {};
  send(10000, 0, 1, 9000);
  send(12000, 0, 1, 11000);
  send(13500, 0, 1, 11000);
  if (pacer.deadline(0) != 16000 || sent.size() != 1) return false;
  send(14000, 1);
  send(15000);
  if (sent != std::vector<uint64_t>{10000000, 13500000, 14000000, 15000000} ||
      pacer.deadline(0)) return false;

  // Drag samples share the wake, never the position. A second button
  // flushes all preceding points, as do a release and a wheel event.
  sent.clear();
  send(15100, 1);
  send(15200, 1);
  send(15300, 1);
  send(15400, 1);
  if (sent.size() != 2 || !pacer.deadline(0)) return false;
  send(15500, 3);
  send(15600, 3);
  send(15700, 3);
  send(15800);
  if (sent.size() != 8 || pacer.deadline(0)) return false;
  for (size_t i = 0; i < sent.size(); ++i)
    if (sent[i] != (15100 + i * 100) * 1000) return false;

  // At the panel's own rate, do not shift delivery on a single missed tick.
  sent.clear();
  send(20000, 0, 1, 11000);
  send(30000, 0, 1, 11000);
  send(40000, 0, 1, 31000);
  send(50000, 0, 1, 31000);
  send(60000, 0, 1, 51000);
  if (pacer.deadline(0) != 62666 || sent.size() != 4) return false;
  pacer.flush(emit);
  send(100000, 0, 1, 51000);
  if (sent.size() != 6 || sent[4] != 60000000 || sent.back() != 100000000 ||
      pacer.deadline(0)) return false;

  sent.clear();
  pacer = PointerPacer(100);
  source = {};
  Input pad{};
  pad.kind = Input::kTrackpad;
  pad.b = 1;
  for (uint64_t i = 1; i <= 25; ++i) {
    pad.time_ns = 70000000 + i;
    pacer.submit(source, pad, 70000 + i * 250, emit);
  }
  if (sent.size() != 25 || pacer.deadline(0)) return false;
  pacer.submit(source, pad, 77000, emit);
  if (!pacer.deadline(0)) return false;
  pad.a = 1;
  pad.b = 0;
  pacer.submit(source, pad, 77100, emit);
  pad.b = 1;
  pad.a = 0;
  pacer.submit(source, pad, 77200, emit);
  pacer.submit(source, pad, 77300, emit);
  if (sent.size() != 29 || pacer.deadline(0)) return false;
  for (uint64_t i = 1; i <= 25; ++i) if (sent[i - 1] != 70000000 + i) return false;
  return true;
}

static bool shared_pointer() {
  PointerPacer pacer(30);
  PointerPacer::Source first, second;
  std::vector<Input> sent;
  auto emit = [&](const Input& event) { sent.push_back(event); };
  auto send = [&](int fd, uint64_t us, uint32_t mask = 0, Input::Kind kind = Input::kPointer,
                  uint32_t phase = 1) {
    Input event{};
    event.source = fd;
    event.kind = kind;
    event.a = mask;
    event.b = phase;
    event.x = static_cast<float>(us);
    pacer.submit(fd == 1 ? first : second, event, us, emit);
  };
  send(1, 10000);
  send(1, 14000);
  send(1, 28000);
  if (sent.size() != 1 || pacer.deadline(1) != 43333 || pacer.deadline(2)) return false;
  send(2, 29000, 1);
  if (sent.size() != 3 || sent[1].source != 1 || sent[1].time_ns != 28000000 ||
      sent[2].source != 2 || sent[2].a != 1 || pacer.deadline(1)) return false;
  send(1, 30000);
  send(1, 31000);
  send(1, 32000);
  send(2, 33000, 0, Input::kDisconnected);
  if (sent.size() != 7 || sent[3].x != 30000 || sent[4].x != 31000 ||
      sent[5].x != 32000 || sent[6].kind != Input::kDisconnected) return false;

  // A trackpad drag can also be owned by the same connection. The
  // absolute reports don't carry its button, but none may be dropped.
  send(1, 34000, 0, Input::kTrackpad, 0);
  send(1, 35000, 0, Input::kTrackpad);
  send(1, 36000);
  send(1, 37000);
  send(1, 38000);
  send(1, 39000, 0, Input::kTrackpad, 2);
  if (sent.size() != 13 || sent[10].time_ns != 37000000 || sent[11].x != 38000) return false;
  send(1, 40000);
  send(1, 41000);
  send(1, 42000);
  if (sent.size() != 14 || pacer.deadline(1) != 73333) return false;
  pacer.flush(emit);
  return sent.size() == 15 && sent.back().time_ns == 42000000;
}

int main() {
  if (!pointer_samples() || !shared_pointer()) return 1;
  std::vector<uint8_t> stream;
  std::vector<size_t> sizes;
  // Each record's length as the panel writes it, not as the reader computes it.
  struct Record {
    uint32_t magic;
    size_t size;
  };
  static constexpr Record kRecords[] = {
      {0x4d544449u, 20},   // IDTM time
      {0x43544449u, 20},   // IDTC touch
      {0x4e534449u, 20},   // IDSN sensor
      {0x4d444449u, 48},   // IDDM device motion
      {0x4d434449u, 80},   // IDCM compass device motion (80B wire -> 108B kernel report)
      {0x50544449u, 20},   // IDTP trackpad
      {0x524d4449u, 32},   // IDMR mouse report
      {0x50474449u, 32},   // IDGP gamepad report
      {0x54474449u, 24},   // IDGT gamepad touch
      {0x53474449u, 20},   // IDGS gamepad sensor
      {0x424b4449u, 188},  // IDKB keyboard: header, 40-byte UUID, 128-byte name
      {0x444d4449u, 188},  // IDMD mouse device
      {0x44474449u, 188},  // IDGD gamepad device
  };
  for (int i = 0; i < 16; ++i) {
    for (const Record& record : kRecords) {
      const uint32_t magic = record.magic;
      size_t pos = stream.size();
      sizes.push_back(record.size);
      stream.resize(pos + sizes.back());
      memcpy(stream.data() + pos, &magic, 4);
      for (size_t j = pos + 4; j < stream.size(); ++j) stream[j] = static_cast<uint8_t>(j);
    }
  }
  for (size_t chunk = 1; chunk <= 513; ++chunk) {
    PanelReader reader;
    size_t sent = 0, seen = 0;
    bool interrupt = true;
    auto read = [&](uint8_t* dst, size_t cap) -> int {
      interrupt = !interrupt;
      if (!interrupt) {
        errno = EINTR;
        return -1;
      }
      size_t n = std::min({chunk, cap, stream.size() - sent});
      memcpy(dst, stream.data() + sent, n);
      sent += n;
      return static_cast<int>(n);
    };
    for (size_t size : sizes) {
      const uint8_t* pkt = reader.next(read);
      if (!pkt || memcmp(pkt, stream.data() + seen, size)) return 1;
      seen += size;
    }
    if (reader.next(read)) return 1;
  }
  // A single receive holds a timestamp, touch and sensor, then a
  // truncated motion record. No extra read until all three are delivered.
  for (int tail = 0; tail < 48; ++tail) {
    PanelReader reader;
    int calls = 0;
    auto read = [&](uint8_t* dst, size_t cap) {
      if (++calls > 1 || cap < 60u + tail) return 0;
      memcpy(dst, stream.data(), 60 + tail);
      return 60 + tail;
    };
    for (int i = 0; i < 3; ++i)
      if (!reader.next(read) || calls != 1) return 1;
    if (reader.next(read) || calls != 2) return 1;
  }
  // Same check for a fragmented IDCM (80-byte wire record) right after IDTM+IDTC+IDSN+IDDM.
  constexpr size_t kPrefix = 20 + 20 + 20 + 48;
  for (int tail = 0; tail < 80; ++tail) {
    PanelReader reader;
    int calls = 0;
    auto read = [&](uint8_t* dst, size_t cap) {
      if (++calls > 1 || cap < kPrefix + static_cast<size_t>(tail)) return 0;
      memcpy(dst, stream.data(), kPrefix + static_cast<size_t>(tail));
      return static_cast<int>(kPrefix + static_cast<size_t>(tail));
    };
    for (int i = 0; i < 4; ++i)
      if (!reader.next(read) || calls != 1) return 1;
    if (reader.next(read) || calls != 2) return 1;
  }
  // And a complete IDCM arrives in the same read alongside preceding records.
  {
    PanelReader reader;
    int calls = 0;
    auto read = [&](uint8_t* dst, size_t cap) {
      if (++calls > 1 || cap < kPrefix + 80) return 0;
      memcpy(dst, stream.data(), kPrefix + 80);
      return static_cast<int>(kPrefix + 80);
    };
    for (int i = 0; i < 5; ++i)
      if (!reader.next(read) || calls != 1) return 1;
  }
  puts("panelreadtest: all ok");
  return 0;
}
