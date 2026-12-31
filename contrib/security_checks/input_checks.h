#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <iterator>
#include <limits>
#include <string>

#include "common/varint.h"
#include "span.h"

namespace security_checks
{
inline void require_check(bool ok, const char* expression, int line)
{
  if (!ok)
  {
    std::fprintf(stderr, "input check failed at line %d: %s\n", line, expression);
    std::abort();
  }
}
#define SECURITY_CHECK(condition) require_check((condition), #condition, __LINE__)

template<class T>
void check_roundtrip(T value)
{
  const std::string encoded = tools::get_varint_data(value);
  SECURITY_CHECK(!encoded.empty());
  SECURITY_CHECK(encoded.size() <= (std::numeric_limits<T>::digits + 6u) / 7u);
  auto it = encoded.cbegin();
  T decoded = 0;
  auto end = encoded.cend();
  const int consumed = tools::read_varint(it, end, decoded);
  SECURITY_CHECK(consumed == static_cast<int>(encoded.size()));
  SECURITY_CHECK(it == encoded.cend());
  SECURITY_CHECK(decoded == value);

  // Decode exactly one value, leaving trailing bytes untouched.
  const std::string with_tail = encoded + std::string(2, '\0');
  auto cursor = with_tail.cbegin();
  auto tail_end = with_tail.cend();
  SECURITY_CHECK(tools::read_varint(cursor, tail_end, decoded) == consumed);
  SECURITY_CHECK(decoded == value);
  SECURITY_CHECK(std::distance(with_tail.cbegin(), cursor) == consumed);
}

template<class T>
void check_input(const std::string& bytes)
{
  auto cursor = bytes.cbegin();
  T value = 0;
  auto end = bytes.cend();
  const int read = tools::read_varint(cursor, end, value);
  const auto consumed = std::distance(bytes.cbegin(), cursor);
  SECURITY_CHECK(consumed >= 0);
  SECURITY_CHECK(static_cast<std::size_t>(consumed) <= bytes.size());
  if (read > 0)
  {
    SECURITY_CHECK(read == consumed);
    // Compare complete successful values only. EOF handling is a separate
    // API/caller contract and must not be changed by this harness.
    if ((static_cast<unsigned char>(bytes[static_cast<std::size_t>(read) - 1]) & 0x80u) == 0)
      SECURITY_CHECK(tools::get_varint_data(value) == bytes.substr(0, static_cast<std::size_t>(read)));
  }
}

inline void check_bytes(const std::uint8_t* data, std::size_t size)
{
  const std::string bytes = size
    ? std::string(reinterpret_cast<const char*>(data), size) : std::string{};
  check_input<std::uint8_t>(bytes);
  check_input<std::uint16_t>(bytes);
  check_input<std::uint32_t>(bytes);
  check_input<std::uint64_t>(bytes);

  // Exercise only operations permitted by the span API.
  std::uint64_t value = 0;
  for (std::size_t i = 0; i < std::min(size, sizeof(value)); ++i)
    value = (value << 8) | data[i];
  check_roundtrip(value);
  check_roundtrip(static_cast<std::uint32_t>(value));
  check_roundtrip(static_cast<std::uint16_t>(value));
  check_roundtrip(static_cast<std::uint8_t>(value));

  // Use a valid backing pointer even for an empty view.
  const std::uint8_t empty = 0;
  const auto* backing = size ? data : &empty;
  epee::span<const std::uint8_t> view(backing, size);
  const std::size_t requested = size ? data[0] : 0;
  const auto removed = std::min(size, requested);
  SECURITY_CHECK(view.remove_prefix(requested) == removed);
  SECURITY_CHECK(view.data() == backing + removed);
  SECURITY_CHECK(view.size() == size - removed);
  SECURITY_CHECK(view.size_bytes() == size - removed);
  SECURITY_CHECK(view.empty() == (removed == size));
  SECURITY_CHECK(view.remove_prefix(0) == 0);
  SECURITY_CHECK(view.remove_prefix(std::numeric_limits<std::size_t>::max()) == size - removed);
  SECURITY_CHECK(view.empty());
  SECURITY_CHECK(view.data() == backing + size);
}
}
#undef SECURITY_CHECK
