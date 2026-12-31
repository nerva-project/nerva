#include "input_checks.h"

#include <array>
#include <iostream>
#include <random>

int main()
{
  using security_checks::check_roundtrip;
  using security_checks::check_bytes;
  // Fixed reference encodings, independent of the decoder.
  using tools::get_varint_data;
  if (get_varint_data(std::uint64_t{0}) != std::string("\x00", 1) ||
      get_varint_data(std::uint64_t{127}) != std::string("\x7f", 1) ||
      get_varint_data(std::uint64_t{128}) != std::string("\x80\x01", 2) ||
      get_varint_data(std::uint64_t{255}) != std::string("\xff\x01", 2) ||
      get_varint_data(std::uint64_t{16384}) != std::string("\x80\x80\x01", 3))
  {
    std::cerr << "fixed varint encoding mismatch\n";
    return 1;
  }
  // Verify the transitions in canonical base-128 integer length.
  check_roundtrip<std::uint64_t>(0);
  check_roundtrip(std::numeric_limits<std::uint64_t>::max());
  for (unsigned bit = 0; bit < 64; ++bit)
  {
    const auto boundary = std::uint64_t{1} << bit;
    check_roundtrip(boundary - 1);
    check_roundtrip(boundary);
    check_roundtrip(boundary + 1);
  }
  for (unsigned value = 0; value <= 255; ++value)
    check_roundtrip(static_cast<std::uint8_t>(value));

  std::mt19937_64 random(0x5345435552495459ULL);
  std::array<std::uint8_t, 256> buffer{};
  check_bytes(buffer.data(), 0);
  constexpr unsigned cases = 100000;
  for (unsigned i = 0; i < cases; ++i)
  {
    const std::size_t size = random() % (buffer.size() + 1);
    for (std::size_t pos = 0; pos < size; ++pos)
      buffer[pos] = static_cast<std::uint8_t>(random());
    check_bytes(buffer.data(), size);
  }
  std::cout << cases << " deterministic input cases and integer boundary checks passed\n";
}
