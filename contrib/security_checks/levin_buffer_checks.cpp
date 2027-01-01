/* Offline, bounded, model-based checks for the Levin receive buffer.
 * From the repository root, compile and run:
 * g++ -std=c++14 -O2 -pthread -Icontrib/epee/include -Iexternal/easylogging++ contrib/security_checks/levin_buffer_checks.cpp contrib/epee/src/buffer.cpp external/easylogging++/easylogging++.cc -o levin-buffer-checks
 * ./levin-buffer-checks
 * For coverage-guided fuzzing, use clang++ with -DNERVA_LIBFUZZER
 * -fsanitize=fuzzer,address,undefined and run with -max_len=256.
 */
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <random>
#include <vector>
#include "net/buffer.h"

INITIALIZE_EASYLOGGINGPP

namespace
{
  void require(bool condition)
  {
    if (!condition)
      std::abort();
  }

  void check_buffer(const uint8_t* data, size_t size)
  {
    epee::net_utils::buffer actual(64);
    std::vector<uint8_t> expected;
    size = std::min(size, size_t{256});
    for (size_t i = 0; i < size; ++i)
    {
      const uint8_t control = data[i];
      if (expected.empty() || control % 4 == 0)
      {
        const size_t count = 1 + control % 16;
        std::vector<uint8_t> chunk(count, control);
        actual.append(chunk.data(), chunk.size());
        expected.insert(expected.end(), chunk.begin(), chunk.end());
      }
      else
      {
        const size_t count = 1 + control % expected.size();
        if (control % 4 == 1)
          actual.erase(count);
        else if (control % 4 == 2)
        {
          const auto carved = actual.carve(count);
          require(carved.size() == count);
          require(std::equal(carved.begin(), carved.end(), expected.begin()));
        }
        else
        {
          const auto prefix = actual.span(count);
          require(prefix.size() == count);
          require(std::equal(prefix.begin(), prefix.end(), expected.begin()));
        }
        if (control % 4 != 3)
          expected.erase(expected.begin(), expected.begin() + count);
      }

      require(actual.size() == expected.size());
      if (!expected.empty())
      {
        const auto bytes = actual.span(actual.size());
        require(std::equal(bytes.begin(), bytes.end(), expected.begin()));
      }
    }
  }
}

#ifdef NERVA_LIBFUZZER
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  check_buffer(data, size);
  return 0;
}
#else
int main()
{
  std::mt19937 random(0x4c455649);
  std::vector<uint8_t> input(256);
  check_buffer(input.data(), 0);
  for (unsigned i = 0; i < 10000; ++i)
  {
    for (auto& byte : input)
      byte = static_cast<uint8_t>(random());
    check_buffer(input.data(), 1 + random() % input.size());
  }
  std::puts("Levin receive buffer: 10000 bounded model checks passed");
}
#endif
