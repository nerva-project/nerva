#include "input_checks.h"

// libFuzzer entry point. No network, wallet files, or chain database required.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
  security_checks::check_bytes(data, size);
  return 0;
}
