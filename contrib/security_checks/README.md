# Security input checks

This directory provides a small, offline test entry point for the existing
variable-length integer codec (`src/common/varint.h`) and non-owning byte
views (`contrib/epee/include/span.h`). It complements the HF14 checks and
does not alter production code, network policy, or consensus behavior.

The deterministic driver checks fixed reference encodings, integer width and
length boundaries, encode/decode round trips, cursor bounds, and span prefix
operations. It also runs 100,000 reproducible synthetic inputs, using the same
checks as the libFuzzer entry point. It does not enforce a new contract for
incomplete encodings; that requires separate caller and compatibility review.

From the repository root:

```sh
g++ -std=c++14 -Wall -Wextra -Werror -pedantic -O2 \
  -Isrc -Icontrib/epee/include contrib/security_checks/t_input_checks.cpp -o input-checks
./input-checks

g++ -std=c++14 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
  -Isrc -Icontrib/epee/include contrib/security_checks/t_input_checks.cpp -o input-checks-sanitized
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./input-checks-sanitized

clang++ -std=c++14 -O1 -g -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer \
  -Isrc -Icontrib/epee/include contrib/security_checks/fuzz_input.cpp -o fuzz-input
mkdir -p fuzz-corpus
./fuzz-input fuzz-corpus -max_total_time=30 -max_len=256 -timeout=5 -rss_limit_mb=512
```

The CI workflow runs the deterministic and sanitizer checks, plus a bounded
coverage-guided fuzzing smoke test. It requires no secrets or network services
and grants read-only repository access. It is not a complete audit: block,
transaction, P2P, RPC and wallet parsers need additional targets, and a short
fuzzing run cannot prove the absence of bugs. Never use real wallet files or
private keys as seed data. Handle potential security findings according to
the repository's SECURITY.md, not public issues.
