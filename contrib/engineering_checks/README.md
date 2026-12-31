# Engineering checks

These dependency-free C++ checks exercise production helpers without building
the daemon. They complement, rather than replace, the HF14 consensus tests.

From the repository root:

```sh
c++ -std=c++14 -Wall -Wextra -Werror -pedantic -O2 -Isrc \
  contrib/engineering_checks/t_txpool_index.cpp -o txpool-index-check
./txpool-index-check
```

For address/undefined-behavior sanitizer checks with GCC or Clang:

```sh
c++ -std=c++14 -Wall -Wextra -Werror -pedantic -O1 -g \
  -fsanitize=address,undefined -fno-omit-frame-pointer -Isrc \
  contrib/engineering_checks/t_txpool_index.cpp -o txpool-index-check
./txpool-index-check
```

The check uses synthetic 32-byte IDs to cover priority ordering, tied fees and
timestamps, duplicate IDs, erase/reinsert, invalid fee densities, empty and
clear operations, and a deterministic randomized reference model. The daemon
still needs full build, transaction pool integration and reorg tests.
