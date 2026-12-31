#include "cryptonote_core/indexed_tx_set.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <iterator>
#include <limits>
#include <map>
#include <random>
#include <vector>

// Test the production container without linking the daemon, Boost or crypto.
struct test_hash
{
  unsigned char data[32]{};
};

using tx_set = cryptonote::indexed_tx_set<test_hash>;
using priority = tx_set::priority;

static unsigned checks = 0;
#define CHECK(e) do { ++checks; if (!(e)) { std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #e); return EXIT_FAILURE; } } while (0)

static test_hash make_hash(unsigned id)
{
  test_hash h{};
  h.data[0] = static_cast<unsigned char>(id >> 8);
  h.data[1] = static_cast<unsigned char>(id);
  return h;
}

static unsigned get_id(const test_hash &hash)
{
  return static_cast<unsigned>(hash.data[0]) * 256 + hash.data[1];
}

int main()
{
  tx_set pool;
  CHECK(pool.empty());
  CHECK(pool.find(make_hash(1)) == pool.end());
  pool.erase(pool.end());

  CHECK(pool.emplace({8.0, 2}, make_hash(9)).second);
  CHECK(pool.emplace({8.0, 2}, make_hash(3)).second);
  CHECK(pool.emplace({8.0, 1}, make_hash(7)).second);
  CHECK(pool.emplace({10.0, 5}, make_hash(5)).second);
  CHECK(pool.emplace({1.0, 1}, make_hash(1)).second);
  CHECK(!pool.emplace({100.0, 0}, make_hash(3)).second);
  CHECK(pool.find(make_hash(3))->first == priority(8.0, 2));
  CHECK(pool.size() == 5);

  const std::array<unsigned, 5> expected{{5, 7, 3, 9, 1}};
  unsigned i = 0;
  for (const auto &e : pool)
  {
    CHECK(i < expected.size());
    CHECK(get_id(e.second) == expected[i++]);
    CHECK(pool.find(e.second)->first == e.first);
  }
  CHECK(i == expected.size());

  // Same fee/time IDs must be strictly, deterministically ordered.
  const tx_set::compare less{};
  for (unsigned a = 0; a < 32; ++a)
    for (unsigned b = 0; b < 32; ++b)
    {
      const tx_set::value_type x{{1.0, 1}, make_hash(a)};
      const tx_set::value_type y{{1.0, 1}, make_hash(b)};
      CHECK(less(x, y) == (a < b));
      CHECK(!(less(x, y) && less(y, x)));
    }

  pool.erase(pool.find(make_hash(7)));
  CHECK(pool.find(make_hash(7)) == pool.end());
  CHECK(pool.emplace({2.0, 9}, make_hash(7)).second);
  pool.erase(std::prev(pool.end()));
  CHECK(pool.find(make_hash(1)) == pool.end());

  for (const double fee : {std::numeric_limits<double>::quiet_NaN(),
                           std::numeric_limits<double>::infinity(), -1.0})
  {
    bool rejected = false;
    try { pool.emplace({fee, 0}, make_hash(42)); }
    catch (const std::invalid_argument &) { rejected = true; }
    CHECK(rejected);
    CHECK(pool.find(make_hash(42)) == pool.end());
  }

  pool.clear();
  CHECK(pool.empty());
  CHECK(pool.find(make_hash(3)) == pool.end());

  // Randomized model comparison. Independent model stores only one entry per
  // ID, then sorts by fee, receive time and numeric ID using an explicit oracle.
  std::mt19937 rng(0x584e56);
  std::map<unsigned, priority> model;
  for (unsigned step = 0; step < 5000; ++step)
  {
    const unsigned id = rng() % 257;
    const priority p{static_cast<double>(rng() % 8), static_cast<std::time_t>(rng() % 5)};
    switch (rng() % 4)
    {
      case 0:
      case 1:
        CHECK(pool.emplace(p, make_hash(id)).second == model.emplace(id, p).second);
        break;
      case 2:
        pool.erase(pool.find(make_hash(id)));
        model.erase(id);
        break;
      default:
      {
        const auto actual = pool.find(make_hash(id));
        const auto wanted = model.find(id);
        CHECK((actual == pool.end()) == (wanted == model.end()));
        if (wanted != model.end())
          CHECK(actual->first == wanted->second);
        break;
      }
    }

    CHECK(pool.size() == model.size());
    std::vector<std::pair<unsigned, priority>> oracle(model.begin(), model.end());
    std::sort(oracle.begin(), oracle.end(),
      [](const std::pair<unsigned, priority> &a, const std::pair<unsigned, priority> &b)
      {
        if (a.second.first != b.second.first) return a.second.first > b.second.first;
        if (a.second.second != b.second.second) return a.second.second < b.second.second;
        return a.first < b.first;
      });
    auto actual = pool.begin();
    for (const auto &entry : oracle)
    {
      CHECK(actual != pool.end());
      CHECK(get_id(actual->second) == entry.first);
      CHECK(actual->first == entry.second);
      CHECK(pool.find(actual->second) == actual);
      ++actual;
    }
    CHECK(actual == pool.end());
  }

  std::printf("txpool index: %u checks passed (5000 randomized operations)\n", checks);
  return EXIT_SUCCESS;
}
