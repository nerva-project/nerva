// Copyright (c) 2018-2024, The Nerva Project
// Copyright (c) 2014-2024, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#pragma once

#include <cmath>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <map>
#include <set>
#include <stdexcept>
#include <utility>

namespace cryptonote
{
  // Transaction hashes are byte arrays. Use the same, deterministic ordering
  // for both the fee-ordered set and the unique transaction-ID index.
  template<class Hash>
  struct tx_hash_less
  {
    bool operator()(const Hash &a, const Hash &b) const
    {
      return std::memcmp(a.data, b.data, sizeof(a.data)) < 0;
    }
  };

  // In-memory policy only; block validity does not depend on this ordering.
  // Highest fee per weight first, then oldest first, then hash for ties.
  template<class Hash>
  class indexed_tx_set
  {
  public:
    using priority = std::pair<double, std::time_t>;
    using value_type = std::pair<priority, Hash>;

    struct compare
    {
      bool operator()(const value_type &a, const value_type &b) const
      {
        if (a.first.first != b.first.first)
          return a.first.first > b.first.first;
        if (a.first.second != b.first.second)
          return a.first.second < b.first.second;
        return tx_hash_less<Hash>{}(a.second, b.second);
      }
    };

  private:
    using ordered_set = std::set<value_type, compare>;
    ordered_set m_ordered;
    // A tree index gives logarithmic worst-case lookup, including untrusted IDs.
    std::map<Hash, typename ordered_set::const_iterator, tx_hash_less<Hash>> m_by_id;

  public:
    using iterator = typename ordered_set::const_iterator;

    indexed_tx_set() = default;
    // Copying would leave the other container's iterators in the index.
    indexed_tx_set(const indexed_tx_set &) = delete;
    indexed_tx_set &operator=(const indexed_tx_set &) = delete;

    iterator begin() const { return m_ordered.begin(); }
    iterator end() const { return m_ordered.end(); }
    std::size_t size() const { return m_ordered.size(); }
    bool empty() const { return m_ordered.empty(); }

    iterator find(const Hash &id) const
    {
      const auto it = m_by_id.find(id);
      return it == m_by_id.end() ? end() : it->second;
    }

    std::pair<iterator, bool> emplace(priority key, const Hash &id)
    {
      if (!std::isfinite(key.first) || key.first < 0)
        throw std::invalid_argument("invalid transaction fee density");
      const auto existing = find(id);
      if (existing != end())
        return {existing, false};

      const auto inserted = m_ordered.emplace(key, id);
      if (!inserted.second)
        return inserted;

      // Roll back if creating the secondary index throws. No partially
      // indexed transaction should survive allocation failure.
      try
      {
        m_by_id.emplace(id, inserted.first);
      }
      catch (...)
      {
        m_ordered.erase(inserted.first);
        throw;
      }
      return inserted;
    }

    void erase(iterator it)
    {
      if (it == end())
        return;
      m_by_id.erase(it->second);
      m_ordered.erase(it);
    }

    void clear()
    {
      m_by_id.clear();
      m_ordered.clear();
    }
  };
}
