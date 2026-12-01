// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// libstdc++ half of the gnucxx round trip (tests/containers.rs). Built at
// test time into a shared object and called in-process: it builds, checks,
// mutates and destroys std containers that live in Rust-provided storage.
//
// Shared contract (mirrored in containers.rs):
// - elem(i):  "k" + 6-digit i, + 40 'x' when i%3==0 (heap string), + "\0z"
//             when i%5==0 (binary). Sorted order == index order.
// - val(i):   "v" + i, + 50 'y' when i%4==0.
// - u(i):     i*1000+7 (vector<uint64_t>).
// - map<string, vector<string>>: elem(i) -> val(i*10+j) for j < i%4.
// - mutation M: erase the first element, then the last, then every element
//   whose index i has i%7==3, then add NEW (elem: "m-new" + 30 'n'; sorts
//   after every elem; val/vector value: "nv" + 60 'w' / {"nv"+60 'w'}; u: ~0).
// - after M the elements are the indices 1..n-2 without i%7==3, then NEW.
// Check functions return 0 or the failing source line.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cxxabi.h>
#include <iterator>
#include <list>
#include <map>
#include <new>
#include <set>
#include <string>
#include <typeinfo>
#include <vector>

namespace {

std::string elem(size_t i) {
  char head[16];
  std::snprintf(head, sizeof head, "k%06zu", i);
  std::string s(head);
  if (i % 3 == 0) s.append(40, 'x');
  if (i % 5 == 0) s.append("\0z", 2);
  return s;
}

std::string val(size_t i) {
  std::string s = "v" + std::to_string(i);
  if (i % 4 == 0) s.append(50, 'y');
  return s;
}

uint64_t u(size_t i) { return i * 1000 + 7; }

const std::string kNewElem = "m-new" + std::string(30, 'n');
const std::string kNewVal = "nv" + std::string(60, 'w');
const uint64_t kNewU = ~uint64_t{0};

std::vector<std::string> vals(size_t i) {
  std::vector<std::string> out;
  for (size_t j = 0; j < i % 4; ++j) out.push_back(val(i * 10 + j));
  return out;
}

// Indices present after M.
std::vector<size_t> kept(size_t n) {
  std::vector<size_t> out;
  for (size_t i = 1; i + 1 < n; ++i)
    if (i % 7 != 3) out.push_back(i);
  return out;
}

std::vector<size_t> all(size_t n) {
  std::vector<size_t> out;
  for (size_t i = 0; i < n; ++i) out.push_back(i);
  return out;
}

size_t index_of(const std::string& s) { return std::stoul(s.substr(1, 6)); }

// Red-black invariants of a libstdc++ tree, reached through end().
int black_height(const std::_Rb_tree_node_base* x, int* bad) {
  if (x == nullptr) return 1;
  for (const std::_Rb_tree_node_base* c : {x->_M_left, x->_M_right})
    if (c != nullptr && c->_M_parent != x) *bad = __LINE__;
  if (x->_M_color == std::_S_red)
    for (const std::_Rb_tree_node_base* c : {x->_M_left, x->_M_right})
      if (c != nullptr && c->_M_color == std::_S_red) *bad = __LINE__;
  int l = black_height(x->_M_left, bad), r = black_height(x->_M_right, bad);
  if (l != r) *bad = __LINE__;
  return l + (x->_M_color == std::_S_black ? 1 : 0);
}

template <class Tree>
int rb_valid(const Tree& t) {
  const std::_Rb_tree_node_base* header = t.end()._M_node;
  const std::_Rb_tree_node_base* root = header->_M_parent;
  if (t.empty()) {
    if (root != nullptr || header->_M_left != header || header->_M_right != header) return __LINE__;
    return 0;
  }
  if (root->_M_parent != header || root->_M_color != std::_S_black) return __LINE__;
  if (header->_M_left != t.begin()._M_node || header->_M_right != (--t.end())._M_node) return __LINE__;
  int bad = 0;
  black_height(root, &bad);
  return bad;
}

// Walk a sequence forward and backward against the expected index list.
template <class C, class Get>
int check_seq(const C& c, const std::vector<size_t>& idx, bool with_new, Get want) {
  size_t n = idx.size() + (with_new ? 1 : 0);
  if (c.size() != n || size_t(std::distance(c.begin(), c.end())) != n) return __LINE__;
  auto it = c.begin();
  for (size_t i : idx)
    if (!(*it++ == want(i, false))) return __LINE__;
  if (with_new && !(*it++ == want(0, true))) return __LINE__;
  if (it != c.end()) return __LINE__;
  auto rit = c.rbegin();
  if (with_new && !(*rit++ == want(0, true))) return __LINE__;
  for (auto i = idx.rbegin(); i != idx.rend(); ++i)
    if (!(*rit++ == want(*i, false))) return __LINE__;
  return rit == c.rend() ? 0 : __LINE__;
}

template <class C>
void erase_ends(C& c) {
  if (!c.empty()) c.erase(c.begin());
  if (!c.empty()) c.erase(std::prev(c.end()));
}

template <class C, class Key>
void erase_sevens(C& c, Key key) {
  for (auto it = c.begin(); it != c.end();)
    it = key(*it) % 7 == 3 ? c.erase(it) : std::next(it);
}

using VS = std::vector<std::string>;
using VU = std::vector<uint64_t>;
using LS = std::list<std::string>;
using SS = std::set<std::string>;
using MSS = std::map<std::string, std::string>;
using MSV = std::map<std::string, VS>;

auto e_want = [](size_t i, bool fresh) { return fresh ? kNewElem : elem(i); };
auto u_want = [](size_t i, bool fresh) { return fresh ? kNewU : u(i); };
auto mss_want = [](size_t i, bool fresh) {
  return fresh ? MSS::value_type(kNewElem, kNewVal) : MSS::value_type(elem(i), val(i));
};
auto msv_want = [](size_t i, bool fresh) {
  return fresh ? MSV::value_type(kNewElem, VS{kNewVal}) : MSV::value_type(elem(i), vals(i));
};

template <class C, class Get>
int check(const C* c, size_t n, int mutated, Get want) {
  return mutated ? check_seq(*c, kept(n), true, want) : check_seq(*c, all(n), false, want);
}

}  // namespace

extern "C" {

// Container sizes as libstdc++ sees them.
void gx_sizes(size_t out[7]) {
  out[0] = sizeof(std::string);
  out[1] = sizeof(VS);
  out[2] = sizeof(LS);
  out[3] = sizeof(SS);
  out[4] = sizeof(MSS);
  out[5] = sizeof(std::pair<std::string, std::string>);
  out[6] = sizeof(std::_Rb_tree_node_base);
}

// std::string: build, compare, append, destroy.
void gx_string_build(void* mem, const char* data, size_t len) { new (mem) std::string(data, len); }
int gx_string_equals(const std::string* s, const char* data, size_t len) {
  return s->size() == len && std::memcmp(s->data(), data, len) == 0 && s->c_str()[len] == '\0' ? 0 : __LINE__;
}
void gx_string_append(std::string* s, const char* data, size_t len) { s->append(data, len); }
void gx_string_destroy(std::string* s) { s->~basic_string(); }

#define GX_CONTAINER(T, name, fill, want, mutate)                                         \
  void gx_##name##_build(void* mem, size_t n) {                                           \
    T* c = new (mem) T();                                                                 \
    for (size_t i = 0; i < n; ++i) fill;                                                  \
  }                                                                                       \
  int gx_##name##_check(const T* c, size_t n, int mutated) {                              \
    return check(c, n, mutated, want);                                                    \
  }                                                                                       \
  void gx_##name##_mutate(T* c) { mutate; }                                               \
  void gx_##name##_destroy(T* c) { c->~T(); }

GX_CONTAINER(VS, vs, c->push_back(elem(i)), e_want,
             (erase_ends(*c), erase_sevens(*c, index_of), c->push_back(kNewElem)))
GX_CONTAINER(VU, vu, c->push_back(u(i)), u_want,
             (erase_ends(*c), erase_sevens(*c, [](uint64_t v) { return size_t(v / 1000); }),
              c->push_back(kNewU)))
GX_CONTAINER(LS, ls, c->push_back(elem(i)), e_want,
             (erase_ends(*c), erase_sevens(*c, index_of), c->push_back(kNewElem)))
GX_CONTAINER(SS, ss, c->insert(elem(n - 1 - i)), e_want,
             (erase_ends(*c), erase_sevens(*c, index_of), c->insert(kNewElem)))
GX_CONTAINER(MSS, mss, c->emplace(elem(n - 1 - i), val(n - 1 - i)), mss_want,
             (erase_ends(*c),
              erase_sevens(*c, [](const MSS::value_type& p) { return index_of(p.first); }),
              c->emplace(kNewElem, kNewVal)))
GX_CONTAINER(MSV, msv, c->emplace(elem(n - 1 - i), vals(n - 1 - i)), msv_want,
             (erase_ends(*c),
              erase_sevens(*c, [](const MSV::value_type& p) { return index_of(p.first); }),
              c->emplace(kNewElem, VS{kNewVal})))

int gx_ss_valid(const SS* c) { return rb_valid(*c); }
int gx_mss_valid(const MSS* c) { return rb_valid(*c); }
int gx_msv_valid(const MSV* c) { return rb_valid(*c); }

// sret: call a Rust export that returns std::string by value (hidden result
// pointer) as a plain C++ function of two arguments.
int gx_sret(void* fn) {
  auto f = reinterpret_cast<std::string (*)(const char*, size_t)>(fn);
  const std::string got = f("sret", 9);
  return got == "sret:9" + std::string(40, '!') ? 0 : __LINE__;
}

// Itanium RTTI emitted by data_symbols!: name, __class_type_info kind, typeid
// through an object whose vptr is the emitted vtable, and the deleting
// destructor in slot 1.
struct GnucxxProbe {
  virtual ~GnucxxProbe();
  virtual void run() = 0;
};

int gx_rtti(const std::type_info* ti, void* const* vtable) {
  if (std::strcmp(ti->name(), "11GnucxxProbe") != 0) return __LINE__;
  if (dynamic_cast<const abi::__class_type_info*>(ti) == nullptr) return __LINE__;
  if (vtable[0] != nullptr || vtable[1] != ti) return __LINE__;
  void* obj = ::operator new(sizeof(void*));
  *static_cast<void* const**>(obj) = vtable + 2;
  GnucxxProbe* p = static_cast<GnucxxProbe*>(obj);
  if (&typeid(*p) != ti) return __LINE__;
  delete p;
  return 0;
}

}  // extern "C"
