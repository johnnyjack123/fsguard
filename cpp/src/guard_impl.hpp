// The guard's internal state, resolution and decisions; shared by guard.cpp, decide.cpp, ops.cpp,
// policy.cpp and testing.cpp. Not part of the public API.
// SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once

#include "internal.hpp"
#include "json.hpp"

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace fsguard::detail {

inline constexpr std::uint64_t kDefaultMaxDeleteFiles = 10000;
inline constexpr std::uint64_t kDefaultMaxDeleteBytes = std::uint64_t(1) << 30;

struct Root {
    std::string name;
    // The canonical path R.
    NPath path;
    Units prefix_folded;
    std::vector<Units> folded;
    bool is_file = false;
    // A directory root's identity, or a file root's parent directory's.
    Id id;
    // A file root's stored name.
    std::optional<NString> file_name;
    Perms perms;
    std::vector<Pattern> deny;
    bool grant = false;
    std::optional<std::uint64_t> quota;
    bool backup = false;
    mutable std::mutex usage_mu;
    mutable std::optional<std::uint64_t> usage;

    std::size_t depth() const { return path.comps.size(); }
    // Whether the root's canonical path lies strictly below prefix + comps (lenient, 4.5 step 5).
    bool lies_below(const Units& pf, const std::vector<Units>& f) const;
};
using RootPtr = std::shared_ptr<Root>;
using RootDepths = std::vector<std::pair<RootPtr, std::size_t>>;

struct Options {
    bool dry_run = false;
    bool require_marker = false;
    std::uint64_t max_delete_files = kDefaultMaxDeleteFiles;
    std::uint64_t max_delete_bytes = kDefaultMaxDeleteBytes;
    // The canonical path of the trash directory.
    std::optional<NPath> trash_dir;
    std::string marker_id = default_marker_id;
};

struct Policy {
    std::vector<RootPtr> roots;
    std::vector<Pattern> global_deny;
    Options opts;
    std::shared_ptr<const EventHook> hook;

    bool any_patterns() const;
    std::string marker_content() const { return "fsguard-owned:" + opts.marker_id + "\n"; }
};
using PolicyPtr = std::shared_ptr<const Policy>;

// A path after normalization and resolution (4.2, 4.3).
struct Resolved {
    NPath n;
    NPath c;
    Units prefix_folded;
    std::vector<Units> folded;
};

// A resolved path inside the roots (4.4).
struct Target {
    Resolved r;
    // Every containing root with its depth, the governing root first.
    RootDepths roots;
    RootPtr root;
    // The components of C below the governing root.
    std::vector<NString> rel;
};

using Subtree = std::shared_ptr<const std::vector<std::vector<Units>>>;

// A path that passed the decision pipeline.
struct Checked {
    Target t;
    std::optional<Info> info;
    Loc loc;
    // Folded relative paths of the entries below a directory that rename moves.
    Subtree subtree;

    Fail fail(Code code, Op op) const;
    Fail io(Op op, const SysError& e) const;
    NString name() const { return t.r.c.comps.empty() ? NString() : t.r.c.comps.back(); }
    std::vector<RootPtr> root_list() const;
};

enum class Role {
    only,
    source,
    dest,
    // The .bak target of a write (10.3).
    backup,
    // The place in the trash directory a delete moves an entry to (10.5).
    trash,
};

struct Ctx {
    bool overwrite = false;
    bool atomic = false;
    bool contents_only = false;
    // The delete moves entries into the trash directory.
    bool to_trash = false;
    // Bytes the operation adds; nullopt skips the quota check.
    std::optional<std::uint64_t> add_bytes;
    // Quota roots whose usage the operation does not change (they contain the source).
    std::vector<RootPtr> exempt;
    // Entries that arrive below the target (a directory moved by rename or into the trash).
    Subtree subtree;
    // write: the call's backup option is known, so step 8 adds read when a backup is made.
    bool backup_known = false;
    std::optional<bool> backup;
};

// Identities of the leading parts of a path, looked up once each.
class IdCache {
public:
    IdCache(const NString& prefix, const std::vector<NString>& comps) : prefix_(prefix), comps_(comps) {}
    // The identity of the entry at the first k components, not following a final link.
    std::optional<Id> get(std::size_t k);

private:
    const NString& prefix_;
    const std::vector<NString>& comps_;
    std::map<std::size_t, std::optional<Id>> ids_;
};

// Policy documents (policy.cpp).
struct RootSpec {
    std::filesystem::path path;
    Perms perms;
    RootOptions opts;
};

struct PolicySpec {
    std::vector<RootSpec> roots;
    std::vector<std::string> deny;
    std::optional<std::uint64_t> max_delete_files;
    std::optional<std::uint64_t> max_delete_bytes;
    std::optional<bool> require_marker;
    std::optional<bool> dry_run;
    std::optional<std::filesystem::path> trash_dir;
    std::optional<std::string> marker_id;
    bool temp = false;
};

// Both throw std::invalid_argument with the reason (invalid-policy).
PolicySpec parse_policy(const json::Value& doc, const std::map<std::string, std::string>& vars,
                        const std::optional<std::filesystem::path>& base);
RootSpec parse_root(const json::Value& r, const std::map<std::string, std::string>& vars,
                    const std::optional<std::filesystem::path>& base);
void check_marker_id(std::string_view id);

// Helpers of guard.cpp used elsewhere.
Loc entry_loc(const NPath& p, std::optional<Id> parent_id);
Loc root_loc(const Root& root);
NPath canonical_target(const NPath& n);
Units marker_folded();
bool is_marker_name(const NString& name);
std::string utc_stamp();
void remove_tree_unchecked(const NPath& p);
std::uint64_t scan_size_loc(const Loc& loc);
std::uint64_t scan_size(const Root& root);
Fail limit_error(const std::filesystem::path& n, const DeleteStats& stats, std::uint64_t max_files,
                 std::uint64_t max_bytes);
std::vector<std::vector<Units>> collect_subtree(const Loc& loc);
Loc loc_of(const Target& t);
Perms requirement(Op op, Role role, bool exists, const Ctx& ctx);
// Whether a write replaces a regular file and keeps a backup, so its target also needs read (10.3).
bool makes_backup(Op op, Role role, const std::optional<Info>& info, const Ctx& ctx, const Root& root);
std::string perm_list(Perms p);
// add - sub as a signed delta, saturated.
std::int64_t delta_of(std::uint64_t add, std::uint64_t sub);

struct GuardImpl {
    mutable std::mutex mu;
    PolicyPtr pol;
    mutable std::mutex temp_mu;
    std::optional<NPath> temp;

    GuardImpl();
    // The implementation behind a Guard (the test helper reads the policy through it).
    static const GuardImpl& of(const Guard& g) noexcept { return *g.impl_; }
    ~GuardImpl();
    GuardImpl(const GuardImpl&) = delete;
    GuardImpl& operator=(const GuardImpl&) = delete;

    PolicyPtr policy() const {
        std::lock_guard<std::mutex> lock(mu);
        return pol;
    }
    // Applies f to a copy of the policy under the lock and publishes the copy if f returns.
    void update(const std::function<void(Policy&)>& f);
    std::optional<NPath> temp_path() const {
        std::lock_guard<std::mutex> lock(temp_mu);
        return temp;
    }

    // ---- registration (guard.cpp)
    std::string register_root(Op op, const std::filesystem::path& raw, Perms perms, const RootOptions& opts,
                              bool grant);
    std::string register_existing(Op op, const NPath& n, Perms perms, const RootOptions& opts,
                                  std::vector<Pattern> deny, bool grant);
    void registration_checks(Op op, const Policy& p, const NPath& n, const NPath& canonical,
                             const std::vector<Pattern>& deny, const RootOptions& opts, const Root* added) const;
    void remove_root_unchecked(std::string_view name);
    void set_trash(const std::optional<std::filesystem::path>& dir);
    void set_trash_unchecked(const std::filesystem::path& dir);
    void add_global_deny(const std::vector<std::string>& patterns);
    std::filesystem::path enable_temp_in(const NPath& base);
    void close_temp();

    // ---- resolution and decisions (decide.cpp)
    Resolved resolve_path(const Policy& p, Op op, const std::filesystem::path& raw) const;
    static RootDepths containing(const Policy& p, const Resolved& r);
    Target resolve(const Policy& p, Op op, const std::filesystem::path& raw) const;
    static std::optional<std::string> deny_reason(const Policy& p, const Target& t);
    static std::optional<std::string> subtree_denied(const Policy& p, const RootDepths& roots,
                                                     const std::vector<Units>& base,
                                                     const std::vector<std::vector<Units>>& entries);
    Checked check_one(const Policy& p, Op op, Role role, const std::filesystem::path& raw, const Ctx& ctx) const;
    void audit(const Policy& p, Op op, const std::filesystem::path& path,
               const std::optional<std::filesystem::path>& target, const std::string* root, Code code) const;
    void audit_error(const Policy& p, Op op, const Fail& e) const;
    Checked decide(const Policy& p, Op op, const std::filesystem::path& raw, const Ctx& ctx) const;
    std::pair<Checked, Checked> decide_pair(const Policy& p, Op op, const std::filesystem::path& src,
                                            const std::filesystem::path& dst, const Ctx& sctx,
                                            const std::function<Ctx(const Checked&)>& dctx) const;
    std::uint64_t usage(const Root& root) const;
    static void adjust_usage(const Root& root, std::int64_t delta);
    static void adjust_all(const RootDepths& roots, const RootDepths& except, std::int64_t delta);
    static void forget_usage(const Root& root);
    static void forget_all(const RootDepths& roots);
    Decision explain(Op op, const std::filesystem::path& raw, const std::optional<std::filesystem::path>& target) const;
    std::filesystem::path check(Op op, const std::filesystem::path& raw,
                                const std::optional<std::filesystem::path>& target) const;
    std::filesystem::path canonical(const std::filesystem::path& raw) const;

    // ---- trash (ops.cpp)
    Checked check_trash(const Policy& p, Op op, const Checked& src, const NString& name, std::uint64_t add,
                        Subtree subtree) const;

    static Guard make_guard(std::shared_ptr<GuardImpl> impl) { return Guard(std::move(impl)); }
};

// Runs f and turns internal errors into fsguard::Error.
template <typename F>
auto api(F&& f) -> decltype(f()) {
    try {
        return f();
    } catch (const Fail& e) {
        throw e.error();
    }
}

} // namespace fsguard::detail
