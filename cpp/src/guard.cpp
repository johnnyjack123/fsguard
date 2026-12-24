// The Guard: registration (spec section 2), options, policy files (10.7), the temp root (10.6)
// and the kernel sandbox (11).
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "guard_impl.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <stdexcept>

namespace fsguard::detail {

// ---------------------------------------------------------------------------------------------
// Helpers

bool Root::lies_below(const Units& pf, const std::vector<Units>& f) const {
    if (folded.size() <= f.size() || prefix_folded != pf) {
        return false;
    }
    return std::equal(f.begin(), f.end(), folded.begin());
}

bool Policy::any_patterns() const {
    if (!global_deny.empty()) {
        return true;
    }
    return std::any_of(roots.begin(), roots.end(), [](const RootPtr& r) { return !r->deny.empty(); });
}

std::vector<RootPtr> Checked::root_list() const {
    std::vector<RootPtr> out;
    for (const auto& rd : t.roots) {
        out.push_back(rd.first);
    }
    return out;
}

Fail Checked::fail(Code code, Op op) const {
    Fail f(code, op, t.r.n.fs());
    f.resolved(t.r.c.fs());
    return f;
}

Fail Checked::io(Op op, const SysError& e) const {
    Fail f = io_fail(op, t.r.n.fs(), std::nullopt, e);
    f.resolved(t.r.c.fs());
    return f;
}

std::int64_t delta_of(std::uint64_t add, std::uint64_t sub) {
    constexpr std::uint64_t kMax = static_cast<std::uint64_t>(INT64_MAX);
    if (add >= sub) {
        return static_cast<std::int64_t>(std::min(add - sub, kMax));
    }
    return -static_cast<std::int64_t>(std::min(sub - add, kMax));
}

std::string perm_list(Perms p) {
    std::string out;
    for (const auto& n : p.names()) {
        out += (out.empty() ? "" : ", ") + n;
    }
    return out.empty() ? std::string("nothing") : out;
}

std::string utc_stamp() {
    using namespace std::chrono;
    auto secs = static_cast<std::int64_t>(duration_cast<seconds>(system_clock::now().time_since_epoch()).count());
    std::int64_t days = secs / 86400;
    std::int64_t rem = secs % 86400;
    if (rem < 0) {
        rem += 86400;
        days -= 1;
    }
    // Civil-from-days (Howard Hinnant).
    std::int64_t z = days + 719468;
    std::int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    std::int64_t doe = z - era * 146097;
    std::int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    std::int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    std::int64_t mp = (5 * doy + 2) / 153;
    std::int64_t d = doy - (153 * mp + 2) / 5 + 1;
    std::int64_t m = mp < 10 ? mp + 3 : mp - 9;
    std::int64_t y = yoe + era * 400 + (m <= 2 ? 1 : 0);
    char buf[32];
    std::snprintf(buf, sizeof buf, "%04lld%02lld%02lldT%02lld%02lld%02lldZ", static_cast<long long>(y),
                  static_cast<long long>(m), static_cast<long long>(d), static_cast<long long>(rem / 3600),
                  static_cast<long long>(rem % 3600 / 60), static_cast<long long>(rem % 60));
    return buf;
}

Loc entry_loc(const NPath& p, std::optional<Id> parent_id) {
    if (p.comps.empty()) {
        return Loc{p, {}, std::nullopt};
    }
    return Loc{p.parent(), {p.comps.back()}, parent_id};
}

Loc root_loc(const Root& root) {
    if (root.is_file) {
        return entry_loc(root.path, root.id);
    }
    return Loc{root.path, {}, root.id};
}

namespace {

void remove_children(const plat::Dir& dir) {
    for (const auto& e : dir.entries()) {
        if (e.second.kind == Kind::dir) {
            remove_children(dir.child(e.first));
            dir.remove(e.first, true);
        } else {
            dir.remove(e.first, false);
        }
    }
}

std::uint64_t walk_size(const plat::Dir& dir) {
    std::uint64_t total = 0;
    for (const auto& e : dir.entries()) {
        if (e.second.kind == Kind::dir) {
            total += walk_size(dir.child(e.first));
        } else if (e.second.kind == Kind::file) {
            total += e.second.size;
        }
    }
    return total;
}

bool exists_at(const NPath& p) {
    try {
        if (plat::identity(p)) {
            return true;
        }
    } catch (const SysError&) {
    }
    return plat::exists_follow(p);
}

// Creates the missing directories of p and returns them, outermost first.
std::vector<NPath> create_dirs(const NPath& p) {
    std::vector<NPath> missing;
    NPath cur = p;
    for (;;) {
        if (exists_at(cur)) {
            break;
        }
        missing.push_back(cur);
        if (cur.comps.empty()) {
            break;
        }
        cur = cur.parent();
    }
    std::reverse(missing.begin(), missing.end());
    std::vector<NPath> created;
    for (const auto& d : missing) {
        try {
            plat::create_dir_plain(d);
            created.push_back(d);
        } catch (const SysError& e) {
            if (e.code == Code::already_exists) {
                continue;
            }
            for (auto it = created.rbegin(); it != created.rend(); ++it) {
                plat::remove_dir_plain(*it);
            }
            throw;
        }
    }
    return created;
}

std::string sys_text(const SysError& e) {
    if (!e.what.empty()) {
        return e.what;
    }
    if (e.ec) {
        return e.ec.message();
    }
    return reason_of(e.code);
}

} // namespace

void remove_tree_unchecked(const NPath& p) {
    Loc loc = entry_loc(p, std::nullopt);
    {
        plat::Dir dir = plat::open_dir(loc);
        remove_children(dir);
    }
    plat::remove(loc, true);
}

std::uint64_t scan_size_loc(const Loc& loc) { return walk_size(plat::open_dir(loc)); }

std::uint64_t scan_size(const Root& root) {
    if (root.is_file) {
        auto i = plat::lstat(root_loc(root));
        return i ? i->size : 0;
    }
    return scan_size_loc(root_loc(root));
}

Units marker_folded() {
    static const Units folded = fold_utf8(kMarkerName);
    return folded;
}

bool is_marker_name(const NString& name) { return fold_native(name) == marker_folded(); }

Fail limit_error(const std::filesystem::path& n, const DeleteStats& stats, std::uint64_t max_files,
                 std::uint64_t max_bytes) {
    Fail f(Code::delete_limit_exceeded, OpKind::delete_tree, n);
    f.detail = "at least " + std::to_string(stats.files) + " files / " + std::to_string(stats.bytes) +
               " bytes, limit " + std::to_string(max_files) + " files / " + std::to_string(max_bytes) +
               " bytes (max_files / max_bytes); raise them if intended";
    return f;
}

// ---------------------------------------------------------------------------------------------
// GuardImpl: state

GuardImpl::GuardImpl() : pol(std::make_shared<const Policy>()) {}

GuardImpl::~GuardImpl() {
    std::optional<NPath> t;
    {
        std::lock_guard<std::mutex> lock(temp_mu);
        t = std::move(temp);
        temp.reset();
    }
    if (t) {
        try {
            remove_tree_unchecked(*t);
        } catch (...) {
        }
    }
}

void GuardImpl::update(const std::function<void(Policy&)>& f) {
    std::lock_guard<std::mutex> lock(mu);
    auto next = std::make_shared<Policy>(*pol);
    f(*next);
    pol = std::move(next);
}

// ---------------------------------------------------------------------------------------------
// Registration

std::string GuardImpl::register_root(Op op, const std::filesystem::path& raw, Perms perms, const RootOptions& opts,
                                     bool grant) {
    NPath n;
    if (Code code = normalize(raw.native(), n); code != Code::allowed) {
        throw Fail(code, op, raw);
    }
    std::vector<Pattern> deny;
    for (const auto& d : opts.deny) {
        try {
            deny.push_back(Pattern::parse(d));
        } catch (const std::invalid_argument& e) {
            throw policy_fail(op, n.fs(), e.what());
        }
    }
    PolicyPtr p = policy();
    if (!opts.name.empty()) {
        for (const auto& r : p->roots) {
            if (r->name == opts.name) {
                throw policy_fail(op, n.fs(), "a root named '" + opts.name + "' exists");
            }
        }
    }
    bool exists = false;
    try {
        exists = plat::identity(n).has_value();
    } catch (const SysError& e) {
        throw policy_fail(op, n.fs(), "cannot inspect the root: " + sys_text(e));
    }
    exists = exists || plat::exists_follow(n);
    std::vector<NPath> created;
    if (!exists) {
        if (!opts.create) {
            throw policy_fail(op, n.fs(), "the root does not exist");
        }
        if (p->opts.dry_run) {
            throw policy_fail(op, n.fs(), "the root does not exist and a dry-run guard creates nothing");
        }
        // Checks on the would-be canonical path before anything is created.
        NPath would = canonical_target(n);
        registration_checks(op, *p, n, would, deny, opts, nullptr);
        try {
            created = create_dirs(n);
        } catch (const SysError& e) {
            throw policy_fail(op, n.fs(), "cannot create the root: " + sys_text(e));
        }
    }
    try {
        return register_existing(op, n, perms, opts, std::move(deny), grant);
    } catch (...) {
        for (auto it = created.rbegin(); it != created.rend(); ++it) {
            plat::remove_dir_plain(*it);
        }
        throw;
    }
}

std::string GuardImpl::register_existing(Op op, const NPath& n, Perms perms, const RootOptions& opts,
                                         std::vector<Pattern> deny, bool grant) {
    NPath canonical;
    try {
        canonical = plat::canonicalize(n);
    } catch (const SysError& e) {
        throw policy_fail(op, n.fs(), "cannot resolve the root: " + sys_text(e));
    }
    Kind kind;
    try {
        kind = plat::kind_follow(canonical);
    } catch (const SysError& e) {
        throw policy_fail(op, n.fs(), "cannot inspect the root: " + sys_text(e));
    }
    if (kind != Kind::dir && kind != Kind::file) {
        throw policy_fail(op, n.fs(), "the root is neither a directory nor a regular file");
    }
    auto root = std::make_shared<Root>();
    root->is_file = kind == Kind::file;
    if (root->is_file) {
        if (canonical.comps.empty()) {
            throw policy_fail(op, n.fs(), "a file root needs a parent directory");
        }
        std::optional<Id> pid;
        try {
            pid = plat::identity(canonical.parent());
        } catch (const SysError&) {
        }
        if (!pid) {
            throw policy_fail(op, n.fs(), "cannot identify the root's parent");
        }
        root->id = *pid;
        root->file_name = canonical.comps.back();
    } else {
        std::optional<Id> id;
        try {
            id = plat::identity(canonical);
        } catch (const SysError&) {
        }
        if (!id) {
            throw policy_fail(op, n.fs(), "cannot identify the root");
        }
        root->id = *id;
    }
    std::string name = opts.name.empty() ? to_utf8(canonical.str()) : opts.name;
    root->name = name;
    root->prefix_folded = fold_native(canonical.prefix);
    for (const auto& c : canonical.comps) {
        root->folded.push_back(fold_native(c));
    }
    root->path = canonical;
    root->perms = perms;
    root->deny = std::move(deny);
    root->grant = grant;
    root->quota = opts.quota_bytes;
    root->backup = opts.backup;
    update([&](Policy& p) {
        registration_checks(op, p, n, canonical, root->deny, opts, root.get());
        p.roots.push_back(root);
    });
    return name;
}

void GuardImpl::registration_checks(Op op, const Policy& p, const NPath& n, const NPath& canonical,
                                    const std::vector<Pattern>& deny, const RootOptions& opts,
                                    const Root* added) const {
    if (canonical.comps.empty() && !opts.allow_filesystem_root) {
        throw policy_fail(op, n.fs(),
                          "a file-system root needs allow_filesystem_root (an empty variable in the path?)");
    }
    std::string name = opts.name.empty() ? to_utf8(canonical.str()) : opts.name;
    for (const auto& r : p.roots) {
        if (r->name == name) {
            throw policy_fail(op, n.fs(), "a root named '" + name + "' exists");
        }
    }
    Units prefix_folded = fold_native(canonical.prefix);
    std::vector<Units> folded;
    for (const auto& c : canonical.comps) {
        folded.push_back(fold_native(c));
    }
    if (added != nullptr) {
        for (const auto& r : p.roots) {
            if (r->is_file == added->is_file && r->id == added->id && r->file_name == added->file_name) {
                throw policy_fail(op, n.fs(), "this location is already registered as '" + r->name + "'");
            }
        }
    }
    auto any_match = [&](const std::vector<Pattern>& own, const std::vector<Units>& rel) {
        for (const auto& pat : own) {
            if (pat.matches(rel)) {
                return true;
            }
        }
        for (const auto& pat : p.global_deny) {
            if (pat.matches(rel)) {
                return true;
            }
        }
        return false;
    };
    // A nested root or a grant must not unmask what an enclosing root denies, and a new root's
    // patterns must not cover an existing root.
    IdCache ids(canonical.prefix, canonical.comps);
    for (const auto& r : p.roots) {
        if (r->is_file) {
            continue;
        }
        std::size_t k = r->depth();
        if (folded.size() >= k && r->prefix_folded == prefix_folded &&
            std::equal(r->folded.begin(), r->folded.end(), folded.begin()) &&
            (added == nullptr || ids.get(k) == std::optional<Id>(r->id))) {
            std::vector<Units> rel(folded.begin() + static_cast<std::ptrdiff_t>(k), folded.end());
            if (any_match(r->deny, rel)) {
                Fail f(Code::denied_by_pattern, op, n.fs());
                f.detail = "the root lies in an area denied by root '" + r->name + "'";
                throw f;
            }
        }
    }
    bool new_is_dir = added == nullptr || !added->is_file;
    if (new_is_dir) {
        for (const auto& r : p.roots) {
            if (r->prefix_folded == prefix_folded && r->folded.size() > folded.size() &&
                std::equal(folded.begin(), folded.end(), r->folded.begin())) {
                std::vector<Units> rel(r->folded.begin() + static_cast<std::ptrdiff_t>(folded.size()), r->folded.end());
                if (any_match(deny, rel)) {
                    Fail f(Code::denied_by_pattern, op, n.fs());
                    f.detail = "root '" + r->name + "' lies in an area the new root denies";
                    throw f;
                }
            }
        }
    }
}

void GuardImpl::remove_root_unchecked(std::string_view name) {
    update([&](Policy& p) {
        auto before = p.roots.size();
        p.roots.erase(std::remove_if(p.roots.begin(), p.roots.end(), [&](const RootPtr& r) { return r->name == name; }),
                      p.roots.end());
        if (p.roots.size() == before) {
            throw policy_fail(OpKind::remove_root, u8path(name), "no root named '" + std::string(name) + "'");
        }
    });
}

void GuardImpl::set_trash(const std::optional<std::filesystem::path>& dir) {
    std::optional<NPath> resolved;
    if (dir) {
        PolicyPtr p = policy();
        Target t = [&] {
            try {
                return resolve(*p, OpKind::load_policy, *dir);
            } catch (const Fail& e) {
                throw policy_fail(OpKind::load_policy, *dir, std::string("trash_dir: ") + e.error().what());
            }
        }();
        if (!t.root->perms.contains(Perms::create()) || t.root->is_file) {
            throw policy_fail(OpKind::load_policy, *dir, "trash_dir must lie inside a directory root that grants create");
        }
        resolved = t.r.c;
    }
    update([&](Policy& p) { p.opts.trash_dir = resolved; });
}

void GuardImpl::set_trash_unchecked(const std::filesystem::path& dir) {
    NPath n;
    NPath c = normalize(dir.native(), n) == Code::allowed ? canonical_target(n) : parse_trusted(dir.native());
    update([&](Policy& p) { p.opts.trash_dir = c; });
}

void GuardImpl::add_global_deny(const std::vector<std::string>& patterns) {
    std::vector<Pattern> parsed;
    for (const auto& s : patterns) {
        try {
            parsed.push_back(Pattern::parse(s));
        } catch (const std::invalid_argument& e) {
            throw policy_fail(OpKind::load_policy, u8path(s), e.what());
        }
    }
    update([&](Policy& p) { p.global_deny.insert(p.global_deny.end(), parsed.begin(), parsed.end()); });
}

std::filesystem::path GuardImpl::enable_temp_in(const NPath& base) {
    std::lock_guard<std::mutex> lock(temp_mu);
    if (temp) {
        return temp->fs();
    }
    const Op op = OpKind::temp_dir;
    {
        PolicyPtr p = policy();
        for (const auto& r : p->roots) {
            if (r->name == "temp") {
                throw policy_fail(op, base.fs(), "a root named 'temp' exists");
            }
        }
    }
    for (int attempt = 0; attempt < 16; ++attempt) {
        NPath dir = base.child(from_utf8("fsguard-" + random_hex(12)));
        try {
            plat::create_private_dir(dir);
        } catch (const SysError& e) {
            if (e.code == Code::already_exists) {
                continue;
            }
            throw io_fail(op, dir.fs(), std::nullopt, e);
        }
        RootOptions o;
        o.name = "temp";
        try {
            register_root(op, dir.fs(), Perms::read_write(), o, false);
        } catch (...) {
            // Never leave the directory behind (a name clash after all).
            plat::remove_dir_plain(dir);
            throw;
        }
        NPath canonical = dir;
        PolicyPtr p = policy();
        for (const auto& r : p->roots) {
            if (r->name == "temp") {
                canonical = r->path;
            }
        }
        temp = canonical;
        return canonical.fs();
    }
    throw Fail(Code::io_error, op, base.fs());
}

void GuardImpl::close_temp() {
    std::optional<NPath> t;
    {
        std::lock_guard<std::mutex> lock(temp_mu);
        t = std::move(temp);
        temp.reset();
    }
    if (!t) {
        return;
    }
    try {
        remove_root_unchecked("temp");
    } catch (const Fail&) {
    }
    try {
        remove_tree_unchecked(*t);
    } catch (const SysError& e) {
        throw io_fail(OpKind::temp_dir, t->fs(), std::nullopt, e);
    }
}

} // namespace fsguard::detail

// ---------------------------------------------------------------------------------------------
// Grant

namespace fsguard {

using detail::api;
using detail::Fail;
using detail::GuardImpl;
using detail::OpKind;
using detail::PolicyPtr;

Grant::Grant(std::weak_ptr<detail::GuardImpl> impl, std::string name) noexcept
    : impl_(std::move(impl)), name_(std::move(name)) {}

Grant::~Grant() { revoke(); }

Grant::Grant(Grant&& other) noexcept : impl_(std::move(other.impl_)), name_(std::move(other.name_)) {
    other.impl_.reset();
}

Grant& Grant::operator=(Grant&& other) noexcept {
    if (this != &other) {
        revoke();
        impl_ = std::move(other.impl_);
        name_ = std::move(other.name_);
        other.impl_.reset();
    }
    return *this;
}

void Grant::revoke() noexcept {
    if (auto impl = impl_.lock()) {
        try {
            impl->remove_root_unchecked(name_);
        } catch (...) {
        }
    }
    impl_.reset();
}

// ---------------------------------------------------------------------------------------------
// Guard: construction, registration and options

Guard::Guard(GuardOptions options) : impl_(std::make_shared<GuardImpl>()) {
    api([&] {
        if (options.marker_id != default_marker_id) {
            set_marker_id(options.marker_id);
        }
        impl_->add_global_deny(options.deny);
        impl_->update([&](detail::Policy& p) {
            p.opts.dry_run = options.dry_run;
            p.opts.require_marker = options.require_marker;
            p.opts.max_delete_files = options.max_delete_files;
            p.opts.max_delete_bytes = options.max_delete_bytes;
        });
        if (options.trash_dir) {
            impl_->set_trash(options.trash_dir);
        }
    });
}

Guard::Guard(std::shared_ptr<detail::GuardImpl> impl) noexcept : impl_(std::move(impl)) {}
Guard::~Guard() = default;
Guard::Guard(Guard&&) noexcept = default;
Guard& Guard::operator=(Guard&&) noexcept = default;

std::string Guard::add_root(const std::filesystem::path& path, Perms perms, const RootOptions& options) {
    return api([&] { return impl_->register_root(OpKind::add_root, path, perms, options, false); });
}

void Guard::remove_root(std::string_view name) {
    api([&] {
        if (name == "temp" && impl_->temp_path()) {
            throw detail::policy_fail(OpKind::remove_root, u8path(name), "the temp root is removed by close()");
        }
        impl_->remove_root_unchecked(name);
    });
}

Grant Guard::grant(const std::filesystem::path& path, Perms perms) {
    std::string name = api([&] { return impl_->register_root(OpKind::grant, path, perms, RootOptions{}, true); });
    return Grant(impl_, name);
}

std::vector<std::string> Guard::root_names() const {
    std::vector<std::string> out;
    for (const auto& r : impl_->policy()->roots) {
        out.push_back(r->name);
    }
    return out;
}

Description Guard::describe() const {
    PolicyPtr p = impl_->policy();
    Description d;
    for (const auto& r : p->roots) {
        RootDescription rd;
        rd.name = r->name;
        rd.path = r->path.fs();
        rd.kind = r->is_file ? Kind::file : Kind::dir;
        rd.perms = r->perms;
        for (const auto& pat : r->deny) {
            rd.deny.push_back(pat.source());
        }
        rd.quota_bytes = r->quota;
        rd.backup = r->backup;
        rd.grant = r->grant;
        d.roots.push_back(std::move(rd));
    }
    d.dry_run = p->opts.dry_run;
    d.marker_id = p->opts.marker_id;
    d.require_marker = p->opts.require_marker;
    d.max_delete_files = p->opts.max_delete_files;
    d.max_delete_bytes = p->opts.max_delete_bytes;
    if (p->opts.trash_dir) {
        d.trash_dir = p->opts.trash_dir->fs();
    }
    if (auto t = impl_->temp_path()) {
        d.temp = t->fs();
    }
    for (const auto& pat : p->global_deny) {
        d.deny.push_back(pat.source());
    }
    return d;
}

void Guard::set_dry_run(bool on) {
    impl_->update([&](detail::Policy& p) { p.opts.dry_run = on; });
}

void Guard::set_require_marker(bool on) {
    impl_->update([&](detail::Policy& p) { p.opts.require_marker = on; });
}

void Guard::set_delete_limits(std::uint64_t max_files, std::uint64_t max_bytes) {
    impl_->update([&](detail::Policy& p) {
        p.opts.max_delete_files = max_files;
        p.opts.max_delete_bytes = max_bytes;
    });
}

void Guard::set_trash_dir(std::optional<std::filesystem::path> dir) {
    api([&] { impl_->set_trash(dir); });
}

void Guard::set_global_deny(std::vector<std::string> patterns) {
    api([&] {
        std::vector<detail::Pattern> parsed;
        for (const auto& s : patterns) {
            try {
                parsed.push_back(detail::Pattern::parse(s));
            } catch (const std::invalid_argument& e) {
                throw detail::policy_fail(OpKind::load_policy, u8path(s), e.what());
            }
        }
        impl_->update([&](detail::Policy& p) { p.global_deny = parsed; });
    });
}

void Guard::set_marker_id(std::string_view id) {
    api([&] {
        try {
            detail::check_marker_id(id);
        } catch (const std::invalid_argument& e) {
            throw detail::policy_fail(OpKind::load_policy, u8path(id), e.what());
        }
        impl_->update([&](detail::Policy& p) { p.opts.marker_id = std::string(id); });
    });
}

GuardOptions Guard::options() const {
    PolicyPtr p = impl_->policy();
    GuardOptions o;
    o.dry_run = p->opts.dry_run;
    o.require_marker = p->opts.require_marker;
    o.max_delete_files = p->opts.max_delete_files;
    o.max_delete_bytes = p->opts.max_delete_bytes;
    if (p->opts.trash_dir) {
        o.trash_dir = p->opts.trash_dir->fs();
    }
    for (const auto& pat : p->global_deny) {
        o.deny.push_back(pat.source());
    }
    o.marker_id = p->opts.marker_id;
    return o;
}

void Guard::on_event(EventHook hook) {
    auto h = hook ? std::make_shared<const EventHook>(std::move(hook)) : nullptr;
    impl_->update([&](detail::Policy& p) { p.hook = h; });
}

// ---------------------------------------------------------------------------------------------
// Policy files

namespace {

Guard from_value(const detail::json::Value& doc, const std::map<std::string, std::string>& vars,
                 const std::optional<std::filesystem::path>& base) {
    using detail::policy_fail;
    detail::PolicySpec spec;
    try {
        spec = detail::parse_policy(doc, vars, base);
    } catch (const std::invalid_argument& e) {
        throw policy_fail(OpKind::load_policy, "<policy>", e.what());
    }
    auto impl = std::make_shared<GuardImpl>();
    impl->add_global_deny(spec.deny);
    impl->update([&](detail::Policy& p) {
        if (spec.max_delete_files) {
            p.opts.max_delete_files = *spec.max_delete_files;
        }
        if (spec.max_delete_bytes) {
            p.opts.max_delete_bytes = *spec.max_delete_bytes;
        }
        if (spec.require_marker) {
            p.opts.require_marker = *spec.require_marker;
        }
        if (spec.dry_run) {
            p.opts.dry_run = *spec.dry_run;
        }
        if (spec.marker_id) {
            p.opts.marker_id = *spec.marker_id;
        }
    });
    // Every failure of a policy is invalid-policy (10.7), whatever registration said.
    auto as_policy = [](const Fail& e) {
        if (e.code == Code::invalid_policy) {
            return policy_fail(OpKind::load_policy, e.path, e.detail.empty() ? "invalid root" : e.detail);
        }
        return policy_fail(OpKind::load_policy, e.path, e.error().what());
    };
    for (const auto& r : spec.roots) {
        try {
            impl->register_root(OpKind::add_root, r.path, r.perms, r.opts, false);
        } catch (const Fail& e) {
            throw as_policy(e);
        }
    }
    if (spec.trash_dir) {
        try {
            impl->set_trash(spec.trash_dir);
        } catch (const Fail& e) {
            throw as_policy(e);
        }
    }
    if (spec.temp) {
        try {
            impl->enable_temp_in(detail::parse_trusted(detail::plat::temp_dir()));
        } catch (const Fail& e) {
            throw as_policy(e);
        }
    }
    return GuardImpl::make_guard(std::move(impl));
}

} // namespace

Guard Guard::from_policy_json(std::string_view json, const std::map<std::string, std::string>& vars) {
    return api([&] {
        detail::json::Value doc;
        try {
            doc = detail::json::parse_strict(json);
        } catch (const detail::json::ParseError& e) {
            throw detail::policy_fail(OpKind::load_policy, "<policy>", std::string("policy JSON: ") + e.what());
        }
        return from_value(doc, vars, std::nullopt);
    });
}

Guard Guard::from_policy_file(const std::filesystem::path& file, const std::map<std::string, std::string>& vars) {
    return api([&] {
        std::ifstream in(file, std::ios::binary);
        if (!in) {
            throw detail::policy_fail(OpKind::load_policy, file, "cannot read the policy file");
        }
        std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        detail::json::Value doc;
        try {
            doc = detail::json::parse_strict(text);
        } catch (const detail::json::ParseError& e) {
            throw detail::policy_fail(OpKind::load_policy, file, std::string("policy JSON: ") + e.what());
        }
        std::error_code ec;
        std::filesystem::path abs = std::filesystem::absolute(file, ec);
        std::optional<std::filesystem::path> base;
        if (!ec) {
            base = abs.parent_path();
        }
        return from_value(doc, vars, base);
    });
}

// ---------------------------------------------------------------------------------------------
// Temp root, quotas, sandbox, join

std::filesystem::path Guard::enable_temp() {
    return api([&] { return impl_->enable_temp_in(detail::parse_trusted(detail::plat::temp_dir())); });
}

void Guard::close() {
    api([&] { impl_->close_temp(); });
}

std::uint64_t Guard::refresh_usage(std::string_view root_name) {
    return api([&]() -> std::uint64_t {
        PolicyPtr p = impl_->policy();
        for (const auto& r : p->roots) {
            if (r->name == root_name) {
                GuardImpl::forget_usage(*r);
                try {
                    return impl_->usage(*r);
                } catch (const detail::SysError& e) {
                    throw detail::io_fail(OpKind::metadata, r->path.fs(), std::nullopt, e);
                }
            }
        }
        throw detail::policy_fail(OpKind::metadata, u8path(root_name), "no such root");
    });
}

SandboxStatus Guard::apply_kernel_sandbox(bool restrict_reads) {
    std::vector<detail::SandboxRule> rules;
    for (const auto& r : impl_->policy()->roots) {
        rules.push_back(detail::SandboxRule{r->path, !r->is_file, r->perms});
    }
    return detail::apply_landlock(rules, restrict_reads);
}

std::filesystem::path Guard::join(std::string_view root_name, const std::vector<std::string>& parts) const {
    return api([&] {
        PolicyPtr p = impl_->policy();
        for (const auto& r : p->roots) {
            if (r->name == root_name) {
                return safe_join(r->path.fs(), parts);
            }
        }
        throw detail::policy_fail(OpKind::safe_join, u8path(root_name), "no such root");
    });
}

} // namespace fsguard
