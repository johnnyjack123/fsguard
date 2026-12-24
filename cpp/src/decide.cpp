// Resolution, root matching and the decision pipeline (spec 4.3 to 4.5).
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "guard_impl.hpp"

#include <algorithm>

namespace fsguard::detail {

std::optional<Id> IdCache::get(std::size_t k) {
    if (k > comps_.size()) {
        return std::nullopt;
    }
    auto it = ids_.find(k);
    if (it != ids_.end()) {
        return it->second;
    }
    NPath p;
    p.prefix = prefix_;
    p.comps.assign(comps_.begin(), comps_.begin() + static_cast<std::ptrdiff_t>(k));
    std::optional<Id> id;
    try {
        id = plat::identity(p);
    } catch (const SysError&) {
    }
    ids_[k] = id;
    return id;
}

NPath canonical_target(const NPath& n) {
    if (n.comps.empty()) {
        try {
            return plat::canonicalize(n);
        } catch (const SysError&) {
            return n;
        }
    }
    const NString& name = n.comps.back();
    std::size_t parents = n.comps.size() - 1;
    std::size_t k = parents;
    for (;;) {
        try {
            NPath out = plat::canonicalize(n.first(k));
            for (std::size_t i = k; i < parents; ++i) {
                out.comps.push_back(n.comps[i]);
            }
            NString last = name;
            if (k == parents) {
                if (auto stored = plat::stored_name(out, name)) {
                    last = *stored;
                }
            }
            out.comps.push_back(last);
            return out;
        } catch (const SysError&) {
        }
        if (k == 0) {
            return n;
        }
        --k;
    }
}

Loc loc_of(const Target& t) {
    if (t.root->is_file) {
        return entry_loc(t.root->path, t.root->id);
    }
    if (t.rel.empty()) {
        // The root itself, opened through its verified identity.
        return root_loc(*t.root);
    }
    return Loc{t.root->path, t.rel, t.root->id};
}

Perms requirement(Op op, Role role, bool exists, const Ctx& ctx) {
    if (role == Role::backup) {
        return exists ? Perms::modify() : Perms::create();
    }
    if (role == Role::trash) {
        return Perms::create();
    }
    if (op == OpKind::copy && role == Role::source) {
        return Perms::read();
    }
    if (op == OpKind::rename && role == Role::source) {
        return Perms::rename();
    }
    switch (op.kind) {
    case OpKind::read:
    case OpKind::list_dir:
    case OpKind::metadata:
    case OpKind::exists:
        return Perms::read();
    case OpKind::write:
    case OpKind::copy:
    case OpKind::rename:
        return exists && ctx.overwrite ? Perms::modify() : Perms::create();
    case OpKind::append:
        return exists ? Perms::modify() : Perms::create();
    case OpKind::open:
        switch (op.mode) {
        case OpenMode::read: return Perms::read();
        case OpenMode::write:
        case OpenMode::append: return exists ? Perms::modify() : Perms::create();
        case OpenMode::read_write: return Perms::read() | Perms::modify();
        case OpenMode::create_new: return Perms::create();
        }
        return Perms::create();
    case OpKind::delete_file:
    case OpKind::delete_dir:
    case OpKind::delete_tree:
        return ctx.to_trash ? Perms::del() | Perms::read() : Perms::del();
    default:
        return Perms::create();
    }
}

bool makes_backup(Op op, Role role, const std::optional<Info>& info, const Ctx& ctx, const Root& root) {
    return op == OpKind::write && role == Role::only && ctx.backup_known && ctx.overwrite && info &&
           info->kind == Kind::file && ctx.backup.value_or(root.backup);
}

namespace {

void walk_subtree(const plat::Dir& dir, std::vector<Units>& prefix, std::vector<std::vector<Units>>& out) {
    for (const auto& e : dir.entries()) {
        if (is_marker_name(e.first)) {
            continue;
        }
        prefix.push_back(fold_native(e.first));
        out.push_back(prefix);
        if (e.second.kind == Kind::dir) {
            walk_subtree(dir.child(e.first), prefix, out);
        }
        prefix.pop_back();
    }
}

std::optional<std::string> pattern_hit(const Policy& p, const Root& root, const std::vector<Units>& rel) {
    for (const auto& pat : root.deny) {
        if (pat.matches(rel)) {
            return "pattern '" + pat.source() + "' of root '" + root.name + "'";
        }
    }
    for (const auto& pat : p.global_deny) {
        if (pat.matches(rel)) {
            return "pattern '" + pat.source() + "' of root '" + root.name + "'";
        }
    }
    return std::nullopt;
}

std::vector<Units> tail(const std::vector<Units>& v, std::size_t k) {
    return std::vector<Units>(v.begin() + static_cast<std::ptrdiff_t>(std::min(k, v.size())), v.end());
}

bool is_in(const std::vector<RootPtr>& list, const RootPtr& r) {
    return std::any_of(list.begin(), list.end(), [&](const RootPtr& x) { return x.get() == r.get(); });
}

} // namespace

std::vector<std::vector<Units>> collect_subtree(const Loc& loc) {
    std::vector<std::vector<Units>> out;
    std::vector<Units> prefix;
    walk_subtree(plat::open_dir(loc), prefix, out);
    return out;
}

Resolved GuardImpl::resolve_path(const Policy& p, Op op, const std::filesystem::path& raw) const {
    NPath n;
    if (Code code = normalize(raw.native(), n); code != Code::allowed) {
        throw Fail(code, op, raw);
    }
    bool proc_root = std::any_of(p.roots.begin(), p.roots.end(), [](const RootPtr& r) { return is_proc(r->path); });
    if (is_proc(n) && !proc_root) {
        throw Fail(Code::proc_path, op, n.fs());
    }
    NPath c = canonical_target(n);
    if (is_proc(c) && !proc_root) {
        throw Fail(Code::proc_path, op, n.fs()).resolved(c.fs());
    }
    Resolved r;
    r.prefix_folded = fold_native(c.prefix);
    for (const auto& x : c.comps) {
        r.folded.push_back(fold_native(x));
    }
    r.n = std::move(n);
    r.c = std::move(c);
    return r;
}

RootDepths GuardImpl::containing(const Policy& p, const Resolved& r) {
    IdCache ids(r.c.prefix, r.c.comps);
    RootDepths out;
    for (const auto& root : p.roots) {
        std::size_t k = root->depth();
        bool fits = root->is_file ? r.c.comps.size() == k : r.c.comps.size() >= k;
        if (!fits || root->prefix_folded != r.prefix_folded ||
            !std::equal(root->folded.begin(), root->folded.end(), r.folded.begin())) {
            continue;
        }
        bool same = false;
        if (root->is_file) {
            same = k > 0 && ids.get(k - 1) == std::optional<Id>(root->id) && root->file_name &&
                   *root->file_name == r.c.comps.back();
        } else {
            same = ids.get(k) == std::optional<Id>(root->id);
        }
        if (same) {
            out.emplace_back(root, k);
        }
    }
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.second > b.second; });
    return out;
}

Target GuardImpl::resolve(const Policy& p, Op op, const std::filesystem::path& raw) const {
    Resolved r = resolve_path(p, op, raw);
    RootDepths roots = containing(p, r);
    if (roots.empty()) {
        throw Fail(Code::outside_roots, op, r.n.fs()).resolved(r.c.fs());
    }
    Target t;
    t.root = roots.front().first;
    std::size_t k = roots.front().second;
    t.rel.assign(r.c.comps.begin() + static_cast<std::ptrdiff_t>(k), r.c.comps.end());
    t.roots = std::move(roots);
    t.r = std::move(r);
    return t;
}

std::optional<std::string> GuardImpl::deny_reason(const Policy& p, const Target& t) {
    for (const auto& rk : t.roots) {
        if (auto why = pattern_hit(p, *rk.first, tail(t.r.folded, rk.second))) {
            return why;
        }
    }
    if (!t.r.c.comps.empty() && is_marker_name(t.r.c.comps.back())) {
        return std::string("the name ") + kMarkerName + " is reserved for the ownership marker";
    }
    return std::nullopt;
}

std::optional<std::string> GuardImpl::subtree_denied(const Policy& p, const RootDepths& roots,
                                                     const std::vector<Units>& base,
                                                     const std::vector<std::vector<Units>>& entries) {
    for (const auto& rk : roots) {
        if (rk.first->deny.empty() && p.global_deny.empty()) {
            continue;
        }
        std::vector<Units> rel = tail(base, rk.second);
        std::size_t keep = rel.size();
        for (const auto& e : entries) {
            rel.resize(keep);
            rel.insert(rel.end(), e.begin(), e.end());
            if (auto why = pattern_hit(p, *rk.first, rel)) {
                return "an entry below matches " + *why;
            }
        }
    }
    return std::nullopt;
}

Checked GuardImpl::check_one(const Policy& p, Op op, Role role, const std::filesystem::path& raw,
                             const Ctx& ctx) const {
    Target t = resolve(p, op, raw);
    const std::filesystem::path n = t.r.n.fs();
    const std::filesystem::path c = t.r.c.fs();
    auto fail = [&](Code code) {
        Fail f(code, op, n);
        f.resolved(c);
        return f;
    };
    auto io = [&](const SysError& e) {
        Fail f = io_fail(op, n, std::nullopt, e);
        f.resolved(c);
        return f;
    };
    Loc loc = loc_of(t);
    std::optional<Info> info;
    try {
        info = plat::lstat(loc);
    } catch (const SysError& e) {
        throw io(e);
    }

    // 4. denied-by-pattern
    if (auto why = deny_reason(p, t)) {
        throw fail(Code::denied_by_pattern).with_detail(*why);
    }
    bool is_dir = info && info->kind == Kind::dir;
    Subtree subtree;
    if (op == OpKind::rename && role == Role::source && is_dir && p.any_patterns()) {
        std::vector<std::vector<Units>> entries;
        try {
            entries = collect_subtree(loc);
        } catch (const SysError& e) {
            throw io(e);
        }
        if (auto why = subtree_denied(p, t.roots, t.r.folded, entries)) {
            throw fail(Code::denied_by_pattern).with_detail(*why);
        }
        subtree = std::make_shared<const std::vector<std::vector<Units>>>(std::move(entries));
    }
    if (ctx.subtree) {
        if (auto why = subtree_denied(p, t.roots, t.r.folded, *ctx.subtree)) {
            throw fail(Code::denied_by_pattern).with_detail(*why);
        }
    }

    // 5. root-protected
    bool root_itself = !t.root->is_file && t.rel.empty();
    bool removes_itself = false;
    if ((op == OpKind::delete_dir && role == Role::only) ||
        (op == OpKind::rename && (role == Role::source || role == Role::dest))) {
        removes_itself = true;
    } else if (op == OpKind::delete_tree && role == Role::only) {
        removes_itself = !ctx.contents_only;
    }
    if (removes_itself && root_itself) {
        throw fail(Code::root_protected).with_detail("root '" + t.root->name + "'");
    }
    bool removes_below = ((op == OpKind::delete_dir || op == OpKind::delete_tree) && role == Role::only) ||
                         (op == OpKind::rename && (role == Role::source || role == Role::dest));
    if (removes_below) {
        for (const auto& r : p.roots) {
            if (r->lies_below(t.r.prefix_folded, t.r.folded)) {
                throw fail(Code::root_protected).with_detail("contains root '" + r->name + "'");
            }
        }
    }
    if (ctx.to_trash && role == Role::only && p.opts.trash_dir) {
        if (rel_under(t.r.c, *p.opts.trash_dir)) {
            throw fail(Code::root_protected).with_detail("contains the trash directory; use permanent to delete it");
        }
    }

    // 6, 7. link-in-path, special-file
    if (info) {
        bool content = op == OpKind::read || op == OpKind::list_dir || op == OpKind::open ||
                       (op == OpKind::copy && role == Role::source) ||
                       ((op == OpKind::write || op == OpKind::append) && role == Role::only) || role == Role::backup;
        bool replaces = op == OpKind::copy && role == Role::dest && ctx.overwrite;
        if (info->kind == Kind::link && (content || replaces)) {
            throw fail(Code::link_in_path);
        }
        bool dest_special = op == OpKind::copy && role == Role::dest;
        if (info->kind == Kind::other && (content || dest_special)) {
            throw fail(Code::special_file);
        }
    }

    // 8. permission-missing
    Perms required = requirement(op, role, info.has_value(), ctx);
    // A backup copies the old content into a new file, which may be readable elsewhere (10.3).
    if (makes_backup(op, role, info, ctx, *t.root)) {
        required |= Perms::read();
    }
    if (!t.root->perms.contains(required)) {
        throw fail(Code::permission_missing)
            .with_detail("needs " + perm_list(required - t.root->perms) + ", root '" + t.root->name + "' grants " +
                         perm_list(t.root->perms));
    }

    // 9. hard-link
    if (info) {
        bool in_place = false;
        if (op == OpKind::append) {
            in_place = true;
        } else if (op == OpKind::write && role == Role::only) {
            in_place = !ctx.atomic || t.root->is_file;
        } else if ((op == OpKind::copy && role == Role::dest) || role == Role::backup) {
            // A file root has no siblings, so copies and backups onto one are in place (6.2).
            in_place = t.root->is_file;
        } else if (op == OpKind::open) {
            in_place = op.mode == OpenMode::write || op.mode == OpenMode::append || op.mode == OpenMode::read_write;
        }
        if (in_place && info->kind == Kind::file && info->nlink > 1) {
            throw fail(Code::hard_link);
        }
    }

    // 10. quota-exceeded
    if (ctx.add_bytes) {
        std::uint64_t add = *ctx.add_bytes;
        bool replaces = false;
        if (role == Role::backup) {
            replaces = true;
        } else if ((op == OpKind::write || op == OpKind::copy || op == OpKind::rename) &&
                   (role == Role::only || role == Role::dest)) {
            replaces = ctx.overwrite;
        }
        std::uint64_t replaced = info && info->kind == Kind::file && replaces ? info->size : 0;
        for (const auto& rk : t.roots) {
            const RootPtr& r = rk.first;
            if (!r->quota || is_in(ctx.exempt, r)) {
                continue;
            }
            std::uint64_t used = 0;
            try {
                used = usage(*r);
            } catch (const SysError& e) {
                throw io(e);
            }
            std::uint64_t after = used > replaced ? used - replaced : 0;
            after = after > UINT64_MAX - add ? UINT64_MAX : after + add;
            if (after > *r->quota) {
                throw fail(Code::quota_exceeded)
                    .with_detail("root '" + r->name + "' uses " + std::to_string(used) + " of " +
                                 std::to_string(*r->quota) + " bytes");
            }
        }
    }
    Checked out{std::move(t), info, std::move(loc), std::move(subtree)};
    return out;
}

void GuardImpl::audit(const Policy& p, Op op, const std::filesystem::path& path,
                      const std::optional<std::filesystem::path>& target, const std::string* root, Code code) const {
    if (!p.hook || !*p.hook) {
        return;
    }
    Event ev;
    // Events name the operation itself; only explain shows the open mode (9.1, 6.7).
    ev.op = op_name(op);
    ev.path = path;
    ev.target = target;
    ev.allowed = code == Code::allowed;
    ev.code = code;
    if (root != nullptr) {
        ev.root = *root;
    }
    // The guard's option on every event, reads and denials included (9.1).
    ev.dry_run = p.opts.dry_run;
    // A hook that throws vetoes; its exception propagates unchanged.
    (*p.hook)(ev);
}

void GuardImpl::audit_error(const Policy& p, Op op, const Fail& e) const {
    auto shown = e.shown();
    audit(p, op, shown.first, shown.second, nullptr, e.code);
}

Checked GuardImpl::decide(const Policy& p, Op op, const std::filesystem::path& raw, const Ctx& ctx) const {
    std::optional<Checked> c;
    try {
        c.emplace(check_one(p, op, Role::only, raw, ctx));
    } catch (const Fail& e) {
        audit_error(p, op, e);
        throw;
    }
    audit(p, op, c->t.r.c.fs(), std::nullopt, &c->t.root->name, Code::allowed);
    return std::move(*c);
}

std::pair<Checked, Checked> GuardImpl::decide_pair(const Policy& p, Op op, const std::filesystem::path& src,
                                                   const std::filesystem::path& dst, const Ctx& sctx,
                                                   const std::function<Ctx(const Checked&)>& dctx) const {
    NPath dn;
    std::filesystem::path dst_n = normalize(dst.native(), dn) == Code::allowed ? dn.fs() : dst;
    std::optional<Checked> a;
    std::optional<Checked> b;
    try {
        try {
            a.emplace(check_one(p, op, Role::source, src, sctx));
        } catch (Fail& e) {
            e.with_target(dst_n);
            throw;
        }
        Ctx ctx = dctx(*a);
        try {
            b.emplace(check_one(p, op, Role::dest, dst, ctx));
        } catch (Fail& e) {
            e.into_target_of(a->t.r.n.fs(), a->t.r.c.fs());
            throw;
        }
    } catch (const Fail& e) {
        audit_error(p, op, e);
        throw;
    }
    audit(p, op, a->t.r.c.fs(), b->t.r.c.fs(), &a->t.root->name, Code::allowed);
    return {std::move(*a), std::move(*b)};
}

std::uint64_t GuardImpl::usage(const Root& root) const {
    std::lock_guard<std::mutex> lock(root.usage_mu);
    if (root.usage) {
        return *root.usage;
    }
    std::uint64_t u = scan_size(root);
    root.usage = u;
    return u;
}

void GuardImpl::adjust_usage(const Root& root, std::int64_t delta) {
    std::lock_guard<std::mutex> lock(root.usage_mu);
    if (!root.usage) {
        return;
    }
    if (delta < 0) {
        auto d = static_cast<std::uint64_t>(-(delta + 1)) + 1;
        *root.usage = *root.usage > d ? *root.usage - d : 0;
    } else {
        auto d = static_cast<std::uint64_t>(delta);
        *root.usage = *root.usage > UINT64_MAX - d ? UINT64_MAX : *root.usage + d;
    }
}

void GuardImpl::adjust_all(const RootDepths& roots, const RootDepths& except, std::int64_t delta) {
    for (const auto& rk : roots) {
        bool skip = std::any_of(except.begin(), except.end(), [&](const auto& e) { return e.first.get() == rk.first.get(); });
        if (!skip) {
            adjust_usage(*rk.first, delta);
        }
    }
}

void GuardImpl::forget_usage(const Root& root) {
    std::lock_guard<std::mutex> lock(root.usage_mu);
    root.usage.reset();
}

void GuardImpl::forget_all(const RootDepths& roots) {
    for (const auto& rk : roots) {
        forget_usage(*rk.first);
    }
}

// ---------------------------------------------------------------- explain, check, canonical

namespace {

Ctx query_ctx(const Policy& p, Op op) {
    Ctx ctx;
    ctx.overwrite = op == OpKind::write;
    ctx.atomic = true;
    ctx.add_bytes = 0;
    // The write option backup defaults to the governing root's setting (6.7).
    ctx.backup_known = op == OpKind::write;
    // A delete with a trash directory moves the entry there by default (10.5).
    ctx.to_trash = p.opts.trash_dir.has_value() &&
                   (op == OpKind::delete_file || op == OpKind::delete_dir || op == OpKind::delete_tree);
    return ctx;
}

Ctx dest_ctx(const Ctx& base, const Checked& a) {
    Ctx d = base;
    d.overwrite = false;
    d.subtree = a.subtree;
    d.exempt = a.root_list();
    return d;
}

} // namespace

Decision GuardImpl::explain(Op op, const std::filesystem::path& raw,
                            const std::optional<std::filesystem::path>& target) const {
    PolicyPtr pp = policy();
    const Policy& p = *pp;
    Ctx ctx = query_ctx(p, op);
    Role first_role = target ? Role::source : Role::only;
    std::optional<Checked> a;
    std::optional<Fail> e1;
    try {
        a.emplace(check_one(p, op, first_role, raw, ctx));
    } catch (const Fail& e) {
        e1 = e;
    }
    std::optional<Checked> b;
    std::optional<Fail> e2;
    bool second = false;
    if (a && target) {
        second = true;
        try {
            b.emplace(check_one(p, op, Role::dest, *target, dest_ctx(ctx, *a)));
        } catch (Fail& e) {
            e.into_target_of(a->t.r.n.fs(), a->t.r.c.fs());
            e2 = e;
        }
    }
    std::filesystem::path main_raw = raw;
    Role role = first_role;
    if (a && e2) {
        main_raw = *target;
        role = Role::dest;
    }
    const Fail* err = e1 ? &*e1 : (e2 ? &*e2 : nullptr);
    Decision d;
    try {
        Target t = resolve(p, op, main_raw);
        std::optional<Info> info;
        try {
            info = plat::lstat(loc_of(t));
        } catch (const SysError&) {
        }
        Ctx rctx = ctx;
        if (role == Role::dest) {
            rctx.overwrite = false;
        }
        d.root = t.root->name;
        Perms required = requirement(op, role, info.has_value(), rctx);
        if (makes_backup(op, role, info, rctx, *t.root)) {
            required |= Perms::read();
        }
        d.required = required.names();
        d.granted = t.root->perms.names();
    } catch (const Fail&) {
    }
    if (a && b) {
        d.path = a->t.r.c.fs();
        d.target = b->t.r.c.fs();
    } else if (a && !second) {
        d.path = a->t.r.c.fs();
    } else if (err != nullptr) {
        auto shown = err->shown();
        d.path = shown.first;
        if (second) {
            d.target = shown.second;
        }
    } else {
        d.path = raw;
    }
    d.allowed = err == nullptr;
    d.code = err == nullptr ? Code::allowed : err->code;
    d.op = decision_name(op);
    d.message = err != nullptr ? std::string(err->error().what())
                               : "fsguard: " + decision_name(op) + " " + to_utf8(d.path) + ": allowed";
    return d;
}

std::filesystem::path GuardImpl::check(Op op, const std::filesystem::path& raw,
                                       const std::optional<std::filesystem::path>& target) const {
    PolicyPtr pp = policy();
    const Policy& p = *pp;
    Ctx ctx = query_ctx(p, op);
    // Like explain, check is not an operation and does not call the audit hook.
    Checked a = check_one(p, op, target ? Role::source : Role::only, raw, ctx);
    if (target) {
        try {
            check_one(p, op, Role::dest, *target, dest_ctx(ctx, a));
        } catch (Fail& e) {
            e.into_target_of(a.t.r.n.fs(), a.t.r.c.fs());
            throw;
        }
    }
    return a.t.r.c.fs();
}

std::filesystem::path GuardImpl::canonical(const std::filesystem::path& raw) const {
    PolicyPtr pp = policy();
    const Op op = OpKind::canonical;
    Target t = resolve(*pp, op, raw);
    if (auto why = deny_reason(*pp, t)) {
        throw Fail(Code::denied_by_pattern, op, t.r.n.fs()).with_detail(*why);
    }
    return t.r.c.fs();
}

} // namespace fsguard::detail

namespace fsguard {

namespace {

detail::Op op_or_throw(std::string_view op, const std::filesystem::path& path) {
    if (auto o = detail::parse_op(op)) {
        return *o;
    }
    throw Error(Code::unsupported, std::string(op), path, std::nullopt, "unknown operation");
}

} // namespace

Decision Guard::explain(std::string_view op, const std::filesystem::path& path,
                        const std::optional<std::filesystem::path>& target) const {
    detail::Op o = op_or_throw(op, path);
    return detail::api([&] { return impl_->explain(o, path, target); });
}

std::filesystem::path Guard::check(std::string_view op, const std::filesystem::path& path,
                                   const std::optional<std::filesystem::path>& target) const {
    detail::Op o = op_or_throw(op, path);
    return detail::api([&] { return impl_->check(o, path, target); });
}

std::filesystem::path Guard::canonical(const std::filesystem::path& path) const {
    return detail::api([&] { return impl_->canonical(path); });
}

} // namespace fsguard
