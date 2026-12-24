// The operations of spec sections 6 and 10.6, and File.
// SPDX-License-Identifier: MIT OR Apache-2.0
#include "guard_impl.hpp"

#include <algorithm>
#include <cstring>
#include <tuple>

namespace fsguard {

// ---------------------------------------------------------------------------------------------
// File

File::File() noexcept : handle_(detail::plat::invalid_handle()) {}
File::File(native_handle_type handle, std::filesystem::path path) noexcept : handle_(handle), path_(std::move(path)) {}

File::~File() { close(); }

File::File(File&& other) noexcept : handle_(other.handle_), path_(std::move(other.path_)) {
    other.handle_ = detail::plat::invalid_handle();
}

File& File::operator=(File&& other) noexcept {
    if (this != &other) {
        close();
        handle_ = other.handle_;
        path_ = std::move(other.path_);
        other.handle_ = detail::plat::invalid_handle();
    }
    return *this;
}

bool File::is_open() const noexcept { return handle_ != detail::plat::invalid_handle(); }

namespace {

[[noreturn]] void closed_file(const std::filesystem::path& p) {
    throw Error(Code::io_error, "open", p, std::nullopt, "the file is closed");
}

[[noreturn]] void file_failure(const detail::SysError& e, const std::filesystem::path& p) {
    throw detail::io_fail(detail::OpKind::open, p, std::nullopt, e).error();
}

} // namespace

std::size_t File::read(void* buffer, std::size_t size) {
    if (!is_open()) {
        closed_file(path_);
    }
    try {
        return detail::plat::read_handle(handle_, buffer, size);
    } catch (const detail::SysError& e) {
        file_failure(e, path_);
    }
}

void File::write(const void* data, std::size_t size) {
    if (!is_open()) {
        closed_file(path_);
    }
    try {
        detail::plat::write_handle(handle_, data, size);
    } catch (const detail::SysError& e) {
        file_failure(e, path_);
    }
}

std::vector<std::uint8_t> File::read_all() {
    std::vector<std::uint8_t> out;
    std::vector<std::uint8_t> buf(65536);
    for (;;) {
        std::size_t n = read(buf.data(), buf.size());
        if (n == 0) {
            break;
        }
        out.insert(out.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
    }
    return out;
}

void File::sync() {
    if (!is_open()) {
        return;
    }
    try {
        detail::plat::sync_handle(handle_);
    } catch (const detail::SysError& e) {
        file_failure(e, path_);
    }
}

void File::close() {
    if (is_open()) {
        detail::plat::close_handle(handle_);
        handle_ = detail::plat::invalid_handle();
    }
}

} // namespace fsguard

namespace fsguard::detail {

namespace {

using plat::Create;
using plat::OpenSpec;

OpenSpec read_spec() {
    OpenSpec s;
    s.read = true;
    return s;
}

OpenSpec write_spec(Create create, bool append, unsigned mode) {
    OpenSpec s;
    s.write = true;
    s.append = append;
    s.create = create;
    s.mode = mode;
    return s;
}

// Mode of a file root that a copy or backup creates: private until it gets the source's bits,
// not even readable for a moment by others (spec 6.2).
constexpr unsigned private_new = 0600;

// An in-place modification of what the decision saw (spec 8): that file, or a new one created
// with `mode`.
OpenSpec in_place_spec(const std::optional<Info>& seen, bool append, unsigned mode = 0666) {
    OpenSpec s = write_spec(seen ? Create::no : Create::create_new, append, mode);
    s.in_place = true;
    if (seen) {
        s.seen = seen->id;
    }
    return s;
}

Fail pair_io(Op op, const Checked& a, const Checked& b, const SysError& e) {
    Fail f = io_fail(op, a.t.r.n.fs(), b.t.r.n.fs(), e);
    f.resolved(a.t.r.c.fs());
    return f;
}

Fail pair_fail(Op op, const Checked& a, const Checked& b, Code code) {
    Fail f(code, op, a.t.r.n.fs());
    f.target = b.t.r.n.fs();
    f.resolved(a.t.r.c.fs());
    return f;
}

plat::Opened open_regular(Op op, const Checked& c) {
    if (!c.info) {
        throw c.fail(Code::not_found, op);
    }
    if (c.info->kind == Kind::dir) {
        throw c.fail(Code::is_a_directory, op);
    }
    plat::Opened o;
    try {
        o = plat::open_file(c.loc, read_spec());
    } catch (const SysError& e) {
        throw c.io(op, e);
    }
    if (o.info.kind == Kind::dir) {
        throw c.fail(Code::is_a_directory, op);
    }
    return o;
}

// Creates the missing parents of `loc` below its base, one verified step at a time.
void make_parents(const Loc& loc) {
    for (std::size_t k = 1; k < loc.rel.size(); ++k) {
        Loc sub{loc.base, std::vector<NString>(loc.rel.begin(), loc.rel.begin() + static_cast<std::ptrdiff_t>(k)),
                loc.base_id};
        if (!plat::lstat(sub)) {
            try {
                plat::mkdir(sub, 0777);
            } catch (const SysError& e) {
                if (e.code != Code::already_exists) {
                    throw;
                }
            }
        }
    }
}

// The caller's path joined with a stored name (spec 6.1: DirEntry.path).
std::filesystem::path join_caller(const std::filesystem::path& raw, const NString& name) {
    NString s = raw.native();
    bool ends = !s.empty() && (s.back() == kSep
#ifdef _WIN32
                               || s.back() == L'/'
#endif
                              );
    if (!ends) {
        s.push_back(kSep);
    }
    s += name;
    return std::filesystem::path(s);
}

void copy_handle(plat::Handle from, plat::Handle to) {
    std::vector<char> buf(65536);
    for (;;) {
        std::size_t n = plat::read_handle(from, buf.data(), buf.size());
        if (n == 0) {
            return;
        }
        plat::write_handle(to, buf.data(), n);
    }
}

plat::Reader handle_reader(plat::Handle h) {
    return [h](void* buf, std::size_t n) { return plat::read_handle(h, buf, n); };
}

plat::Reader buffer_reader(const std::uint8_t* data, std::size_t size) {
    auto pos = std::make_shared<std::size_t>(0);
    return [data, size, pos](void* buf, std::size_t n) {
        std::size_t k = std::min(n, size - *pos);
        if (k != 0) {
            std::memcpy(buf, data + *pos, k);
        }
        *pos += k;
        return k;
    };
}

// Whether `name` in `dir` is a valid marker of this guard (spec 10.2).
bool valid_marker(const plat::Dir& dir, const NString& name, const std::string& expected) {
    if (name != native_literal(kMarkerName)) {
        return false;
    }
    try {
        plat::Opened o = dir.open_read(name);
        if (o.info.kind != Kind::file || o.info.nlink != 1 || o.info.size != expected.size()) {
            return false;
        }
        std::string buf(expected.size() + 1, '\0');
        std::size_t got = 0;
        while (got < buf.size()) {
            std::size_t n = plat::read_handle(o.h.get(), &buf[got], buf.size() - got);
            if (n == 0) {
                break;
            }
            got += n;
        }
        buf.resize(got);
        return buf == expected;
    } catch (const SysError&) {
        return false;
    }
}

// Phase 1 and phase 2 of delete_tree (spec 6.4).
struct Walk {
    const Policy& pol;
    const RootDepths& roots;
    const std::vector<Units>& top;
    std::filesystem::path n;
    std::uint64_t max_files;
    std::uint64_t max_bytes;
    std::string marker;
    DeleteStats stats;
    bool del;

    Fail err(Code code) const { return Fail(code, OpKind::delete_tree, n); }
    Fail io(const SysError& e) const { return io_fail(OpKind::delete_tree, n, std::nullopt, e); }

    void limits() const {
        if (stats.files > max_files || stats.bytes > max_bytes) {
            throw limit_error(n, stats, max_files, max_bytes);
        }
    }

    void remove(const plat::Dir& dir, const NString& name, bool is_dir) const {
        try {
            dir.remove(name, is_dir);
        } catch (const SysError& e) {
            throw io(e);
        }
    }

    void walk(const plat::Dir& dir, std::vector<Units>& below) {
        std::uint64_t dev = 0;
        plat::Entries entries;
        try {
            dev = dir.dev();
            entries = dir.entries();
        } catch (const SysError& e) {
            throw io(e);
        }
        const Units marker_key = marker_folded();
        for (const auto& [name, info] : entries) {
            Units folded = fold_native(name);
            if (folded == marker_key) {
                if (info.kind == Kind::file && valid_marker(dir, name, marker)) {
                    stats.files += 1;
                    stats.bytes += info.size;
                    limits();
                    if (del) {
                        remove(dir, name, false);
                    }
                    continue;
                }
                throw err(Code::denied_by_pattern)
                    .with_detail(std::string("an entry below is named like the ownership marker (") + kMarkerName +
                                 ") but is not a valid marker");
            }
            below.push_back(folded);
            for (const auto& rk : roots) {
                std::vector<Units> rel(top.begin() + static_cast<std::ptrdiff_t>(std::min(rk.second, top.size())),
                                       top.end());
                rel.insert(rel.end(), below.begin(), below.end());
                const Pattern* hit = nullptr;
                for (const auto& p : rk.first->deny) {
                    if (hit == nullptr && p.matches(rel)) {
                        hit = &p;
                    }
                }
                for (const auto& p : pol.global_deny) {
                    if (hit == nullptr && p.matches(rel)) {
                        hit = &p;
                    }
                }
                if (hit != nullptr) {
                    throw err(Code::denied_by_pattern)
                        .with_detail("an entry below matches pattern '" + hit->source() + "' of root '" +
                                     rk.first->name + "'");
                }
            }
            if (info.kind == Kind::dir) {
                if (info.mount_root || (dev != 0 && info.dev != 0 && info.dev != dev)) {
                    throw err(Code::cross_device).with_detail("the tree contains a mount point or another device");
                }
                stats.dirs += 1;
                {
                    std::optional<plat::Dir> child;
                    try {
                        child.emplace(dir.child(name));
                    } catch (const SysError& e) {
                        throw io(e);
                    }
                    walk(*child, below);
                }
                if (del) {
                    remove(dir, name, true);
                }
            } else {
                stats.files += 1;
                if (info.kind == Kind::file) {
                    stats.bytes += info.size;
                }
                limits();
                if (del) {
                    remove(dir, name, false);
                }
            }
            below.pop_back();
        }
    }
};

bool use_trash(const Policy& p, bool permanent) { return p.opts.trash_dir.has_value() && !permanent; }

// Whether the directory c (opened as dir) is a mount point: delete_tree never descends into one,
// also not when it is the top of the tree (spec 6.4). A root itself is trusted.
bool mount_point(const Checked& c, const Info& info, const plat::Dir& dir) {
    if (c.loc.rel.empty()) {
        return false;
    }
    if (info.mount_root) {
        return true;
    }
    Loc parent{c.loc.base, std::vector<NString>(c.loc.rel.begin(), c.loc.rel.end() - 1), c.loc.base_id};
    std::optional<Info> p = plat::lstat(parent);
    std::uint64_t pdev = p ? p->dev : 0;
    std::uint64_t dev = dir.dev();
    return pdev != 0 && dev != 0 && pdev != dev;
}

} // namespace

Checked GuardImpl::check_trash(const Policy& p, Op op, const Checked& src, const NString& name, std::uint64_t add,
                               Subtree subtree) const {
    NString entry = trash_name(from_utf8(utc_stamp() + "-" + random_hex(6) + "-"), name);
    Ctx ctx;
    ctx.add_bytes = add;
    ctx.exempt = src.root_list();
    ctx.subtree = std::move(subtree);
    try {
        return check_one(p, op, Role::trash, p.opts.trash_dir->child(entry).fs(), ctx);
    } catch (Fail& e) {
        e.into_target_of(src.t.r.n.fs(), src.t.r.c.fs());
        throw;
    }
}

namespace {

void move_to_trash(Op op, const Checked& src, const Loc& src_loc, const Checked& dst) {
    try {
        make_parents(dst.loc);
        plat::rename(src_loc, dst.loc, false);
    } catch (const SysError& e) {
        throw pair_io(op, src, dst, e);
    }
}

// Reports the outcome of a decision that consists of several checks.
template <typename F>
auto finish(const GuardImpl& g, const Policy& p, Op op, F&& f) -> decltype(f()) {
    try {
        auto x = f();
        const Checked& c = std::get<0>(x);
        g.audit(p, op, c.t.r.c.fs(), std::nullopt, &c.t.root->name, Code::allowed);
        return x;
    } catch (const Fail& e) {
        g.audit_error(p, op, e);
        throw;
    }
}

} // namespace

} // namespace fsguard::detail

namespace fsguard {

using namespace detail;

// ---------------------------------------------------------------------------------------------
// Reading

std::vector<std::uint8_t> Guard::read(const std::filesystem::path& path) const {
    return api([&] {
        PolicyPtr pol = impl_->policy();
        const Op op = OpKind::read;
        Checked c = impl_->decide(*pol, op, path, Ctx{});
        plat::Opened o = open_regular(op, c);
        std::vector<std::uint8_t> out;
        std::vector<std::uint8_t> buf(65536);
        try {
            for (;;) {
                std::size_t n = plat::read_handle(o.h.get(), buf.data(), buf.size());
                if (n == 0) {
                    break;
                }
                out.insert(out.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
            }
        } catch (const SysError& e) {
            throw c.io(op, e);
        }
        return out;
    });
}

std::string Guard::read_text(const std::filesystem::path& path) const {
    std::vector<std::uint8_t> bytes = read(path);
    return std::string(bytes.begin(), bytes.end());
}

std::vector<DirEntry> Guard::list_dir(const std::filesystem::path& path) const {
    return api([&] {
        PolicyPtr pol = impl_->policy();
        const Op op = OpKind::list_dir;
        Checked c = impl_->decide(*pol, op, path, Ctx{});
        if (!c.info) {
            throw c.fail(Code::not_found, op);
        }
        if (c.info->kind != Kind::dir) {
            throw c.fail(Code::not_a_directory, op);
        }
        plat::Entries entries;
        try {
            entries = plat::list(c.loc);
        } catch (const SysError& e) {
            throw c.io(op, e);
        }
        std::vector<DirEntry> out;
        for (const auto& [name, info] : entries) {
            if (is_marker_name(name)) {
                continue;
            }
            Units folded = fold_native(name);
            bool denied = false;
            for (const auto& rk : c.t.roots) {
                std::vector<Units> rel(c.t.r.folded.begin() + static_cast<std::ptrdiff_t>(rk.second),
                                       c.t.r.folded.end());
                rel.push_back(folded);
                for (const auto& p : rk.first->deny) {
                    denied = denied || p.matches(rel);
                }
                for (const auto& p : pol->global_deny) {
                    denied = denied || p.matches(rel);
                }
            }
            if (denied) {
                continue;
            }
            DirEntry e;
            e.name = detail::to_utf8(name);
            e.path = join_caller(path, name);
            e.kind = info.kind;
            out.push_back(std::move(e));
        }
        std::sort(out.begin(), out.end(), [](const DirEntry& a, const DirEntry& b) { return a.name < b.name; });
        return out;
    });
}

Metadata Guard::metadata(const std::filesystem::path& path) const {
    return api([&] {
        PolicyPtr pol = impl_->policy();
        const Op op = OpKind::metadata;
        Checked c = impl_->decide(*pol, op, path, Ctx{});
        if (!c.info) {
            throw c.fail(Code::not_found, op);
        }
        Metadata m;
        m.kind = c.info->kind;
        m.size = c.info->kind == Kind::file ? c.info->size : 0;
        if (c.info->has_mtime) {
            m.modified = std::chrono::system_clock::time_point(
                std::chrono::duration_cast<std::chrono::system_clock::duration>(
                    std::chrono::nanoseconds(c.info->mtime_ns)));
        }
        m.readonly = c.info->readonly;
        return m;
    });
}

bool Guard::exists(const std::filesystem::path& path) const {
    return api([&] {
        PolicyPtr pol = impl_->policy();
        return impl_->decide(*pol, OpKind::exists, path, Ctx{}).info.has_value();
    });
}

// ---------------------------------------------------------------------------------------------
// Writing

namespace {

void write_impl(GuardImpl& g, const std::filesystem::path& path, const std::uint8_t* data, std::size_t size,
                const WriteOptions& opts) {
    PolicyPtr pol = g.policy();
    const Op op = OpKind::write;
    Ctx ctx;
    ctx.overwrite = opts.overwrite;
    ctx.atomic = opts.atomic;
    ctx.add_bytes = size;
    ctx.backup_known = true;
    ctx.backup = opts.backup;
    // The target, then the backup target (10.3), all before anything changes.
    auto [c, bak] = finish(g, *pol, op, [&] {
        Checked x = g.check_one(*pol, op, Role::only, path, ctx);
        std::optional<Checked> y;
        bool wants = opts.backup.value_or(x.t.root->backup) && opts.overwrite;
        if (wants && x.info && x.info->kind == Kind::file) {
            NString name = x.t.r.n.str() + native_literal(".bak");
            Ctx bctx;
            bctx.add_bytes = x.info->size;
            y.emplace(g.check_one(*pol, op, Role::backup, std::filesystem::path(name), bctx));
        }
        return std::make_pair(std::move(x), std::move(y));
    });
    if (pol->opts.dry_run) {
        return;
    }
    std::optional<std::uint64_t> old;
    if (c.info) {
        if (c.info->kind == Kind::dir) {
            throw c.fail(Code::is_a_directory, op);
        }
        if (!opts.overwrite) {
            throw c.fail(Code::already_exists, op);
        }
        old = c.info->size;
    }
    if (opts.create_parents && !old) {
        try {
            make_parents(c.loc);
        } catch (const SysError& e) {
            throw c.io(op, e);
        }
    }
    if (bak) {
        const Checked& b = *bak;
        plat::Opened src = open_regular(op, c);
        std::uint64_t old_bak = b.info ? b.info->size : 0;
        try {
            if (b.t.root->is_file) {
                // A backup that is itself a file root has no siblings for a temporary file.
                plat::Opened out = plat::open_file(b.loc, in_place_spec(b.info, false, private_new));
                if (!out.created && out.info.nlink > 1) {
                    throw b.fail(Code::hard_link, op);
                }
                // A created file root starts private and gets the source's bits before the first
                // byte (spec 10.3).
                if (out.created) {
                    plat::chmod_handle(out.h.get(), src.info.mode);
                } else {
                    plat::truncate_handle(out.h.get());
                }
                copy_handle(src.h.get(), out.h.get());
            } else {
                plat::Mode mode{true, src.info.mode};
                plat::write_atomic(b.loc, handle_reader(src.h.get()), true, opts.fsync, mode);
            }
        } catch (const SysError& e) {
            throw b.io(op, e);
        }
        GuardImpl::adjust_all(b.t.roots, {}, delta_of(src.info.size, old_bak));
    }
    try {
        if (c.t.root->is_file || !opts.atomic) {
            plat::Opened f = plat::open_file(c.loc, in_place_spec(c.info, false));
            if (!f.created && f.info.nlink > 1) {
                throw c.fail(Code::hard_link, op);
            }
            if (f.info.kind == Kind::dir) {
                throw c.fail(Code::is_a_directory, op);
            }
            // A new file is empty; truncating it would need Landlock's TRUNCATE right.
            if (!f.created) {
                plat::truncate_handle(f.h.get());
            }
            plat::write_handle(f.h.get(), data, size);
            if (opts.fsync) {
                plat::sync_handle(f.h.get());
            }
        } else {
            plat::write_atomic(c.loc, buffer_reader(data, size), opts.overwrite, opts.fsync, plat::Mode{});
        }
    } catch (const SysError& e) {
        throw c.io(op, e);
    }
    GuardImpl::adjust_all(c.t.roots, {}, delta_of(size, old.value_or(0)));
}

void append_impl(GuardImpl& g, const std::filesystem::path& path, const std::uint8_t* data, std::size_t size,
                 const AppendOptions& opts) {
    PolicyPtr pol = g.policy();
    const Op op = OpKind::append;
    Ctx ctx;
    ctx.add_bytes = size;
    Checked c = g.decide(*pol, op, path, ctx);
    if (pol->opts.dry_run) {
        return;
    }
    if (c.info && c.info->kind == Kind::dir) {
        throw c.fail(Code::is_a_directory, op);
    }
    if (!c.info && !opts.create) {
        throw c.fail(Code::not_found, op);
    }
    try {
        plat::Opened f = plat::open_file(c.loc, in_place_spec(c.info, true));
        if (f.info.kind == Kind::dir) {
            throw c.fail(Code::is_a_directory, op);
        }
        if (!f.created && f.info.nlink > 1) {
            throw c.fail(Code::hard_link, op);
        }
        plat::write_handle(f.h.get(), data, size);
    } catch (const SysError& e) {
        throw c.io(op, e);
    }
    GuardImpl::adjust_all(c.t.roots, {}, delta_of(size, 0));
}

} // namespace

void Guard::write(const std::filesystem::path& path, std::string_view data, const WriteOptions& options) {
    api([&] {
        write_impl(*impl_, path, reinterpret_cast<const std::uint8_t*>(data.data()), data.size(), options);
    });
}

void Guard::write(const std::filesystem::path& path, const std::vector<std::uint8_t>& data,
                  const WriteOptions& options) {
    api([&] { write_impl(*impl_, path, data.data(), data.size(), options); });
}

void Guard::append(const std::filesystem::path& path, std::string_view data, const AppendOptions& options) {
    api([&] {
        append_impl(*impl_, path, reinterpret_cast<const std::uint8_t*>(data.data()), data.size(), options);
    });
}

void Guard::append(const std::filesystem::path& path, const std::vector<std::uint8_t>& data,
                   const AppendOptions& options) {
    api([&] { append_impl(*impl_, path, data.data(), data.size(), options); });
}

void Guard::create_dir(const std::filesystem::path& path, const DirOptions& opts) {
    api([&] {
        PolicyPtr pol = impl_->policy();
        const Op op = OpKind::create_dir;
        Checked c = impl_->decide(*pol, op, path, Ctx{});
        if (pol->opts.dry_run) {
            return;
        }
        if (c.info) {
            if (c.info->kind == Kind::dir && opts.exist_ok) {
                return;
            }
            throw c.fail(Code::already_exists, op);
        }
        try {
            if (opts.parents) {
                make_parents(c.loc);
            }
            try {
                plat::mkdir(c.loc, 0777);
            } catch (const SysError& e) {
                if (e.code == Code::already_exists && opts.exist_ok) {
                    return;
                }
                throw;
            }
            if (opts.marker) {
                std::string content = pol->marker_content();
                plat::Opened f = plat::open_file(c.loc.child(native_literal(kMarkerName)),
                                                 write_spec(Create::create_new, false, 0666));
                plat::write_handle(f.h.get(), content.data(), content.size());
                GuardImpl::adjust_all(c.t.roots, {}, delta_of(content.size(), 0));
            }
        } catch (const SysError& e) {
            throw c.io(op, e);
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Copy and rename

void Guard::copy(const std::filesystem::path& source, const std::filesystem::path& destination,
                 const CopyOptions& opts) {
    api([&] {
        PolicyPtr pol = impl_->policy();
        const Op op = OpKind::copy;
        auto [a, b] = impl_->decide_pair(*pol, op, source, destination, Ctx{}, [&](const Checked& src) {
            Ctx d;
            d.overwrite = opts.overwrite;
            d.atomic = true;
            d.add_bytes = src.info ? src.info->size : 0;
            return d;
        });
        if (pol->opts.dry_run) {
            return;
        }
        if (!a.info) {
            throw pair_fail(op, a, b, Code::not_found);
        }
        if (a.info->kind == Kind::dir) {
            throw pair_fail(op, a, b, Code::is_a_directory);
        }
        std::uint64_t size = a.info->size;
        std::uint64_t old = 0;
        if (b.info) {
            if (b.info->kind == Kind::dir) {
                throw pair_fail(op, a, b, Code::is_a_directory);
            }
            if (!opts.overwrite) {
                throw pair_fail(op, a, b, Code::already_exists);
            }
            old = b.info->size;
        }
        std::optional<plat::Opened> opened;
        try {
            opened.emplace(open_regular(op, a));
        } catch (Fail& e) {
            e.target = b.t.r.n.fs();
            throw;
        }
        plat::Opened& src = *opened;
        try {
            if (b.t.root->is_file) {
                plat::Opened out = plat::open_file(b.loc, in_place_spec(b.info, false, private_new));
                if (!out.created && out.info.nlink > 1) {
                    throw pair_fail(op, a, b, Code::hard_link);
                }
                // A created file root starts private and gets the source's bits before the first
                // byte (spec 6.3).
                if (out.created) {
                    plat::chmod_handle(out.h.get(), src.info.mode);
                } else {
                    plat::truncate_handle(out.h.get());
                }
                copy_handle(src.h.get(), out.h.get());
            } else {
                plat::write_atomic(b.loc, handle_reader(src.h.get()), opts.overwrite, true,
                                   plat::Mode{true, src.info.mode});
            }
        } catch (const SysError& e) {
            throw pair_io(op, a, b, e);
        }
        GuardImpl::adjust_all(b.t.roots, {}, delta_of(size, old));
    });
}

void Guard::rename(const std::filesystem::path& source, const std::filesystem::path& destination,
                   const RenameOptions& opts) {
    api([&] {
        PolicyPtr pol = impl_->policy();
        const Op op = OpKind::rename;
        auto [a, b] = impl_->decide_pair(*pol, op, source, destination, Ctx{}, [&](const Checked& src) {
            std::vector<RootPtr> exempt = src.root_list();
            bool quota_elsewhere = false;
            try {
                Target t = impl_->resolve(*pol, op, destination);
                for (const auto& rk : t.roots) {
                    bool ex = std::any_of(exempt.begin(), exempt.end(),
                                          [&](const RootPtr& e) { return e.get() == rk.first.get(); });
                    quota_elsewhere = quota_elsewhere || (rk.first->quota && !ex);
                }
            } catch (const Fail&) {
            }
            Ctx d;
            d.overwrite = opts.overwrite;
            d.atomic = true;
            if (quota_elsewhere) {
                std::uint64_t add = 0;
                if (src.info && src.info->kind == Kind::dir) {
                    try {
                        add = scan_size_loc(src.loc);
                    } catch (const SysError& e) {
                        throw src.io(op, e);
                    }
                } else if (src.info) {
                    add = src.info->size;
                }
                d.add_bytes = add;
            }
            d.exempt = std::move(exempt);
            d.subtree = src.subtree;
            return d;
        });
        if (pol->opts.dry_run) {
            return;
        }
        if (!a.info) {
            throw pair_fail(op, a, b, Code::not_found);
        }
        Info src_info = *a.info;
        if (b.info) {
            if (b.info->kind == Kind::dir) {
                throw pair_fail(op, a, b, opts.overwrite ? Code::is_a_directory : Code::already_exists);
            }
            if (!opts.overwrite || src_info.kind == Kind::dir) {
                throw pair_fail(op, a, b, Code::already_exists);
            }
        }
        try {
            plat::rename(a.loc, b.loc, opts.overwrite);
        } catch (const SysError& e) {
            throw pair_io(op, a, b, e);
        }
        if (src_info.kind == Kind::file) {
            GuardImpl::adjust_all(a.t.roots, b.t.roots, delta_of(0, src_info.size));
            GuardImpl::adjust_all(b.t.roots, a.t.roots, delta_of(src_info.size, 0));
            if (b.info) {
                GuardImpl::adjust_all(b.t.roots, {}, delta_of(0, b.info->size));
            }
        } else if (src_info.kind == Kind::dir) {
            GuardImpl::forget_all(a.t.roots);
            GuardImpl::forget_all(b.t.roots);
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Deleting

void Guard::delete_file(const std::filesystem::path& path, const DeleteOptions& opts) {
    api([&] {
        PolicyPtr pol = impl_->policy();
        const Op op = OpKind::delete_file;
        bool trash = use_trash(*pol, opts.permanent);
        Ctx ctx;
        ctx.to_trash = trash;
        auto [c, dst] = finish(*impl_, *pol, op, [&] {
            Checked x = impl_->check_one(*pol, op, Role::only, path, ctx);
            std::optional<Checked> y;
            if (x.info && trash && x.info->kind != Kind::dir) {
                std::uint64_t size = x.info->kind == Kind::file ? x.info->size : 0;
                y.emplace(impl_->check_trash(*pol, op, x, x.name(), size, nullptr));
            }
            return std::make_pair(std::move(x), std::move(y));
        });
        if (pol->opts.dry_run) {
            return;
        }
        if (!c.info) {
            throw c.fail(Code::not_found, op);
        }
        if (c.info->kind == Kind::dir) {
            throw c.fail(Code::is_a_directory, op);
        }
        std::uint64_t size = c.info->size;
        if (dst) {
            move_to_trash(op, c, c.loc, *dst);
            GuardImpl::adjust_all(c.t.roots, dst->t.roots, delta_of(0, size));
            GuardImpl::adjust_all(dst->t.roots, c.t.roots, delta_of(size, 0));
        } else {
            try {
                plat::remove(c.loc, false);
            } catch (const SysError& e) {
                throw c.io(op, e);
            }
            GuardImpl::adjust_all(c.t.roots, {}, delta_of(0, size));
        }
    });
}

void Guard::delete_dir(const std::filesystem::path& path, const DeleteOptions& opts) {
    api([&] {
        PolicyPtr pol = impl_->policy();
        const Op op = OpKind::delete_dir;
        bool trash = use_trash(*pol, opts.permanent);
        Ctx ctx;
        ctx.to_trash = trash;
        auto [c, dst] = finish(*impl_, *pol, op, [&] {
            Checked x = impl_->check_one(*pol, op, Role::only, path, ctx);
            std::optional<Checked> y;
            if (x.info && trash && x.info->kind == Kind::dir) {
                std::uint64_t bytes = 0;
                try {
                    bytes = scan_size_loc(x.loc);
                } catch (const SysError& e) {
                    throw x.io(op, e);
                }
                y.emplace(impl_->check_trash(*pol, op, x, x.name(), bytes, nullptr));
            }
            return std::make_pair(std::move(x), std::move(y));
        });
        if (pol->opts.dry_run) {
            return;
        }
        if (!c.info) {
            throw c.fail(Code::not_found, op);
        }
        if (c.info->kind != Kind::dir) {
            throw c.fail(Code::not_a_directory, op);
        }
        std::string content = pol->marker_content();
        bool marker_only = false;
        try {
            {
                plat::Dir dir = plat::open_dir(c.loc);
                plat::Entries entries = dir.entries();
                if (entries.size() > 1) {
                    throw c.fail(Code::directory_not_empty, op);
                }
                if (entries.size() == 1) {
                    marker_only = entries[0].second.kind == Kind::file && valid_marker(dir, entries[0].first, content);
                    if (!marker_only) {
                        throw c.fail(Code::directory_not_empty, op);
                    }
                }
                if (!dst && marker_only) {
                    dir.remove(native_literal(kMarkerName), false);
                    GuardImpl::adjust_all(c.t.roots, {}, delta_of(0, content.size()));
                }
            }
            if (dst) {
                move_to_trash(op, c, c.loc, *dst);
                GuardImpl::forget_all(c.t.roots);
                GuardImpl::forget_all(dst->t.roots);
                return;
            }
            plat::remove(c.loc, true);
        } catch (const SysError& e) {
            throw c.io(op, e);
        }
    });
}

DeleteStats Guard::delete_tree(const std::filesystem::path& path, const TreeOptions& opts) {
    return api([&] {
        PolicyPtr pol = impl_->policy();
        const Policy& p = *pol;
        const Op op = OpKind::delete_tree;
        bool trash = use_trash(p, opts.permanent);
        Ctx ctx;
        ctx.contents_only = opts.contents_only;
        ctx.to_trash = trash;
        std::uint64_t max_files = opts.max_files.value_or(p.opts.max_delete_files);
        std::uint64_t max_bytes = opts.max_bytes.value_or(p.opts.max_delete_bytes);
        bool require_marker = opts.require_marker.value_or(p.opts.require_marker);
        std::string content = p.marker_content();
        using Dsts = std::vector<std::pair<NString, Checked>>;
        // Phase 1 belongs to the decision: a denied entry or an exceeded limit denies the call.
        auto [c, stats, dsts] = finish(*impl_, p, op, [&] {
            Checked x = impl_->check_one(p, op, Role::only, path, ctx);
            Dsts ds;
            DeleteStats st;
            if (!x.info) {
                if (!opts.missing_ok) {
                    throw x.fail(Code::not_found, op);
                }
            } else if (require_marker && x.info->kind != Kind::dir) {
                throw x.fail(Code::marker_missing, op).with_detail("only a directory can carry the ownership marker");
            } else if (x.info->kind != Kind::dir) {
                st.files = 1;
                st.bytes = x.info->kind == Kind::file ? x.info->size : 0;
                if (trash) {
                    ds.emplace_back(x.name(), impl_->check_trash(p, op, x, x.name(), st.bytes, nullptr));
                }
            } else {
                try {
                    plat::Dir dir = plat::open_dir(x.loc);
                    if (mount_point(x, *x.info, dir)) {
                        throw x.fail(Code::cross_device, op).with_detail("the tree is a mount point");
                    }
                    if (require_marker) {
                        bool has = false;
                        for (const auto& [n, i] : dir.entries()) {
                            has = has || (i.kind == Kind::file && valid_marker(dir, n, content));
                        }
                        if (!has) {
                            throw x.fail(Code::marker_missing, op);
                        }
                    }
                    Walk walk{p, x.t.roots, x.t.r.folded, x.t.r.n.fs(), max_files, max_bytes, content, DeleteStats{},
                              false};
                    walk.stats.dirs = opts.contents_only ? 0 : 1;
                    std::vector<Units> below;
                    walk.walk(dir, below);
                    st = walk.stats;
                    if (trash) {
                        if (opts.contents_only) {
                            for (const auto& [name, info] : dir.entries()) {
                                Loc child = x.loc.child(name);
                                std::uint64_t bytes = info.size;
                                Subtree subtree;
                                if (info.kind == Kind::dir) {
                                    bytes = scan_size_loc(child);
                                    subtree = std::make_shared<const std::vector<std::vector<Units>>>(
                                        collect_subtree(child));
                                }
                                ds.emplace_back(name, impl_->check_trash(p, op, x, name, bytes, subtree));
                            }
                        } else {
                            auto subtree = std::make_shared<const std::vector<std::vector<Units>>>(collect_subtree(x.loc));
                            ds.emplace_back(x.name(), impl_->check_trash(p, op, x, x.name(), st.bytes, subtree));
                        }
                    }
                } catch (const SysError& e) {
                    throw x.io(op, e);
                }
            }
            if (st.files > max_files || st.bytes > max_bytes) {
                throw limit_error(x.t.r.n.fs(), st, max_files, max_bytes);
            }
            return std::make_tuple(std::move(x), st, std::move(ds));
        });
        if (!c.info || p.opts.dry_run) {
            return stats;
        }
        const Info info = *c.info;
        if (trash) {
            for (const auto& [name, d] : dsts) {
                Loc src_loc = opts.contents_only && info.kind == Kind::dir ? c.loc.child(name) : c.loc;
                move_to_trash(op, c, src_loc, d);
                GuardImpl::forget_all(d.t.roots);
            }
            GuardImpl::forget_all(c.t.roots);
            return stats;
        }
        try {
            if (info.kind != Kind::dir) {
                plat::remove(c.loc, false);
            } else {
                {
                    plat::Dir dir = plat::open_dir(c.loc);
                    Walk walk{p, c.t.roots, c.t.r.folded, c.t.r.n.fs(), UINT64_MAX, UINT64_MAX, content, DeleteStats{},
                              true};
                    std::vector<Units> below;
                    walk.walk(dir, below);
                }
                if (!opts.contents_only) {
                    plat::remove(c.loc, true);
                }
            }
        } catch (const SysError& e) {
            throw c.io(op, e);
        }
        GuardImpl::adjust_all(c.t.roots, {}, delta_of(0, stats.bytes));
        return stats;
    });
}

// ---------------------------------------------------------------------------------------------
// Streams

File Guard::open(const std::filesystem::path& path, OpenMode mode) const {
    return api([&] {
        PolicyPtr pol = impl_->policy();
        const Op op(OpKind::open, mode);
        const bool writes = mode_writes(mode);
        Ctx ctx;
        if (writes) {
            ctx.add_bytes = 0;
        }
        Checked c = impl_->decide(*pol, op, path, ctx);
        if (pol->opts.dry_run && writes) {
            try {
                return File(plat::null_device(), c.t.r.n.fs());
            } catch (const SysError& e) {
                throw c.io(op, e);
            }
        }
        if (!c.info && (mode == OpenMode::read || mode == OpenMode::read_write)) {
            throw c.fail(Code::not_found, op);
        }
        if (c.info && mode == OpenMode::create_new) {
            throw c.fail(Code::already_exists, op);
        }
        if (c.info && c.info->kind == Kind::dir) {
            throw c.fail(Code::is_a_directory, op);
        }
        OpenSpec spec;
        switch (mode) {
        case OpenMode::read: spec = read_spec(); break;
        case OpenMode::write:
        case OpenMode::create_new: spec = in_place_spec(c.info, false); break;
        case OpenMode::append: spec = in_place_spec(c.info, true); break;
        case OpenMode::read_write:
            spec = in_place_spec(c.info, false);
            spec.read = true;
            break;
        }
        try {
            plat::Opened o = plat::open_file(c.loc, spec);
            if (o.info.kind == Kind::dir) {
                throw c.fail(Code::is_a_directory, op);
            }
            if (writes && !o.created && o.info.nlink > 1) {
                throw c.fail(Code::hard_link, op);
            }
            if (mode == OpenMode::write && !o.created) {
                plat::truncate_handle(o.h.get());
            }
            if (writes) {
                GuardImpl::forget_all(c.t.roots);
            }
            return File(o.h.release(), c.t.r.n.fs());
        } catch (const SysError& e) {
            throw c.io(op, e);
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Temp files

namespace {

void check_affix(Op op, std::string_view s) {
    if (s.empty()) {
        return;
    }
    if (s.find_first_of("/\\") != std::string_view::npos) {
        throw Fail(Code::invalid_path, op, u8path(s)).with_detail("a temp prefix or suffix must not contain a separator");
    }
    if (s == "..") {
        throw Fail(Code::parent_reference, op, u8path(s));
    }
    if (!valid_utf8(s)) {
        throw Fail(Code::invalid_path, op, u8path(s));
    }
    if (Code code = check_component_portable(s); code != Code::allowed) {
        throw Fail(code, op, u8path(s));
    }
}

NPath temp_base(GuardImpl& g) {
    if (auto t = g.temp_path()) {
        return *t;
    }
    // temp_file and temp_dir enable the temp root on first use (10.6).
    g.enable_temp_in(parse_trusted(plat::temp_dir()));
    if (auto t = g.temp_path()) {
        return *t;
    }
    throw Fail(Code::unsupported, OpKind::temp_dir, "<temp>");
}

} // namespace

std::filesystem::path Guard::temp_file(std::string_view prefix, std::string_view suffix) {
    return api([&] {
        const Op op = OpKind::temp_file;
        check_affix(op, prefix);
        check_affix(op, suffix);
        NPath base = temp_base(*impl_);
        PolicyPtr pol = impl_->policy();
        for (int i = 0; i < 16; ++i) {
            NPath p = base.child(from_utf8(std::string(prefix) + random_hex(12) + std::string(suffix)));
            Checked c = impl_->decide(*pol, op, p.fs(), Ctx{});
            try {
                plat::open_file(c.loc, write_spec(Create::create_new, false, 0600));
                return c.t.r.c.fs();
            } catch (const SysError& e) {
                if (e.code == Code::already_exists) {
                    continue;
                }
                throw c.io(op, e);
            }
        }
        throw Fail(Code::already_exists, op, base.fs());
    });
}

std::filesystem::path Guard::temp_dir(std::string_view prefix) {
    return api([&] {
        const Op op = OpKind::temp_dir;
        check_affix(op, prefix);
        NPath base = temp_base(*impl_);
        PolicyPtr pol = impl_->policy();
        for (int i = 0; i < 16; ++i) {
            NPath p = base.child(from_utf8(std::string(prefix) + random_hex(12)));
            Checked c = impl_->decide(*pol, op, p.fs(), Ctx{});
            try {
                plat::mkdir(c.loc, 0700);
                return c.t.r.c.fs();
            } catch (const SysError& e) {
                if (e.code == Code::already_exists) {
                    continue;
                }
                throw c.io(op, e);
            }
        }
        throw Fail(Code::already_exists, op, base.fs());
    });
}

} // namespace fsguard
