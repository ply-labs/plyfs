/**
 * @file fuse3_overlay_ll.cpp
 *
 * Tier 1 Low-Level FUSE3 (`fuse_lowlevel_ops`) 可写 Overlay 前端实现。
 */

#include "fuse3_overlay_ll.h"
#include "runtime/security/scanner_deflection.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <unistd.h>

namespace plyfs_fuse {

namespace {

void write_ready_atomic_ll(const std::string &path) {
    if (path.empty()) return;
    const std::string tmp = path + ".tmp";
    const int fd =
        ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return;
    static constexpr char kReady[] = "READY\n";
    const ssize_t ignored = ::write(fd, kReady, sizeof(kReady) - 1);
    (void)ignored;
    ::close(fd);
    if (::rename(tmp.c_str(), path.c_str()) != 0) {
        ::unlink(tmp.c_str());
    }
}

mode_t view_kind_to_mode_ll(plyfs::ViewEntryKind kind) {
    switch (kind) {
    case plyfs::ViewEntryKind::File:
        return S_IFREG | 0644;
    case plyfs::ViewEntryKind::Directory:
        return S_IFDIR | 0755;
    case plyfs::ViewEntryKind::Symlink:
        return S_IFLNK | 0777;
    case plyfs::ViewEntryKind::Other:
    default:
        return 0;
    }
}

FuseOverlayLowLevel *ll_from_req(fuse_req_t req) {
    return static_cast<FuseOverlayLowLevel *>(fuse_req_userdata(req));
}

void ll_init(void *userdata, struct fuse_conn_info *conn) {
    auto *ll = static_cast<FuseOverlayLowLevel *>(userdata);
    if (!ll) return;
    if (conn) {
#ifdef FUSE_CAP_ASYNC_READ
        if (conn->capable & FUSE_CAP_ASYNC_READ) {
            conn->want |= FUSE_CAP_ASYNC_READ;
        }
#endif
#ifdef FUSE_CAP_SPLICE_READ
        if (conn->capable & FUSE_CAP_SPLICE_READ) {
            conn->want |= FUSE_CAP_SPLICE_READ;
        }
#endif
#ifdef FUSE_CAP_SPLICE_WRITE
        if (conn->capable & FUSE_CAP_SPLICE_WRITE) {
            conn->want |= FUSE_CAP_SPLICE_WRITE;
        }
#endif
#ifdef FUSE_CAP_SPLICE_MOVE
        if (conn->capable & FUSE_CAP_SPLICE_MOVE) {
            conn->want |= FUSE_CAP_SPLICE_MOVE;
        }
#endif
#ifdef FUSE_CAP_EXPLICIT_INVAL_DATA
        if (ll->attr_timeout() > 0.0 && (conn->capable & FUSE_CAP_EXPLICIT_INVAL_DATA)) {
            conn->want |= FUSE_CAP_EXPLICIT_INVAL_DATA;
#ifdef FUSE_CAP_AUTO_INVAL_DATA
            conn->want &= ~FUSE_CAP_AUTO_INVAL_DATA;
#endif
        } else
#endif
#ifdef FUSE_CAP_AUTO_INVAL_DATA
        if (conn->capable & FUSE_CAP_AUTO_INVAL_DATA) {
            conn->want |= FUSE_CAP_AUTO_INVAL_DATA;
        }
#endif
#ifdef FUSE_CAP_PARALLEL_DIROPS
        if (conn->capable & FUSE_CAP_PARALLEL_DIROPS) {
            conn->want |= FUSE_CAP_PARALLEL_DIROPS;
        }
#endif
#ifdef FUSE_CAP_READDIRPLUS
        if (conn->capable & FUSE_CAP_READDIRPLUS) {
            conn->want |= FUSE_CAP_READDIRPLUS;
        }
#endif
#ifdef FUSE_CAP_READDIRPLUS_AUTO
        if (conn->capable & FUSE_CAP_READDIRPLUS_AUTO) {
            conn->want |= FUSE_CAP_READDIRPLUS_AUTO;
        }
#endif
#ifdef FUSE_CAP_CACHE_SYMLINKS
        if (conn->capable & FUSE_CAP_CACHE_SYMLINKS) {
            conn->want |= FUSE_CAP_CACHE_SYMLINKS;
        }
#endif
#ifdef FUSE_CAP_ATOMIC_O_TRUNC
        if (ll->no_open_support()) {
            // FUSE_CAP_ATOMIC_O_TRUNC relies on FUSE_OPEN to apply O_TRUNC;
            // combining it with FUSE_CAP_NO_OPEN_SUPPORT silently drops O_TRUNC!
            conn->want &= ~static_cast<unsigned>(FUSE_CAP_ATOMIC_O_TRUNC);
        } else if (conn->capable & FUSE_CAP_ATOMIC_O_TRUNC) {
            conn->want |= FUSE_CAP_ATOMIC_O_TRUNC;
        }
#endif
#ifdef FUSE_CAP_NO_OPEN_SUPPORT
        if (ll->no_open_support() && (conn->capable & FUSE_CAP_NO_OPEN_SUPPORT)) {
            conn->want |= FUSE_CAP_NO_OPEN_SUPPORT;
        }
#endif
#ifdef FUSE_CAP_WRITEBACK_CACHE
        if (ll->writeback_cache() && (conn->capable & FUSE_CAP_WRITEBACK_CACHE)) {
            conn->want |= FUSE_CAP_WRITEBACK_CACHE;
        }
#endif
        if (conn->max_background < 64) {
            conn->max_background = 64;
        }
        if (conn->congestion_threshold < 48) {
            conn->congestion_threshold = 48;
        }
    }
    ll->mark_ready_once();
}

void ll_destroy(void *userdata) {
    auto *ll = static_cast<FuseOverlayLowLevel *>(userdata);
    if (ll) {
        ll->flush_and_release_all_handles();
    }
}

void ll_lookup(fuse_req_t req, fuse_ino_t parent, const char *name) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !name) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto pnode = ll->find_inode(parent);
    if (!pnode) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string ppath;
    {
        std::shared_lock<std::shared_mutex> lk(pnode->mu);
        ppath = pnode->path;
    }
    if (ll->remote_scanner_deflection() &&
        plyfs::security::is_remote_junk_probe_name(name)) {
        struct fuse_entry_param e{};
        e.ino = 0;
        e.entry_timeout = (std::max)(ll->negative_timeout(), 60.0);
        fuse_reply_entry(req, &e);
        return;
    }

    const std::string child_path = FuseOverlayLowLevel::join_child_path(ppath, name);

    struct stat st{};
    const int r = ll->store()->stat_path(child_path.c_str(), &st);
    if (r != 0) {
        if (r == -ENOENT && ll->negative_timeout() > 0.0) {
            struct fuse_entry_param e{};
            e.ino = 0;
            e.entry_timeout = ll->negative_timeout();
            fuse_reply_entry(req, &e);
            return;
        }
        fuse_reply_err(req, -r);
        return;
    }

    auto cnode = ll->get_or_create_inode(child_path, st.st_mode, /*inc_lookup=*/true);
    st.st_ino = cnode->ino;

    struct fuse_entry_param e{};
    e.ino = cnode->ino;
    e.generation = 1;
    e.attr = st;
    e.attr_timeout = ll->attr_timeout();
    e.entry_timeout = ll->entry_timeout();
    fuse_reply_entry(req, &e);
}

void ll_forget(fuse_req_t req, fuse_ino_t ino, uint64_t nlookup) {
    auto *ll = ll_from_req(req);
    if (ll) {
        ll->forget_inode(ino, nlookup);
    }
    fuse_reply_none(req);
}

void ll_forget_multi(fuse_req_t req, size_t count, struct fuse_forget_data *forgets) {
    auto *ll = ll_from_req(req);
    if (ll && forgets) {
        for (size_t i = 0; i < count; ++i) {
            ll->forget_inode(forgets[i].ino, forgets[i].nlookup);
        }
    }
    fuse_reply_none(req);
}

void ll_getattr(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store()) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto node = ll->find_inode(ino);
    if (!node) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string path;
    {
        std::shared_lock<std::shared_mutex> lk(node->mu);
        path = node->path;
    }
    struct stat st{};
    const int r = ll->store()->stat_path(path.c_str(), &st);
    if (r != 0) {
        fuse_reply_err(req, -r);
        return;
    }
    st.st_ino = ino;
    fuse_reply_attr(req, &st, ll->attr_timeout());
}

void ll_setattr(fuse_req_t req,
                fuse_ino_t ino,
                struct stat *attr,
                int to_set,
                struct fuse_file_info *fi) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !attr) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto node = ll->find_inode(ino);
    if (!node) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string path;
    bool is_unlinked = false;
    {
        std::shared_lock<std::shared_mutex> lk(node->mu);
        path = node->path;
        is_unlinked = node->unlinked;
    }
    if (is_unlinked) {
        fuse_reply_err(req, ENOENT);
        return;
    }

    if (to_set & FUSE_SET_ATTR_SIZE) {
        if (fi && fi->fh != 0) {
            ll->store()->flush_handle(fi->fh);
        } else {
            ll->flush_inode_handle(node);
        }
        const int r = ll->store()->truncate_path(path.c_str(), attr->st_size);
        if (r != 0) {
            fuse_reply_err(req, -r);
            return;
        }
    }
    if (to_set & FUSE_SET_ATTR_MODE) {
        const int r = ll->store()->chmod_path(path.c_str(), attr->st_mode & 07777);
        if (r != 0) {
            fuse_reply_err(req, -r);
            return;
        }
    }
    if (to_set & (FUSE_SET_ATTR_ATIME | FUSE_SET_ATTR_MTIME |
                  FUSE_SET_ATTR_ATIME_NOW | FUSE_SET_ATTR_MTIME_NOW)) {
        struct timespec tv[2];
        if (to_set & FUSE_SET_ATTR_ATIME_NOW) {
            tv[0].tv_sec = 0;
            tv[0].tv_nsec = UTIME_NOW;
        } else if (to_set & FUSE_SET_ATTR_ATIME) {
            tv[0] = attr->st_atim;
        } else {
            tv[0].tv_sec = 0;
            tv[0].tv_nsec = UTIME_OMIT;
        }
        if (to_set & FUSE_SET_ATTR_MTIME_NOW) {
            tv[1].tv_sec = 0;
            tv[1].tv_nsec = UTIME_NOW;
        } else if (to_set & FUSE_SET_ATTR_MTIME) {
            tv[1] = attr->st_mtim;
        } else {
            tv[1].tv_sec = 0;
            tv[1].tv_nsec = UTIME_OMIT;
        }
        const int r = ll->store()->utimens_path(path.c_str(), tv);
        if (r != 0) {
            fuse_reply_err(req, -r);
            return;
        }
    }
    // FUSE_SET_ATTR_UID / FUSE_SET_ATTR_GID: no-op success (matches high-level op_chown).

    struct stat st{};
    const int r = ll->store()->stat_path(path.c_str(), &st);
    if (r != 0) {
        fuse_reply_err(req, -r);
        return;
    }
    st.st_ino = ino;
    ll->notify_mutation(path);
    fuse_reply_attr(req, &st, ll->attr_timeout());
}

void ll_readlink(fuse_req_t req, fuse_ino_t ino) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store()) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto node = ll->find_inode(ino);
    if (!node) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string path;
    {
        std::shared_lock<std::shared_mutex> lk(node->mu);
        path = node->path;
    }
    std::string target;
    const int r = ll->store()->read_symlink(path.c_str(), &target);
    if (r != 0) {
        fuse_reply_err(req, -r);
        return;
    }
    fuse_reply_readlink(req, target.c_str());
}

void ll_mkdir(fuse_req_t req, fuse_ino_t parent, const char *name, mode_t mode) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !name) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto pnode = ll->find_inode(parent);
    if (!pnode) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string ppath;
    {
        std::shared_lock<std::shared_mutex> lk(pnode->mu);
        ppath = pnode->path;
    }
    const std::string child_path = FuseOverlayLowLevel::join_child_path(ppath, name);
    const int r = ll->store()->mkdir_path(child_path.c_str(), mode);
    if (r != 0) {
        fuse_reply_err(req, -r);
        return;
    }
    struct stat st{};
    const int sr = ll->store()->stat_path(child_path.c_str(), &st);
    if (sr != 0) {
        fuse_reply_err(req, -sr);
        return;
    }
    auto cnode = ll->get_or_create_inode(child_path, st.st_mode, /*inc_lookup=*/true);
    st.st_ino = cnode->ino;
    ll->notify_mutation(child_path);

    struct fuse_entry_param e{};
    e.ino = cnode->ino;
    e.generation = 1;
    e.attr = st;
    e.attr_timeout = ll->attr_timeout();
    e.entry_timeout = ll->entry_timeout();
    fuse_reply_entry(req, &e);
}

void ll_unlink(fuse_req_t req, fuse_ino_t parent, const char *name) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !name) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto pnode = ll->find_inode(parent);
    if (!pnode) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string ppath;
    {
        std::shared_lock<std::shared_mutex> lk(pnode->mu);
        ppath = pnode->path;
    }
    const std::string child_path = FuseOverlayLowLevel::join_child_path(ppath, name);
    ll->unlink_inode_by_path(child_path);
    const int r = ll->store()->unlink_path(child_path.c_str());
    if (r == 0) ll->notify_mutation(child_path);
    fuse_reply_err(req, r == 0 ? 0 : -r);
}

void ll_rmdir(fuse_req_t req, fuse_ino_t parent, const char *name) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !name) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto pnode = ll->find_inode(parent);
    if (!pnode) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string ppath;
    {
        std::shared_lock<std::shared_mutex> lk(pnode->mu);
        ppath = pnode->path;
    }
    const std::string child_path = FuseOverlayLowLevel::join_child_path(ppath, name);
    const int r = ll->store()->rmdir_path(child_path.c_str());
    if (r == 0) {
        ll->unlink_inode_by_path(child_path);
        ll->notify_mutation(child_path);
    }
    fuse_reply_err(req, r == 0 ? 0 : -r);
}

void ll_symlink(fuse_req_t req, const char *link, fuse_ino_t parent, const char *name) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !link || !name) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto pnode = ll->find_inode(parent);
    if (!pnode) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string ppath;
    {
        std::shared_lock<std::shared_mutex> lk(pnode->mu);
        ppath = pnode->path;
    }
    const std::string child_path = FuseOverlayLowLevel::join_child_path(ppath, name);
    const int r = ll->store()->symlink_path(link, child_path.c_str());
    if (r != 0) {
        fuse_reply_err(req, -r);
        return;
    }
    struct stat st{};
    const int sr = ll->store()->stat_path(child_path.c_str(), &st);
    if (sr != 0) {
        fuse_reply_err(req, -sr);
        return;
    }
    auto cnode = ll->get_or_create_inode(child_path, st.st_mode, /*inc_lookup=*/true);
    st.st_ino = cnode->ino;

    struct fuse_entry_param e{};
    e.ino = cnode->ino;
    e.generation = 1;
    e.attr = st;
    e.attr_timeout = ll->attr_timeout();
    e.entry_timeout = ll->entry_timeout();
    fuse_reply_entry(req, &e);
}

void ll_rename(fuse_req_t req,
               fuse_ino_t parent,
               const char *name,
               fuse_ino_t newparent,
               const char *newname,
               unsigned int flags) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !name || !newname) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto pnode = ll->find_inode(parent);
    auto npnode = ll->find_inode(newparent);
    if (!pnode || !npnode) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string ppath, nppath;
    {
        std::shared_lock<std::shared_mutex> lk(pnode->mu);
        ppath = pnode->path;
    }
    {
        std::shared_lock<std::shared_mutex> lk(npnode->mu);
        nppath = npnode->path;
    }
    const std::string old_path = FuseOverlayLowLevel::join_child_path(ppath, name);
    const std::string new_path = FuseOverlayLowLevel::join_child_path(nppath, newname);

    const int r = ll->store()->rename_path(old_path.c_str(), new_path.c_str(), flags);
    if (r == 0) {
        ll->rename_inode_paths(old_path, new_path);
        ll->notify_mutation(old_path);
        ll->notify_mutation(new_path);
    }
    fuse_reply_err(req, r == 0 ? 0 : -r);
}

void ll_open_enosys(fuse_req_t req, fuse_ino_t, struct fuse_file_info *) {
    fuse_reply_err(req, ENOSYS);
}

void ll_open(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !fi) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto node = ll->find_inode(ino);
    if (!node) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string path;
    {
        std::shared_lock<std::shared_mutex> lk(node->mu);
        path = node->path;
    }
    int flags = fi->flags;
    if (ll->writeback_cache()) {
        // Under writeback cache, kernel may issue READ for RMW on O_WRONLY files and
        // translates O_APPEND into explicit offsets.
        if ((flags & O_ACCMODE) == O_WRONLY) {
            flags = (flags & ~O_ACCMODE) | O_RDWR;
        }
        flags &= ~O_APPEND;
    }
    uint64_t handle = 0;
    const int r = ll->store()->open_file(path.c_str(), flags, &handle);
    if (r != 0) {
        fuse_reply_err(req, -r);
        return;
    }
    fi->fh = handle;
    if (ll->attr_timeout() > 0.0) {
        fi->keep_cache = 1;
    }
    fuse_reply_open(req, fi);
}

void ll_create(fuse_req_t req,
               fuse_ino_t parent,
               const char *name,
               mode_t mode,
               struct fuse_file_info *fi) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !name || !fi) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto pnode = ll->find_inode(parent);
    if (!pnode) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string ppath;
    {
        std::shared_lock<std::shared_mutex> lk(pnode->mu);
        ppath = pnode->path;
    }
    const std::string child_path = FuseOverlayLowLevel::join_child_path(ppath, name);

    int flags = fi->flags;
    if (ll->writeback_cache() || ll->no_open_support()) {
        // Under writeback_cache or no_open_support, the handle may serve both
        // pread_inode and pwrite_inode at explicit offsets: always open O_RDWR
        // and strip O_APPEND (Linux pwrite() ignores offset when O_APPEND is set).
        if ((flags & O_ACCMODE) == O_WRONLY) {
            flags = (flags & ~O_ACCMODE) | O_RDWR;
        }
        flags &= ~O_APPEND;
    }
    uint64_t handle = 0;
    const int r = ll->store()->create_file(child_path.c_str(), mode, flags, &handle);
    if (r != 0) {
        fuse_reply_err(req, -r);
        return;
    }

    struct stat st{};
    const struct fuse_ctx *fctx = fuse_req_ctx(req);
    st.st_mode = S_IFREG | (mode & 07777);
    st.st_nlink = 1;
    st.st_uid = fctx ? fctx->uid : ::geteuid();
    st.st_gid = fctx ? fctx->gid : ::getegid();
    st.st_size = 0;
    st.st_blksize = 4096;
    struct timespec now_ts{};
    ::clock_gettime(CLOCK_REALTIME, &now_ts);
    st.st_atim = now_ts;
    st.st_mtim = now_ts;
    st.st_ctim = now_ts;

    auto cnode = ll->get_or_create_inode(child_path, st.st_mode, /*inc_lookup=*/true);
    st.st_ino = cnode->ino;

    if (ll->no_open_support()) {
        // When fc->no_open is active, Linux FUSE never sends FUSE_RELEASE even for
        // FUSE_CREATE files. Never leak raw handles in fi->fh: bind to cnode's
        // LRU-bounded cached_rw_handle so handles are recycled cleanly (<= 256 open).
        const bool need_pin_0444_posix =
            ll->writeback_cache() && !ll->store()->is_slab_upper() && ((mode & 0200) == 0);
        ll->attach_rw_handle(cnode, handle, need_pin_0444_posix);
        fi->fh = 0;
    } else {
        fi->fh = handle;
    }
    if (ll->attr_timeout() > 0.0) {
        fi->keep_cache = 1;
    }

    struct fuse_entry_param e{};
    e.ino = cnode->ino;
    e.generation = 1;
    e.attr = st;
    e.attr_timeout = ll->attr_timeout();
    e.entry_timeout = ll->entry_timeout();
    ll->notify_mutation(child_path);
    fuse_reply_create(req, &e, fi);
}

void ll_read(fuse_req_t req,
             fuse_ino_t ino,
             size_t size,
             off_t off,
             struct fuse_file_info *fi) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store()) {
        fuse_reply_err(req, EIO);
        return;
    }
    if (off < 0) {
        fuse_reply_err(req, EINVAL);
        return;
    }
    if (ll->remote_scanner_deflection()) {
        const struct fuse_ctx *ctx = fuse_req_ctx(req);
        if (ctx && ctx->pid > 0 &&
            plyfs::security::is_scanner_pid_linux(static_cast<int>(ctx->pid))) {
            fuse_reply_err(req, EACCES);
            return;
        }
    }
    const size_t capped = (std::min)(size, static_cast<size_t>(INT_MAX));
    char stack_buf[65536];
    std::vector<char> heap_buf;
    char *dst = stack_buf;
    if (capped > sizeof(stack_buf)) {
        heap_buf.resize(capped);
        dst = heap_buf.data();
    }

    ssize_t n = 0;
    if (fi && fi->fh != 0) {
        n = ll->store()->pread_handle(fi->fh, dst, capped, static_cast<uint64_t>(off));
    } else {
        auto node = ll->find_inode(ino);
        if (!node) {
            fuse_reply_err(req, ENOENT);
            return;
        }
        n = ll->pread_inode(node, dst, capped, static_cast<uint64_t>(off));
    }
    if (n < 0) {
        fuse_reply_err(req, static_cast<int>(-n));
        return;
    }
    fuse_reply_buf(req, dst, static_cast<size_t>(n));
}

void ll_write(fuse_req_t req,
              fuse_ino_t ino,
              const char *buf,
              size_t size,
              off_t off,
              struct fuse_file_info *fi) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store()) {
        fuse_reply_err(req, EIO);
        return;
    }
    if (off < 0) {
        fuse_reply_err(req, EINVAL);
        return;
    }
    const size_t capped = (std::min)(size, static_cast<size_t>(INT_MAX));
    ssize_t n = 0;
    if (fi && fi->fh != 0) {
        n = ll->store()->pwrite_handle(fi->fh, buf, capped, static_cast<uint64_t>(off));
    } else {
        auto node = ll->find_inode(ino);
        if (!node) {
            fuse_reply_err(req, ENOENT);
            return;
        }
        n = ll->pwrite_inode(node, buf, capped, static_cast<uint64_t>(off));
    }
    if (n < 0) {
        fuse_reply_err(req, static_cast<int>(-n));
        return;
    }
    if (auto wnode = ll->find_inode(ino)) {
        std::string wpath;
        { std::shared_lock<std::shared_mutex> lk(wnode->mu); wpath = wnode->path; }
        ll->notify_mutation(wpath);
    }
    fuse_reply_write(req, static_cast<size_t>(n));
}

void ll_flush(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store()) {
        fuse_reply_err(req, EIO);
        return;
    }
    if (fi && fi->fh != 0) {
        const int r = ll->store()->flush_handle(fi->fh, /*sync_disk=*/false);
        fuse_reply_err(req, r == 0 ? 0 : -r);
        return;
    }
    // Under FUSE_CAP_NO_OPEN_SUPPORT, close() sends FUSE_FLUSH with fi->fh == 0.
    // Flush any cached RW handle (commits SlabUpper pending writes to upper.slab
    // without forcing an unrequested disk fsync on POSIX upper).
    if (auto node = ll->find_inode(ino)) {
        const int r = ll->flush_inode_handle(node, /*sync_disk=*/false);
        fuse_reply_err(req, r == 0 ? 0 : -r);
        return;
    }
    fuse_reply_err(req, 0);
}

void ll_release(fuse_req_t req, fuse_ino_t, struct fuse_file_info *fi) {
    auto *ll = ll_from_req(req);
    if (ll && ll->store() && fi && fi->fh != 0) {
        const int r = ll->store()->release_handle(fi->fh);
        fi->fh = 0;
        fuse_reply_err(req, r == 0 ? 0 : -r);
        return;
    }
    fuse_reply_err(req, 0);
}

void ll_fsync(fuse_req_t req, fuse_ino_t ino, int, struct fuse_file_info *fi) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store()) {
        fuse_reply_err(req, EIO);
        return;
    }
    if (fi && fi->fh != 0) {
        const int r = ll->store()->flush_handle(fi->fh);
        fuse_reply_err(req, r == 0 ? 0 : -r);
        return;
    }
    auto node = ll->find_inode(ino);
    if (!node) {
        fuse_reply_err(req, 0);
        return;
    }
    const int r = ll->flush_inode_handle(node);
    fuse_reply_err(req, r == 0 ? 0 : -r);
}

struct LlDirHandle {
    std::string dir_path;
    std::vector<plyfs::ViewEntry> entries;
    bool loaded = false;
    std::mutex mu;
};

void ll_opendir(fuse_req_t req, fuse_ino_t ino, struct fuse_file_info *fi) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store() || !fi) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto node = ll->find_inode(ino);
    if (!node) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    auto *dh = new LlDirHandle();
    {
        std::shared_lock<std::shared_mutex> lk(node->mu);
        dh->dir_path = node->path;
    }
    fi->fh = reinterpret_cast<uint64_t>(dh);
    (void)ll;
    fuse_reply_open(req, fi);
}

void ll_releasedir(fuse_req_t req, fuse_ino_t, struct fuse_file_info *fi) {
    if (fi && fi->fh != 0) {
        delete reinterpret_cast<LlDirHandle *>(fi->fh);
        fi->fh = 0;
    }
    fuse_reply_err(req, 0);
}

void ll_readdir_common(fuse_req_t req,
                       fuse_ino_t ino,
                       size_t size,
                       off_t off,
                       struct fuse_file_info *fi,
                       bool plus) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store()) {
        fuse_reply_err(req, EIO);
        return;
    }
    std::string dir_path;
    std::vector<plyfs::ViewEntry> local_entries;
    const std::vector<plyfs::ViewEntry> *entries_ptr = nullptr;
    LlDirHandle *dh = (fi && fi->fh != 0) ? reinterpret_cast<LlDirHandle *>(fi->fh) : nullptr;
    std::unique_lock<std::mutex> dhlk;

    if (dh) {
        dhlk = std::unique_lock<std::mutex>(dh->mu);
        dir_path = dh->dir_path;
        if (!dh->loaded || off == 0) {
            dh->entries.clear();
            const int r = ll->store()->list_dir(dir_path.c_str(), &dh->entries);
            if (r != 0) {
                fuse_reply_err(req, -r);
                return;
            }
            dh->loaded = true;
        }
        entries_ptr = &dh->entries;
    } else {
        auto node = ll->find_inode(ino);
        if (!node) {
            fuse_reply_err(req, ENOENT);
            return;
        }
        {
            std::shared_lock<std::shared_mutex> lk(node->mu);
            dir_path = node->path;
        }
        const int r = ll->store()->list_dir(dir_path.c_str(), &local_entries);
        if (r != 0) {
            fuse_reply_err(req, -r);
            return;
        }
        entries_ptr = &local_entries;
    }
    const auto &entries = *entries_ptr;

    const size_t total_count = entries.size() + 2; // ".", "..", entries...
    if (off < 0 || static_cast<size_t>(off) >= total_count) {
        fuse_reply_buf(req, nullptr, 0);
        return;
    }

    std::vector<char> buf(size);
    size_t used = 0;

    for (size_t idx = static_cast<size_t>(off); idx < total_count; ++idx) {
        const off_t next_off = static_cast<off_t>(idx + 1);
        const size_t rem = size - used;
        if (idx == 0 || idx == 1) {
            const char *dot = (idx == 0) ? "." : "..";
            if (plus) {
                struct fuse_entry_param e{};
                e.ino = 0; // Per libfuse3 spec, "." and ".." must not increment nlookup.
                e.attr.st_mode = S_IFDIR | 0755;
                const size_t esz = fuse_add_direntry_plus(req, buf.data() + used, rem, dot, &e, next_off);
                if (esz > rem) break;
                used += esz;
            } else {
                struct stat st{};
                st.st_ino = ino;
                st.st_mode = S_IFDIR | 0755;
                const size_t esz = fuse_add_direntry(req, buf.data() + used, rem, dot, &st, next_off);
                if (esz > rem) break;
                used += esz;
            }
            continue;
        }

        const auto &ve = entries[idx - 2];
        const mode_t fallback_mode = view_kind_to_mode_ll(ve.kind);
        if (fallback_mode == 0) continue;

        if (!plus) {
            struct stat st{};
            st.st_ino = static_cast<ino_t>(idx + 2);
            st.st_mode = fallback_mode;
            st.st_size = static_cast<off_t>(ve.size);
            const size_t esz = fuse_add_direntry(req, buf.data() + used, rem, ve.name.c_str(), &st, next_off);
            if (esz > rem) break;
            used += esz;
        } else {
            const std::string child_path = FuseOverlayLowLevel::join_child_path(dir_path, ve.name.c_str());
            auto cnode = ll->get_or_create_inode(child_path, fallback_mode, /*inc_lookup=*/false);
            struct stat st{};
            mode_t known_mode = 0;
            {
                std::shared_lock<std::shared_mutex> nlk(cnode->mu);
                known_mode = cnode->mode;
            }
            if (known_mode != 0 && cnode->nlookup.load(std::memory_order_relaxed) > 0) {
                st.st_mode = known_mode;
                st.st_size = static_cast<off_t>(ve.size);
                st.st_nlink = S_ISDIR(known_mode) ? 2 : 1;
                st.st_uid = ::geteuid();
                st.st_gid = ::getegid();
                st.st_blksize = 4096;
            } else {
                if (ll->store()->stat_path(child_path.c_str(), &st) != 0) {
                    st.st_mode = fallback_mode;
                    st.st_size = static_cast<off_t>(ve.size);
                } else {
                    std::unique_lock<std::shared_mutex> nlk(cnode->mu);
                    cnode->mode = st.st_mode;
                }
            }
            st.st_ino = cnode->ino;

            struct fuse_entry_param e{};
            e.ino = cnode->ino;
            e.generation = 1;
            e.attr = st;
            e.attr_timeout = ll->attr_timeout();
            e.entry_timeout = ll->entry_timeout();

            const size_t esz = fuse_add_direntry_plus(req, buf.data() + used, rem, ve.name.c_str(), &e, next_off);
            if (esz > rem) break;
            // Only increment nlookup once the entry actually fits in the reply buffer.
            cnode->nlookup.fetch_add(1, std::memory_order_relaxed);
            used += esz;
        }
    }

    fuse_reply_buf(req, buf.data(), used);
}

void ll_readdir(fuse_req_t req, fuse_ino_t ino, size_t size, off_t off, struct fuse_file_info *fi) {
    ll_readdir_common(req, ino, size, off, fi, /*plus=*/false);
}

void ll_readdirplus(fuse_req_t req, fuse_ino_t ino, size_t size, off_t off, struct fuse_file_info *fi) {
    ll_readdir_common(req, ino, size, off, fi, /*plus=*/true);
}

void ll_statfs(fuse_req_t req, fuse_ino_t) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store()) {
        fuse_reply_err(req, EIO);
        return;
    }
    struct statvfs st{};
    const int r = ll->store()->stat_fs(&st);
    if (r != 0) {
        fuse_reply_err(req, -r);
        return;
    }
    fuse_reply_statfs(req, &st);
}

void ll_access(fuse_req_t req, fuse_ino_t ino, int mask) {
    auto *ll = ll_from_req(req);
    if (!ll || !ll->store()) {
        fuse_reply_err(req, EIO);
        return;
    }
    auto node = ll->find_inode(ino);
    if (!node) {
        fuse_reply_err(req, ENOENT);
        return;
    }
    std::string path;
    {
        std::shared_lock<std::shared_mutex> lk(node->mu);
        path = node->path;
    }
    const int r = ll->store()->access_path(path.c_str(), mask);
    fuse_reply_err(req, r == 0 ? 0 : -r);
}

} // namespace

double FuseOverlayLowLevel::resolve_cache_timeout(double explicit_sec) {
    double timeout = explicit_sec;
    if (timeout < 0.0) {
        if (const char *env = std::getenv("PLYFS_FUSE_CACHE_TIMEOUT")) {
            char *end = nullptr;
            const double parsed = std::strtod(env, &end);
            if (end && end != env && *end == '\0' && std::isfinite(parsed) && parsed >= 0.0) {
                timeout = parsed;
            }
        }
    }
    if (!std::isfinite(timeout) || timeout < 0.0) timeout = 0.0;
    if (timeout > 86400.0) timeout = 86400.0;
    return timeout;
}

std::string FuseOverlayLowLevel::join_child_path(const std::string &parent_path, const char *name) {
    if (!name || name[0] == '\0') return parent_path;
    if (parent_path.empty() || parent_path == "/") {
        std::string out;
        out.reserve(1 + std::strlen(name));
        out.push_back('/');
        out.append(name);
        return out;
    }
    std::string out;
    out.reserve(parent_path.size() + 1 + std::strlen(name));
    out.append(parent_path);
    out.push_back('/');
    out.append(name);
    return out;
}

FuseOverlayLowLevel::FuseOverlayLowLevel(const FuseOverlayLowLevelConfig &cfg)
    : store_(cfg.store),
      ready_file_path_(cfg.ready_file_path),
      writeback_cache_(cfg.writeback_cache),
      no_open_support_(cfg.no_open_support),
      remote_scanner_deflection_(cfg.remote_scanner_deflection),
      remote_read_timeout_ms_(plyfs::security::clamp_remote_read_timeout_ms(cfg.remote_read_timeout_ms)) {
    const double t = resolve_cache_timeout(cfg.kernel_cache_timeout_sec);
    entry_timeout_ = t;
    attr_timeout_ = t;
    negative_timeout_ = t;

    auto root = std::make_shared<InodeNode>();
    root->ino = FUSE_ROOT_ID;
    root->nlookup.store(1, std::memory_order_relaxed);
    root->path = "/";
    root->mode = S_IFDIR | 0755;
    by_ino_[FUSE_ROOT_ID] = root;
    by_path_["/"] = FUSE_ROOT_ID;
}

FuseOverlayLowLevel::~FuseOverlayLowLevel() {
    destroy();
}

void FuseOverlayLowLevel::mark_ready_once() {
    if (!ready_file_path_.empty() && !ready_written_.exchange(true)) {
        write_ready_atomic_ll(ready_file_path_);
    }
}

bool FuseOverlayLowLevel::mount(const std::string &mount_dir,
                                const char *prog_name,
                                bool allow_other,
                                bool debug,
                                std::string *err_out) {
    struct fuse_lowlevel_ops ops{};
    std::memset(&ops, 0, sizeof(ops));
    ops.init = ll_init;
    ops.destroy = ll_destroy;
    ops.lookup = ll_lookup;
    ops.forget = ll_forget;
    ops.forget_multi = ll_forget_multi;
    ops.getattr = ll_getattr;
    ops.setattr = ll_setattr;
    ops.readlink = ll_readlink;
    ops.mkdir = ll_mkdir;
    ops.unlink = ll_unlink;
    ops.rmdir = ll_rmdir;
    ops.symlink = ll_symlink;
    ops.rename = ll_rename;
    ops.flush = ll_flush;
    ops.release = ll_release;
    if (!no_open_support_) {
        ops.open = ll_open;
    } else {
        // libfuse3 requires ops.open != NULL (returning ENOSYS) to trigger kernel fc->no_open!
        // ops.release still runs for CREATE handles without disabling fc->no_open on read opens.
        ops.open = ll_open_enosys;
    }
    ops.read = ll_read;
    ops.write = ll_write;
    ops.fsync = ll_fsync;
    ops.opendir = ll_opendir;
    ops.readdir = ll_readdir;
    ops.readdirplus = ll_readdirplus;
    ops.releasedir = ll_releasedir;
    ops.statfs = ll_statfs;
    ops.access = ll_access;
    ops.create = ll_create;

    struct fuse_args fargs = FUSE_ARGS_INIT(0, nullptr);
    fuse_opt_add_arg(&fargs, prog_name ? prog_name : "plyfs-fuse-overlay");
    std::string opts = "rw,default_permissions,fsname=plyfs-fuse-overlay";
    if (allow_other) opts += ",allow_other";
    fuse_opt_add_arg(&fargs, "-o");
    fuse_opt_add_arg(&fargs, opts.c_str());
    if (debug) fuse_opt_add_arg(&fargs, "-d");

    se_ = fuse_session_new(&fargs, &ops, sizeof(ops), this);
    fuse_opt_free_args(&fargs);
    if (!se_) {
        if (err_out) *err_out = "fuse_session_new failed for " + mount_dir;
        return false;
    }
    if (fuse_session_mount(se_, mount_dir.c_str()) != 0) {
        if (err_out) *err_out = "fuse_session_mount failed for " + mount_dir;
        fuse_session_destroy(se_);
        se_ = nullptr;
        return false;
    }
    mounted_ = true;
    return true;
}

int FuseOverlayLowLevel::run_loop(bool single_thread, int max_threads) {
    if (!se_) return -1;
    if (single_thread || max_threads == 1) {
        return fuse_session_loop(se_);
    }
    (void)max_threads;
    return fuse_session_loop_mt(se_, 0);
}

void FuseOverlayLowLevel::exit_and_unmount() {
    if (se_) {
        fuse_session_exit(se_);
        if (mounted_) {
            fuse_session_unmount(se_);
            mounted_ = false;
        }
    }
}

void FuseOverlayLowLevel::destroy() {
    exit_and_unmount();
    if (se_) {
        fuse_session_destroy(se_);
        se_ = nullptr;
    }
    flush_and_release_all_handles();
}

std::shared_ptr<FuseOverlayLowLevel::InodeNode> FuseOverlayLowLevel::find_inode(fuse_ino_t ino) const {
    std::shared_lock<std::shared_mutex> lk(table_mu_);
    auto it = by_ino_.find(ino);
    return (it != by_ino_.end()) ? it->second : nullptr;
}

std::shared_ptr<FuseOverlayLowLevel::InodeNode> FuseOverlayLowLevel::get_or_create_inode(
    const std::string &full_path,
    mode_t mode,
    bool inc_lookup) {
    {
        std::shared_lock<std::shared_mutex> lk(table_mu_);
        auto pit = by_path_.find(full_path);
        if (pit != by_path_.end()) {
            auto iit = by_ino_.find(pit->second);
            if (iit != by_ino_.end()) {
                if (inc_lookup) {
                    iit->second->nlookup.fetch_add(1, std::memory_order_relaxed);
                }
                return iit->second;
            }
        }
    }
    std::unique_lock<std::shared_mutex> lk(table_mu_);
    auto pit = by_path_.find(full_path);
    if (pit != by_path_.end()) {
        auto iit = by_ino_.find(pit->second);
        if (iit != by_ino_.end()) {
            if (inc_lookup) {
                iit->second->nlookup.fetch_add(1, std::memory_order_relaxed);
            }
            return iit->second;
        }
    }
    auto node = std::make_shared<InodeNode>();
    node->ino = next_ino_.fetch_add(1, std::memory_order_relaxed);
    node->nlookup.store(inc_lookup ? 1u : 0u, std::memory_order_relaxed);
    node->path = full_path;
    node->mode = mode;
    by_ino_[node->ino] = node;
    by_path_[full_path] = node->ino;
    return node;
}

void FuseOverlayLowLevel::forget_inode(fuse_ino_t ino, uint64_t nlookup) {
    if (ino == FUSE_ROOT_ID) return;
    std::shared_ptr<InodeNode> doomed;
    {
        std::unique_lock<std::shared_mutex> lk(table_mu_);
        auto it = by_ino_.find(ino);
        if (it == by_ino_.end()) return;
        auto &node = it->second;
        uint64_t cur = node->nlookup.load(std::memory_order_relaxed);
        while (true) {
            const uint64_t next = (cur > nlookup) ? (cur - nlookup) : 0u;
            if (node->nlookup.compare_exchange_weak(cur, next, std::memory_order_acq_rel)) {
                cur = next;
                break;
            }
        }
        if (cur == 0) {
            doomed = node;
            by_ino_.erase(it);
            std::shared_lock<std::shared_mutex> nlk(doomed->mu);
            auto pit = by_path_.find(doomed->path);
            if (pit != by_path_.end() && pit->second == ino) {
                by_path_.erase(pit);
            }
        }
    }
    if (doomed) {
        release_inode_handles(doomed);
    }
}

void FuseOverlayLowLevel::unlink_inode_by_path(const std::string &full_path) {
    std::shared_ptr<InodeNode> node;
    {
        std::unique_lock<std::shared_mutex> lk(table_mu_);
        auto pit = by_path_.find(full_path);
        if (pit == by_path_.end()) return;
        const fuse_ino_t ino = pit->second;
        by_path_.erase(pit);
        auto iit = by_ino_.find(ino);
        if (iit != by_ino_.end()) {
            node = iit->second;
        }
    }
    if (node) {
        remove_cached_handle_lru(node->ino);
        std::unique_lock<std::shared_mutex> nlk(node->mu);
        node->unlinked = true;
        node->pinned_rw = false;
        if (store_) {
            if (node->cached_ro_handle != 0) {
                store_->release_handle(node->cached_ro_handle);
                node->cached_ro_handle = 0;
            }
            if (node->cached_rw_handle != 0) {
                store_->release_handle(node->cached_rw_handle);
                node->cached_rw_handle = 0;
            }
        }
    }
}

void FuseOverlayLowLevel::rename_inode_paths(const std::string &old_path, const std::string &new_path) {
    if (old_path == new_path) return;
    std::shared_ptr<InodeNode> overwritten;
    {
        std::unique_lock<std::shared_mutex> lk(table_mu_);
        // If new_path already existed, unlink it from by_path_.
        auto npit = by_path_.find(new_path);
        if (npit != by_path_.end()) {
            auto iit = by_ino_.find(npit->second);
            if (iit != by_ino_.end()) {
                overwritten = iit->second;
            }
            by_path_.erase(npit);
        }

        auto opit = by_path_.find(old_path);
        bool is_dir = false;
        if (opit != by_path_.end()) {
            const fuse_ino_t oino = opit->second;
            auto iit = by_ino_.find(oino);
            if (iit != by_ino_.end()) {
                std::unique_lock<std::shared_mutex> nlk(iit->second->mu);
                is_dir = S_ISDIR(iit->second->mode);
                iit->second->path = new_path;
                // Keep cached_rw_handle open across rename so deferred writeback on 0444 files succeeds!
            }
            by_path_.erase(opit);
            by_path_[new_path] = oino;
        }
        if (is_dir) {
            const std::string old_prefix = old_path + "/";
            std::vector<std::pair<std::string, fuse_ino_t>> to_move;
            for (const auto &kv : by_path_) {
                if (kv.first.size() > old_prefix.size() &&
                    kv.first.compare(0, old_prefix.size(), old_prefix) == 0) {
                    to_move.emplace_back(kv.first, kv.second);
                }
            }
            for (const auto &item : to_move) {
                by_path_.erase(item.first);
                std::string updated = new_path + item.first.substr(old_path.size());
                by_path_[updated] = item.second;
                auto iit = by_ino_.find(item.second);
                if (iit != by_ino_.end()) {
                    std::unique_lock<std::shared_mutex> nlk(iit->second->mu);
                    iit->second->path = std::move(updated);
                }
            }
        }
    }
    if (overwritten) {
        std::unique_lock<std::shared_mutex> nlk(overwritten->mu);
        overwritten->unlinked = true;
        if (store_) {
            if (overwritten->cached_ro_handle != 0) {
                store_->release_handle(overwritten->cached_ro_handle);
                overwritten->cached_ro_handle = 0;
            }
            if (overwritten->cached_rw_handle != 0) {
                store_->release_handle(overwritten->cached_rw_handle);
                overwritten->cached_rw_handle = 0;
            }
        }
    }
}

ssize_t FuseOverlayLowLevel::pread_inode(const std::shared_ptr<InodeNode> &node,
                                         void *buf,
                                         size_t size,
                                         uint64_t offset) {
    if (!node || !store_) return -EIO;
    const uint64_t cur_gen = store_->lower_generation();
    {
        std::shared_lock<std::shared_mutex> lk(node->mu);
        if (node->cached_rw_handle != 0) {
            return store_->pread_handle(node->cached_rw_handle, buf, size, offset);
        }
        if (node->cached_ro_handle != 0 && node->cached_ro_lower_gen == cur_gen) {
            return store_->pread_handle(node->cached_ro_handle, buf, size, offset);
        }
    }
    // Cold path (or dynamic lower HEAD changed): lazily (re)open read-only handle.
    {
        std::unique_lock<std::shared_mutex> lk(node->mu);
        if (node->cached_rw_handle == 0) {
            if (node->cached_ro_handle != 0 && node->cached_ro_lower_gen != cur_gen) {
                store_->release_handle(node->cached_ro_handle);
                node->cached_ro_handle = 0;
            }
            if (node->cached_ro_handle == 0) {
                uint64_t h = 0;
                const int r = store_->open_file(node->path.c_str(), O_RDONLY, &h);
                if (r != 0) return r;
                node->cached_ro_handle = h;
                node->cached_ro_lower_gen = store_->lower_generation();
            }
        }
    }
    touch_cached_handle_lru(node->ino);
    std::shared_lock<std::shared_mutex> lk(node->mu);
    const uint64_t h = (node->cached_rw_handle != 0) ? node->cached_rw_handle : node->cached_ro_handle;
    if (h == 0) return -EBADF;
    return store_->pread_handle(h, buf, size, offset);
}

ssize_t FuseOverlayLowLevel::pwrite_inode(const std::shared_ptr<InodeNode> &node,
                                          const void *buf,
                                          size_t size,
                                          uint64_t offset) {
    if (!node || !store_) return -EIO;
    bool opened_new = false;
    ssize_t n = 0;
    {
        std::unique_lock<std::shared_mutex> lk(node->mu);
        if (node->cached_rw_handle == 0) {
            if (node->cached_ro_handle != 0) {
                store_->release_handle(node->cached_ro_handle);
                node->cached_ro_handle = 0;
            }
            uint64_t h = 0;
            const int r = store_->open_file(node->path.c_str(), O_RDWR, &h);
            if (r != 0) return r;
            node->cached_rw_handle = h;
            opened_new = true;
        }
        n = store_->pwrite_handle(node->cached_rw_handle, buf, size, offset);
    }
    if (opened_new) {
        touch_cached_handle_lru(node->ino);
    }
    return n;
}

void FuseOverlayLowLevel::attach_rw_handle(const std::shared_ptr<InodeNode> &node,
                                           uint64_t handle,
                                           bool pinned) {
    if (!node) return;
    {
        std::unique_lock<std::shared_mutex> lk(node->mu);
        if (store_) {
            if (node->cached_ro_handle != 0) {
                store_->release_handle(node->cached_ro_handle);
                node->cached_ro_handle = 0;
            }
            if (node->cached_rw_handle != 0 && node->cached_rw_handle != handle) {
                store_->release_handle(node->cached_rw_handle);
            }
        }
        node->cached_rw_handle = handle;
        node->pinned_rw = pinned;
    }
    if (!pinned) {
        touch_cached_handle_lru(node->ino);
    }
}

int FuseOverlayLowLevel::flush_inode_handle(const std::shared_ptr<InodeNode> &node,
                                            bool sync_disk) {
    if (!node || !store_) return 0;
    std::shared_lock<std::shared_mutex> lk(node->mu);
    if (node->cached_rw_handle != 0) {
        return store_->flush_handle(node->cached_rw_handle, sync_disk);
    }
    return 0;
}

void FuseOverlayLowLevel::touch_cached_handle_lru(fuse_ino_t ino) {
    std::vector<fuse_ino_t> victims;
    {
        std::lock_guard<std::mutex> lk(handle_lru_mu_);
        auto it = handle_lru_pos_.find(ino);
        if (it != handle_lru_pos_.end()) {
            handle_lru_.splice(handle_lru_.begin(), handle_lru_, it->second);
        } else {
            handle_lru_.push_front(ino);
            handle_lru_pos_[ino] = handle_lru_.begin();
        }
        while (handle_lru_.size() > kMaxCachedInodeHandles) {
            const fuse_ino_t v = handle_lru_.back();
            handle_lru_.pop_back();
            handle_lru_pos_.erase(v);
            if (v != ino) {
                victims.push_back(v);
            }
        }
    }
    for (fuse_ino_t v : victims) {
        auto vnode = find_inode(v);
        if (!vnode || !store_) continue;
        std::unique_lock<std::shared_mutex> nlk(vnode->mu);
        if (vnode->cached_ro_handle != 0) {
            store_->release_handle(vnode->cached_ro_handle);
            vnode->cached_ro_handle = 0;
        }
        if (vnode->cached_rw_handle != 0 && !vnode->pinned_rw) {
            // Do NOT call flush_handle() (fsync) on LRU eviction — release_handle()
            // closes the fd cleanly without forcing an unrequested disk fsync per file.
            store_->release_handle(vnode->cached_rw_handle);
            vnode->cached_rw_handle = 0;
        }
    }
}

void FuseOverlayLowLevel::remove_cached_handle_lru(fuse_ino_t ino) {
    std::lock_guard<std::mutex> lk(handle_lru_mu_);
    auto it = handle_lru_pos_.find(ino);
    if (it != handle_lru_pos_.end()) {
        handle_lru_.erase(it->second);
        handle_lru_pos_.erase(it);
    }
}

void FuseOverlayLowLevel::release_inode_handles(const std::shared_ptr<InodeNode> &node) {
    if (!node || !store_) return;
    remove_cached_handle_lru(node->ino);
    std::unique_lock<std::shared_mutex> lk(node->mu);
    if (node->cached_ro_handle != 0) {
        store_->release_handle(node->cached_ro_handle);
        node->cached_ro_handle = 0;
    }
    if (node->cached_rw_handle != 0) {
        store_->flush_handle(node->cached_rw_handle);
        store_->release_handle(node->cached_rw_handle);
        node->cached_rw_handle = 0;
    }
    node->pinned_rw = false;
}

void FuseOverlayLowLevel::flush_and_release_all_handles() {
    std::vector<std::shared_ptr<InodeNode>> nodes;
    {
        std::shared_lock<std::shared_mutex> lk(table_mu_);
        nodes.reserve(by_ino_.size());
        for (const auto &kv : by_ino_) {
            nodes.push_back(kv.second);
        }
    }
    for (const auto &n : nodes) {
        release_inode_handles(n);
    }
}

void FuseOverlayLowLevel::invalidate_paths(const std::vector<std::string> &paths) {
    if (!se_ || !mounted_) return;
    for (const auto &raw : paths) {
        if (raw.empty()) continue;
        std::string p = (raw[0] == '/') ? raw : ("/" + raw);
        while (p.size() > 1 && p.back() == '/') p.pop_back();
        if (p == "/") {
            fuse_lowlevel_notify_inval_inode(se_, FUSE_ROOT_ID, 0, 0);
            continue;
        }
        const std::size_t slash = p.rfind('/');
        const std::string parent_path = (slash == 0) ? "/" : p.substr(0, slash);
        const std::string child_name = p.substr(slash + 1);
        fuse_ino_t parent_ino = 0;
        fuse_ino_t child_ino = 0;
        {
            std::shared_lock<std::shared_mutex> lk(table_mu_);
            auto pit = by_path_.find(parent_path);
            if (pit != by_path_.end()) parent_ino = pit->second;
            auto cit = by_path_.find(p);
            if (cit != by_path_.end()) child_ino = cit->second;
        }
        if (child_ino != 0) {
            fuse_lowlevel_notify_inval_inode(se_, child_ino, 0, 0);
        }
        if (parent_ino != 0 && !child_name.empty()) {
            fuse_lowlevel_notify_inval_entry(se_, parent_ino, child_name.c_str(), child_name.size());
        }
    }
}

} // namespace plyfs_fuse
