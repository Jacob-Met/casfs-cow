#define _GNU_SOURCE
#include "fuse_lowlevel.h"
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>

struct attributes {
    uint64_t ino, nlink, size, blocks;
    int64_t atime_ns, mtime_ns, ctime_ns;
    uint32_t mode;
};

/* Normalize kernel flags here. Rust receives no libc/FUSE layouts. */
struct attribute_changes {
    uint64_t size;
    int64_t atime_ns, mtime_ns;
    uint32_t mode, clear_mode;
    uint8_t set_size, set_mode, set_atime, set_mtime;
};
extern int casfs_lookup(void *,uint64_t,const char *,struct attributes *);
extern int casfs_iattr(void *,uint64_t,struct attributes *);
extern int casfs_forget(void *,uint64_t,uint64_t);
extern int casfs_make_path(void *,uint64_t,const char *,char *,size_t);
extern int casfs_iopen(void *,uint64_t,int,uint64_t *);
extern int casfs_create(void *,const char *,uint32_t,int,uint64_t *);
extern int casfs_close(void *,uint64_t);
extern int casfs_read_span(void *,uint64_t,uint64_t,size_t,uint64_t *,size_t *);
extern int casfs_write(void *,uint64_t,uint64_t,const char *,size_t,int);
extern int casfs_fallocate(void *,uint64_t,int,int64_t,int64_t);
extern int casfs_seek_extent(void *,uint64_t,int64_t,int,int64_t *);
extern int casfs_copy_file_range(void *,uint64_t,uint64_t,int64_t,uint64_t,uint64_t,int64_t,size_t,int);
extern int casfs_sync(void *,uint64_t,int);
extern int casfs_getxattr(void *,uint64_t,const char *,void *,size_t);
extern int casfs_listxattr(void *,uint64_t,void *,size_t);
extern int casfs_setxattr(void *,uint64_t,const char *,const void *,size_t,int);
extern int casfs_removexattr(void *,uint64_t,const char *);
extern int casfs_readlink(void *,uint64_t,char *,size_t);
extern int casfs_mkdir(void *,const char *,uint32_t);
extern int casfs_symlink(void *,const char *,const char *);
extern int casfs_link(void *,const char *,const char *);
extern int casfs_rename(void *,const char *,const char *,uint32_t);
extern int casfs_unlink(void *,const char *);
extern int casfs_rmdir(void *,const char *);
extern int casfs_setattr(void *,uint64_t,const struct attribute_changes *);
extern int casfs_opendir(void *,uint64_t,uint64_t *);
extern int casfs_readdirplus(void *,void *,uint64_t,uint64_t,uint64_t,size_t);
extern int casfs_wants_plus(void *);
extern int casfs_readdir(void *,uint64_t,uint64_t,void *);
extern int casfs_closedir(void *,uint64_t);
extern int casfs_is_readonly(void *);

/* All declarations come from upstream. Load the versioned runtime without a
 * distribution-specific unversioned libfuse3.so build-time symlink. */
#define FUSE_APIS(X) X(req_userdata) X(reply_err) X(reply_none) X(reply_entry) X(reply_attr) \
    X(reply_xattr) X(reply_readlink) X(reply_open) X(reply_create) X(reply_data) X(reply_write) X(reply_buf) \
    X(add_direntry) X(add_direntry_plus) X(session_new) X(set_signal_handlers) X(session_mount) X(session_loop) \
    X(session_unmount) X(remove_signal_handlers) X(session_destroy) X(opt_free_args)
#define DECL(name) static __typeof__(fuse_##name) *api_##name;
FUSE_APIS(DECL)
static pthread_once_t load_once=PTHREAD_ONCE_INIT;
static int loaded;
static __typeof__(fuse_reply_lseek) *api_reply_lseek;
static void load_lib(void) {
    void *lib=dlopen("libfuse3.so.3",RTLD_NOW|RTLD_LOCAL);
    if (!lib) return;
#define LOAD(name) if (!(api_##name=dlsym(lib,"fuse_" #name))) return;
    FUSE_APIS(LOAD)
    /* Available since libfuse 3.8. Keep older runtimes mountable. */
    api_reply_lseek=dlsym(lib,"fuse_reply_lseek");
    loaded=1;
}
static void *state(fuse_req_t req) { return api_req_userdata(req); }
static void status(fuse_req_t req,int rc) { api_reply_err(req,rc<0 ? -rc : 0); }
/* Reject supported mutations before path and setattr normalization. */
static int writable(fuse_req_t req) {
    int rc=casfs_is_readonly(state(req));
    if (rc) { status(req,rc>0 ? -EROFS : rc); return 0; }
    return 1;
}
/* Linux timespec uses floor seconds and nonnegative fractional nanoseconds,
 * including for dates before the Unix epoch. */
static struct timespec split_time(int64_t ns) {
    const int64_t billion = 1000000000;
    struct timespec ts = { .tv_sec = ns / billion, .tv_nsec = ns % billion };
    if (ts.tv_nsec < 0) {
        ts.tv_sec -= 1;
        ts.tv_nsec += billion;
    }
    return ts;
}

static int join_time(struct timespec ts, int64_t *ns) {
    if (ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000) return -EINVAL;
    __int128 value = (__int128)ts.tv_sec * 1000000000 + ts.tv_nsec;
    if (value < INT64_MIN || value > INT64_MAX) return -EOVERFLOW;
    *ns = (int64_t)value;
    return 0;
}

static void convert(const struct attributes *a,struct stat *st) {
    memset(st,0,sizeof(*st));
    st->st_ino=a->ino; st->st_nlink=a->nlink; st->st_size=a->size; st->st_blocks=a->blocks;
    st->st_mode=a->mode; st->st_uid=getuid(); st->st_gid=getgid(); st->st_blksize=4096;
    st->st_atim=split_time(a->atime_ns);
    st->st_mtim=split_time(a->mtime_ns);
    st->st_ctim=split_time(a->ctime_ns);
}
static void entry(fuse_req_t req,fuse_ino_t parent,const char *name,struct fuse_file_info *file) {
    void *ctx=state(req);
    struct attributes a;
    int rc=casfs_lookup(ctx,parent,name,&a); /* acquires one kernel lookup */
    if (rc) {
        if (file) casfs_close(ctx,file->fh);
        status(req,rc); return;
    }
    struct fuse_entry_param e={0};
    e.ino=a.ino; e.generation=1; /* IDs never reused during this mount */
    convert(&a,&e.attr);
    rc=file ? api_reply_create(req,&e,file) : api_reply_entry(req,&e);
    if (rc) {
        casfs_forget(ctx,a.ino,1);
        if (file) casfs_close(ctx,file->fh);
    }
}
static void lookup(fuse_req_t req,fuse_ino_t parent,const char *name) { entry(req,parent,name,NULL); }
static void forget(fuse_req_t req,fuse_ino_t ino,uint64_t n) {
    casfs_forget(state(req),ino,n); api_reply_none(req);
}
static void forget_multi(fuse_req_t req,size_t count,struct fuse_forget_data *items) {
    void *ctx=state(req);
    for (size_t i=0;i<count;++i) casfs_forget(ctx,items[i].ino,items[i].nlookup);
    api_reply_none(req);
}
static void getattr_(fuse_req_t req,fuse_ino_t ino,struct fuse_file_info *file) {
    (void)file; struct attributes a;
    int rc=casfs_iattr(state(req),ino,&a);
    if (rc) { status(req,rc); return; }
    struct stat st; convert(&a,&st); api_reply_attr(req,&st,0);
}
static void setattr_(fuse_req_t req,fuse_ino_t ino,struct stat *st,int mask,struct fuse_file_info *file) {
    if (!writable(req)) return;
    void *ctx=state(req);
    if ((mask&FUSE_SET_ATTR_UID && st->st_uid!=getuid()) ||
        (mask&FUSE_SET_ATTR_GID && st->st_gid!=getgid())) { status(req,-EOPNOTSUPP); return; }
    struct attribute_changes changes = {0};
    changes.set_size = !!(mask & FUSE_SET_ATTR_SIZE);
    changes.set_mode = !!(mask & FUSE_SET_ATTR_MODE);
    changes.set_atime = !!(mask & (FUSE_SET_ATTR_ATIME | FUSE_SET_ATTR_ATIME_NOW));
    changes.set_mtime = !!(mask & (FUSE_SET_ATTR_MTIME | FUSE_SET_ATTR_MTIME_NOW));
    if (changes.set_size && st->st_size < 0) { status(req,-EINVAL); return; }
    changes.size = changes.set_size ? (uint64_t)st->st_size : 0;
    changes.mode = changes.set_mode ? st->st_mode : 0;
    if (mask & FUSE_SET_ATTR_KILL_SUID) changes.clear_mode |= S_ISUID;
    if (mask & FUSE_SET_ATTR_KILL_SGID) changes.clear_mode |= S_ISGID;
    struct timespec now = {0};
    if ((mask & (FUSE_SET_ATTR_ATIME_NOW | FUSE_SET_ATTR_MTIME_NOW)) &&
        clock_gettime(CLOCK_REALTIME, &now) < 0) { status(req,-errno); return; }
    int rc=0;
    if (changes.set_atime)
        rc=join_time((mask & FUSE_SET_ATTR_ATIME_NOW) ? now : st->st_atim, &changes.atime_ns);
    if (!rc && changes.set_mtime)
        rc=join_time((mask & FUSE_SET_ATTR_MTIME_NOW) ? now : st->st_mtim, &changes.mtime_ns);
    if (!rc) rc=casfs_setattr(ctx,ino,&changes);
    if (rc) status(req,rc); else getattr_(req,ino,file);
}
static void read_xattr(fuse_req_t req,fuse_ino_t ino,const char *name,size_t size) {
    /* Linux names lists and values are at most 64 KiB. Empty capacity is a
     * length query even when the attribute itself has a zero-byte value. */
    size_t cap=size<65536 ? size : 65536;
    char *buf=cap ? malloc(cap) : NULL;
    if (cap && !buf) { status(req,-ENOMEM); return; }
    int rc=name ? casfs_getxattr(state(req),ino,name,buf,cap) : casfs_listxattr(state(req),ino,buf,cap);
    if (rc<0) status(req,rc);
    else if (!size) api_reply_xattr(req,(size_t)rc);
    else api_reply_buf(req,buf,(size_t)rc);
    free(buf);
}
static void getxattr_(fuse_req_t req,fuse_ino_t ino,const char *name,size_t size) {
    read_xattr(req,ino,name,size);
}
static void listxattr_(fuse_req_t req,fuse_ino_t ino,size_t size) {
    read_xattr(req,ino,NULL,size);
}
static void setxattr_(fuse_req_t req,fuse_ino_t ino,const char *name,const char *value,size_t size,int flags) {
    if (writable(req)) status(req,casfs_setxattr(state(req),ino,name,value,size,flags));
}
static void removexattr_(fuse_req_t req,fuse_ino_t ino,const char *name) {
    if (writable(req)) status(req,casfs_removexattr(state(req),ino,name));
}
static void readlink_(fuse_req_t req,fuse_ino_t ino) {
    char target[4096];
    int rc=casfs_readlink(state(req),ino,target,sizeof(target));
    if (rc) status(req,rc); else api_reply_readlink(req,target);
}

/* Every namespace mutation receives stable parent inode(s) plus raw names.
 * Held descriptor operations never use these path helpers. */
#define PATH_CAP 4097
static void mkdir_(fuse_req_t req,fuse_ino_t parent,const char *name,mode_t mode) {
    if (!writable(req)) return;
    char p[PATH_CAP]; void *ctx=state(req);
    int rc=casfs_make_path(ctx,parent,name,p,sizeof(p));
    if (!rc) rc=casfs_mkdir(ctx,p,mode);
    if (rc) status(req,rc); else entry(req,parent,name,NULL);
}
static void symlink_(fuse_req_t req,const char *target,fuse_ino_t parent,const char *name) {
    if (!writable(req)) return;
    char p[PATH_CAP]; void *ctx=state(req);
    int rc=casfs_make_path(ctx,parent,name,p,sizeof(p));
    if (!rc) rc=casfs_symlink(ctx,target,p);
    if (rc) status(req,rc); else entry(req,parent,name,NULL);
}
static void link_(fuse_req_t req,fuse_ino_t ino,fuse_ino_t parent,const char *name) {
    if (!writable(req)) return;
    char src[PATH_CAP],dst[PATH_CAP]; void *ctx=state(req);
    int rc=casfs_make_path(ctx,ino,NULL,src,sizeof(src));
    if (!rc) rc=casfs_make_path(ctx,parent,name,dst,sizeof(dst));
    if (!rc) rc=casfs_link(ctx,src,dst);
    if (rc) status(req,rc); else entry(req,parent,name,NULL);
}
static void rename_(fuse_req_t req,fuse_ino_t parent,const char *name,fuse_ino_t newparent,const char *newname,unsigned flags) {
    if (!writable(req)) return;
    char src[PATH_CAP],dst[PATH_CAP]; void *ctx=state(req);
    int rc=casfs_make_path(ctx,parent,name,src,sizeof(src));
    if (!rc) rc=casfs_make_path(ctx,newparent,newname,dst,sizeof(dst));
    if (!rc) rc=casfs_rename(ctx,src,dst,flags);
    status(req,rc);
}
static void remove_name(fuse_req_t req,fuse_ino_t parent,const char *name,int dir) {
    if (!writable(req)) return;
    char p[PATH_CAP]; void *ctx=state(req);
    int rc=casfs_make_path(ctx,parent,name,p,sizeof(p));
    if (!rc) rc=dir ? casfs_rmdir(ctx,p) : casfs_unlink(ctx,p);
    status(req,rc);
}
static void unlink_(fuse_req_t req,fuse_ino_t parent,const char *name) { remove_name(req,parent,name,0); }
static void rmdir_(fuse_req_t req,fuse_ino_t parent,const char *name) { remove_name(req,parent,name,1); }

static void open_(fuse_req_t req,fuse_ino_t ino,struct fuse_file_info *file) {
    void *ctx=state(req); uint64_t handle=0;
    int rc=casfs_iopen(ctx,ino,file->flags,&handle);
    if (rc) { status(req,rc); return; }
    file->fh=handle;
    if (api_reply_open(req,file)) casfs_close(ctx,handle);
}
static void create_(fuse_req_t req,fuse_ino_t parent,const char *name,mode_t mode,struct fuse_file_info *file) {
    if (!writable(req)) return;
    char p[PATH_CAP]; void *ctx=state(req); uint64_t handle=0;
    int rc=casfs_make_path(ctx,parent,name,p,sizeof(p));
    if (!rc) rc=casfs_create(ctx,p,mode,file->flags,&handle);
    if (rc) { status(req,rc); return; }
    file->fh=handle;
    entry(req,parent,name,file);
}
static void read_(fuse_req_t req,fuse_ino_t ino,size_t size,off_t off,struct fuse_file_info *file) {
    (void)ino;
    if (off<0) { status(req,-EINVAL); return; }
    uint64_t backing_offset=0;
    size_t visible=0;
    int fd=casfs_read_span(state(req),file->fh,(uint64_t)off,size,&backing_offset,&visible);
    if (fd<0) { status(req,fd); return; }
    if (!visible) { close(fd); api_reply_buf(req,NULL,0); return; }
    struct fuse_bufvec v=FUSE_BUFVEC_INIT(visible);
    v.buf[0].flags=FUSE_BUF_IS_FD|FUSE_BUF_FD_SEEK;
    v.buf[0].fd=fd; v.buf[0].pos=(off_t)backing_offset;
    /* FD, offset and logical EOF belong to the same locked inode snapshot.
     * The donor FD may physically extend beyond this view's last byte. */
    api_reply_data(req,&v,FUSE_BUF_SPLICE_MOVE);
    close(fd);
}
static void write_(fuse_req_t req,fuse_ino_t ino,const char *data,size_t n,off_t off,struct fuse_file_info *file) {
    if (!writable(req)) return;
    (void)ino; if (off<0 || n>INT_MAX) { status(req,-EINVAL); return; }
    /* Dirty mapped pages carry their own offsets, even on an append handle. */
    int flags=file->writepage ? file->flags & ~O_APPEND : file->flags;
    int rc=casfs_write(state(req),file->fh,off,data,n,flags);
    if (rc<0) status(req,rc); else api_reply_write(req,(size_t)rc);
}
static void sync_(fuse_req_t req,fuse_ino_t ino,int data_only,struct fuse_file_info *file) {
    (void)ino; status(req,casfs_sync(state(req),file->fh,data_only));
}
static void release_(fuse_req_t req,fuse_ino_t ino,struct fuse_file_info *file) {
    (void)ino; status(req,casfs_close(state(req),file->fh));
}
struct dir_page {
    fuse_req_t req;
    char *data;
    size_t used,capacity;
};
int casfs_emit_name(void *userdata,const char *name,uint64_t ino,uint64_t next) {
    struct dir_page *p=userdata;
    struct stat st={0}; st.st_ino=ino;
    size_t remain=p->capacity-p->used;
    size_t n=api_add_direntry(p->req,p->data+p->used,remain,name,&st,(off_t)next);
    if (n>remain) return 1;
    p->used+=n; return 0;
}
size_t casfs_pack_plus(void *req,char *buf,size_t capacity,const char *name,
                       uint64_t ino,uint64_t cookie,const struct attributes *a) {
    struct fuse_entry_param entry={0};
    if (a) { entry.ino=a->ino; entry.generation=1; convert(a,&entry.attr); }
    entry.attr.st_ino=ino;
    return api_add_direntry_plus(req,buf,capacity,name,&entry,(off_t)cookie);
}
int casfs_send_plus(void *req,const char *buf,size_t size) {
    return api_reply_buf(req,buf,size);
}
static void fallocate_(fuse_req_t req,fuse_ino_t ino,int mode,off_t offset,off_t len,
                       struct fuse_file_info *file) {
    (void)ino;
    if (!writable(req)) return;
    status(req,casfs_fallocate(state(req),file->fh,mode,offset,len));
}
static void lseek_(fuse_req_t req,fuse_ino_t ino,off_t offset,int whence,struct fuse_file_info *file) {
    (void)ino;
    if (!api_reply_lseek) { status(req,-ENOSYS); return; }
    int64_t found;
    int rc=casfs_seek_extent(state(req),file->fh,offset,whence,&found);
    if (rc) status(req,rc); else api_reply_lseek(req,found);
}
static void copy_file_range_(fuse_req_t req,fuse_ino_t in,off_t in_off,struct fuse_file_info *src,
                             fuse_ino_t out,off_t out_off,struct fuse_file_info *dst,size_t len,int flags) {
    if (!writable(req)) return;
    int rc=casfs_copy_file_range(state(req),in,src->fh,in_off,out,dst->fh,out_off,len,flags);
    if (rc<0) status(req,rc);
    else api_reply_write(req,(size_t)rc);
}
static void readdirplus_(fuse_req_t req,fuse_ino_t ino,size_t size,off_t off,struct fuse_file_info *file) {
    if (off<0) { status(req,-EINVAL); return; }
    if (!size) { api_reply_buf(req,NULL,0); return; }
    int rc=casfs_readdirplus(state(req),req,ino,file->fh,(uint64_t)off,size);
    if (rc) status(req,rc);
}
static void opendir_(fuse_req_t req,fuse_ino_t ino,struct fuse_file_info *file) {
    void *ctx=state(req); uint64_t handle=0;
    int rc=casfs_opendir(ctx,ino,&handle);
    if (rc) { status(req,rc); return; }
    file->fh=handle;
    if (api_reply_open(req,file)) casfs_closedir(ctx,handle);
}
static void readdir_(fuse_req_t req,fuse_ino_t ino,size_t size,off_t off,struct fuse_file_info *file) {
    (void)ino;
    if (off<0) { status(req,-EINVAL); return; }
    if (size==0) { api_reply_buf(req,NULL,0); return; }
    struct dir_page page={req,malloc(size),0,size};
    if (!page.data) { status(req,-ENOMEM); return; }
    int rc=casfs_readdir(state(req),file->fh,off,&page);
    if (rc) status(req,rc); else api_reply_buf(req,page.data,page.used);
    free(page.data);
}
static void releasedir_(fuse_req_t req,fuse_ino_t ino,struct fuse_file_info *file) {
    (void)ino; status(req,casfs_closedir(state(req),file->fh));
}
static void init_(void *userdata,struct fuse_conn_info *conn) {
    conn->want &= ~(FUSE_CAP_READDIRPLUS|FUSE_CAP_READDIRPLUS_AUTO);
    if ((conn->capable & FUSE_CAP_READDIRPLUS) && casfs_wants_plus(userdata)==1) {
        conn->want |= conn->capable & (FUSE_CAP_READDIRPLUS|FUSE_CAP_READDIRPLUS_AUTO);
    }
    conn->time_gran = 1; /* nanoseconds */
    conn->want &= ~(FUSE_CAP_HANDLE_KILLPRIV|FUSE_CAP_WRITEBACK_CACHE);
    conn->want |= conn->capable & (FUSE_CAP_SPLICE_WRITE|FUSE_CAP_SPLICE_MOVE);
}

extern int casfs_ready(void *hook);

int casfs_mount(void *overlay,const char *mountpoint,const char *source,void *hook,int read_only) {
    pthread_once(&load_once,load_lib);
    if (!loaded) return -ENOSYS;
    static const struct fuse_lowlevel_ops ops={
        .init=init_,.lookup=lookup,.forget=forget,.forget_multi=forget_multi,
        .getattr=getattr_,.setattr=setattr_,.readlink=readlink_,
        .getxattr=getxattr_,.listxattr=listxattr_,.setxattr=setxattr_,.removexattr=removexattr_,
        .mkdir=mkdir_,.unlink=unlink_,.rmdir=rmdir_,.symlink=symlink_,.rename=rename_,.link=link_,
        .open=open_,.read=read_,.write=write_,.copy_file_range=copy_file_range_,.release=release_,.fsync=sync_,
        .fallocate=fallocate_,.lseek=lseek_,
        .opendir=opendir_,.readdir=readdir_,.readdirplus=readdirplus_,.releasedir=releasedir_,.create=create_,
    };
    char options[128];
    int length=snprintf(options,sizeof(options),"default_permissions,nodev,nosuid,%sfsname=%s,subtype=casfs-cow",read_only ? "ro," : "",source);
    if (length<0 || (size_t)length>=sizeof(options)) return -EINVAL;
    char *argv[]={"casfs","-o",options,NULL};
    struct fuse_args args=FUSE_ARGS_INIT(3,argv);
    struct fuse_session *session=api_session_new(&args,&ops,sizeof(ops),overlay);
    int rc=-EINVAL;
    if (session) {
        if (api_set_signal_handlers(session)==0) {
            if (api_session_mount(session,mountpoint)==0) {
                rc=casfs_ready(hook);
                if (rc==0) {
                    rc=api_session_loop(session); /* foreground, single dispatch thread */
                    if (rc==SIGINT || rc==SIGHUP || rc==SIGTERM) rc=0;
                }
                api_session_unmount(session);
            } else { rc=errno ? -errno : -EIO; }
            api_remove_signal_handlers(session);
        }
        api_session_destroy(session);
    }
    api_opt_free_args(&args);
    return rc;
}
