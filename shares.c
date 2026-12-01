#define _POSIX_C_SOURCE 200809L
#include "shares.h"
#include "fields.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct SharedFile {
    char uid[7];
    char name[NETBOX_FILENAME_MAX + 1];
    struct stat identity;
    SharedFile *next;
};

int shares_init(ShareStore *store)
{
    memset(store, 0, sizeof(*store));
    return pthread_mutex_init(&store->lock, NULL);
}

void shares_destroy(ShareStore *store)
{
    while (store->files) {
        SharedFile *file = store->files;
        store->files = file->next;
        free(file);
    }
    pthread_mutex_destroy(&store->lock);
}

/* Com name nulo, retirar todos os registos do UID indicado. */
static void remove_files(ShareStore *store, const char *uid, const char *name)
{
    SharedFile **link = &store->files;
    while (*link) {
        SharedFile *file = *link;
        if (strcmp(file->uid, uid) == 0 && (!name || strcmp(file->name, name) == 0)) {
            *link = file->next;
            free(file);
        } else {
            link = &file->next;
        }
    }
}

void shares_activate(ShareStore *store, const char *uid, int new_registration)
{
    pthread_mutex_lock(&store->lock);
    if (new_registration)
        remove_files(store, uid, NULL);
    strcpy(store->uid, uid);
    store->serving = 1;
    pthread_mutex_unlock(&store->lock);
}

void shares_pause(ShareStore *store)
{
    pthread_mutex_lock(&store->lock);
    store->serving = 0;
    pthread_mutex_unlock(&store->lock);
}

void shares_deactivate(ShareStore *store)
{
    pthread_mutex_lock(&store->lock);
    store->serving = 0;
    store->uid[0] = '\0';
    pthread_mutex_unlock(&store->lock);
}

static int open_resource(const char *name, struct stat *info)
{
    int fd = open(name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    int error = 0;
    if (fstat(fd, info) < 0)
        error = errno;
    else if (!S_ISREG(info->st_mode))
        error = EINVAL;
    else if (info->st_size < 0 || info->st_size > NETBOX_FILE_MAX)
        error = EFBIG;
    if (error) {
        close(fd);
        errno = error;
        return -1;
    }
    return fd;
}

SharedFile *shares_prepare(const char *filename, size_t *size)
{
    struct stat info;
    int fd = open_resource(filename, &info);
    if (fd < 0)
        return NULL;
    close(fd);

    SharedFile *file = malloc(sizeof(*file));
    if (!file)
        return NULL;
    strcpy(file->name, filename);
    file->identity = info;
    *size = (size_t)info.st_size;
    return file;
}

void shares_confirm(ShareStore *store, SharedFile *file)
{
    pthread_mutex_lock(&store->lock);
    remove_files(store, store->uid, file->name);
    strcpy(file->uid, store->uid);
    file->next = store->files;
    store->files = file;
    pthread_mutex_unlock(&store->lock);
}

void shares_remove(ShareStore *store, const char *filename)
{
    pthread_mutex_lock(&store->lock);
    remove_files(store, store->uid, filename);
    pthread_mutex_unlock(&store->lock);
}

void shares_forget(ShareStore *store)
{
    pthread_mutex_lock(&store->lock);
    remove_files(store, store->uid, NULL);
    pthread_mutex_unlock(&store->lock);
}

static int same_file(const struct stat *before, const struct stat *now)
{
    return before->st_dev == now->st_dev && before->st_ino == now->st_ino &&
           before->st_size == now->st_size &&
           before->st_mtim.tv_sec == now->st_mtim.tv_sec &&
           before->st_mtim.tv_nsec == now->st_mtim.tv_nsec &&
           before->st_ctim.tv_sec == now->st_ctim.tv_sec &&
           before->st_ctim.tv_nsec == now->st_ctim.tv_nsec;
}

int shares_open(ShareStore *store, const char *filename, size_t *size)
{
    int fd = -1;
    pthread_mutex_lock(&store->lock);
    for (SharedFile *file = store->files; store->serving && file; file = file->next) {
        if (strcmp(file->uid, store->uid) != 0 || strcmp(file->name, filename) != 0)
            continue;
        /* GET usa este descritor. Um ficheiro substituido requer novo PUB. */
        struct stat info;
        fd = open_resource(filename, &info);
        if (fd >= 0 && !same_file(&file->identity, &info)) {
            close(fd);
            fd = -1;
        }
        if (fd >= 0)
            *size = (size_t)info.st_size;
        break;
    }
    pthread_mutex_unlock(&store->lock);
    return fd;
}
