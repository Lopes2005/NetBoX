#ifndef SHARES_H
#define SHARES_H

#include <pthread.h>
#include <stddef.h>

typedef struct SharedFile SharedFile;

typedef struct {
    pthread_mutex_t lock;
    SharedFile *files;
    char uid[7];
    int serving;
} ShareStore;

int shares_init(ShareStore *store);
void shares_destroy(ShareStore *store);
void shares_activate(ShareStore *store, const char *uid, int new_registration);
void shares_pause(ShareStore *store);
void shares_deactivate(ShareStore *store);
/* Preparing leaves the share store intact. Committing transfers ownership of the entry. */
SharedFile *shares_prepare(const char *filename, size_t *size);
void shares_confirm(ShareStore *store, SharedFile *file);
void shares_remove(ShareStore *store, const char *filename);
void shares_forget(ShareStore *store);
int shares_open(ShareStore *store, const char *filename, size_t *size);

#endif
