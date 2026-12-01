#ifndef PEER_H
#define PEER_H

#include "shares.h"

enum { PEER_WORKERS = 2 };

typedef struct PeerServer PeerServer;

typedef struct {
    PeerServer *server;
    pthread_t thread;
    int client;
} PeerWorker;

struct PeerServer {
    ShareStore *shares;
    int listener;
    int stop_pipe[2];
    pthread_mutex_t lock;
    int stopping;
    size_t started;
    PeerWorker workers[PEER_WORKERS];
};

int peer_start(PeerServer *server, ShareStore *shares, const char *port);
void peer_stop(PeerServer *server);
int peer_download(const char *ip, const char *port, const char *filename);

#endif
