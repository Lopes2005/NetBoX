#define _POSIX_C_SOURCE 200809L
#include "peer.h"
#include "fields.h"
#include "net.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

enum { HEADER_TIMEOUT = 5000, TRANSFER_TIMEOUT = 30000 };

static void send_reply(int fd, const char *reply)
{
    tcp_write_all(fd, reply, strlen(reply), net_deadline(HEADER_TIMEOUT));
}

static void send_file(int socket, int file, size_t remaining)
{
    char header[32];
    snprintf(header, sizeof(header), "RGT OK %zu ", remaining);
    long long deadline = net_deadline(TRANSFER_TIMEOUT);
    if (tcp_write_all(socket, header, strlen(header), deadline) < 0)
        return;

    /* The advertised size delimits binary data, including any newlines. */
    unsigned char bytes[8192];
    while (remaining > 0) {
        size_t wanted = remaining < sizeof(bytes) ? remaining : sizeof(bytes);
        ssize_t got = read(file, bytes, wanted);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 || tcp_write_all(socket, bytes, (size_t)got, deadline) < 0)
            return; /* The client rejects a transfer without its final newline. */
        remaining -= (size_t)got;
    }
    if (tcp_write_all(socket, "\n", 1, deadline) == 0) {
        /* The client closes the connection after reading the response. */
        TcpReader reader = {.fd = socket};
        unsigned char unused;
        tcp_read(&reader, &unused, 1, net_deadline(1000));
    }
}

static void handle_upload(ShareStore *shares, int fd)
{
    TcpReader reader = {.fd = fd};
    char opcode[4], filename[NETBOX_FILENAME_MAX + 1];
    long long deadline = net_deadline(HEADER_TIMEOUT);
    int separator = tcp_read_field(&reader, opcode, sizeof(opcode), deadline);
    if (separator < 0 || strcmp(opcode, "GET") != 0) {
        send_reply(fd, "ERR\n");
        return;
    }
    if (separator != ' ' ||
        tcp_read_field(&reader, filename, sizeof(filename), deadline) != '\n' ||
        reader.start != reader.end || !valid_filename(filename)) {
        send_reply(fd, "RGT ERR\n");
        return;
    }
    size_t size;
    int file = shares_open(shares, filename, &size);
    if (file < 0) {
        send_reply(fd, "RGT NOK\n");
        return;
    }
    /* Opening authorizes this transfer. REM and LOU prevent subsequent requests. */
    send_file(fd, file, size);
    close(file);
}

static void *serve_peers(void *arg)
{
    PeerWorker *worker = arg;
    PeerServer *server = worker->server;
    int stop = server->stop_pipe[0], listener = server->listener;
    int max_fd = stop > listener ? stop : listener;
    for (;;) {
        /* Rebuild the descriptor set on each iteration because select modifies it. */
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(stop, &ready);
        FD_SET(listener, &ready);
        if (select(max_fd + 1, &ready, NULL, NULL, NULL) < 0) {
            if (errno == EINTR)
                continue;
            perror("Error waiting on TCP server descriptors");
            break;
        }
        if (FD_ISSET(stop, &ready))
            break;

        int client = accept(listener, NULL, NULL);
        /* Another thread may have handled the same readiness event first. */
        if (client < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ||
                errno == ECONNABORTED)
                continue;
            perror("Error accepting a peer connection");
            break;
        }
        if (net_nonblocking(client) < 0) {
            close(client);
            continue;
        }
        pthread_mutex_lock(&server->lock);
        if (server->stopping) {
            close(client);
            pthread_mutex_unlock(&server->lock);
            break;
        }
        worker->client = client;
        pthread_mutex_unlock(&server->lock);

        handle_upload(server->shares, client);

        pthread_mutex_lock(&server->lock);
        close(client);
        worker->client = -1;
        pthread_mutex_unlock(&server->lock);
    }
    return NULL;
}

void peer_stop(PeerServer *server)
{
    /* EOF on the pipe wakes select. Shutdown wakes active connections. */
    pthread_mutex_lock(&server->lock);
    server->stopping = 1;
    close(server->stop_pipe[1]);
    for (size_t i = 0; i < server->started; ++i)
        if (server->workers[i].client >= 0)
            shutdown(server->workers[i].client, SHUT_RDWR);
    pthread_mutex_unlock(&server->lock);

    for (size_t i = 0; i < server->started; ++i)
        pthread_join(server->workers[i].thread, NULL);
    close(server->stop_pipe[0]);
    close(server->listener);
    pthread_mutex_destroy(&server->lock);
}

int peer_start(PeerServer *server, ShareStore *shares, const char *port)
{
    *server = (PeerServer){.shares = shares};
    server->listener = tcp_listen(port, 8);
    if (server->listener < 0)
        return -1;
    if (pipe(server->stop_pipe) < 0) {
        int error = errno;
        close(server->listener);
        errno = error;
        return -1;
    }
    int error = EINVAL;
    if (server->listener < FD_SETSIZE && server->stop_pipe[0] < FD_SETSIZE)
        error = pthread_mutex_init(&server->lock, NULL);
    if (error != 0) {
        close(server->stop_pipe[0]);
        close(server->stop_pipe[1]);
        close(server->listener);
        errno = error;
        return -1;
    }
    for (size_t i = 0; i < PEER_WORKERS; ++i) {
        PeerWorker *worker = &server->workers[i];
        *worker = (PeerWorker){.server = server, .client = -1};
        error = pthread_create(&worker->thread, NULL, serve_peers, worker);
        if (error != 0) {
            peer_stop(server);
            errno = error;
            return -1;
        }
        ++server->started;
    }
    return 0;
}

static int read_download_header(TcpReader *reader, size_t *size, long long deadline)
{
    char opcode[4], status[4], length[9];
    int sep = tcp_read_field(reader, opcode, sizeof(opcode), deadline);
    if (sep == '\n' && reader->start == reader->end && strcmp(opcode, "ERR") == 0) {
        printf("Error: the peer did not recognize the GET request.\n");
        return 0;
    }
    if (sep != ' ' || strcmp(opcode, "RGT") != 0)
        return -1;
    sep = tcp_read_field(reader, status, sizeof(status), deadline);
    if (sep == '\n' && reader->start == reader->end) {
        if (strcmp(status, "NOK") == 0) {
            printf("Error: the file is unavailable on the peer.\n");
            return 0;
        }
        if (strcmp(status, "ERR") == 0) {
            printf("Error: the peer rejected the GET request.\n");
            return 0;
        }
    }
    if (sep != ' ' || strcmp(status, "OK") != 0 ||
        tcp_read_field(reader, length, sizeof(length), deadline) != ' ' ||
        !parse_file_size(length, size))
        return -1;
    return 1;
}

static int receive_file(TcpReader *reader, FILE *file, size_t remaining, long long deadline)
{
    unsigned char bytes[8192];
    while (remaining > 0) {
        size_t wanted = remaining < sizeof(bytes) ? remaining : sizeof(bytes);
        ssize_t got = tcp_read(reader, bytes, wanted, deadline);
        if (got <= 0 || fwrite(bytes, 1, (size_t)got, file) != (size_t)got)
            return -1;
        remaining -= (size_t)got;
    }
    unsigned char newline;
    if (tcp_read_exact(reader, &newline, 1, deadline) < 0 ||
        newline != '\n' || reader->start != reader->end)
        return -1;
    return 0;
}

int peer_download(const char *ip, const char *port, const char *filename)
{
    struct stat existing;
    if (lstat(filename, &existing) == 0) {
        printf("Error: %s already exists in this directory.\n", filename);
        return -1;
    }
    if (errno != ENOENT) {
        perror("Error checking the local destination");
        return -1;
    }
    long long deadline = net_deadline(TRANSFER_TIMEOUT);
    int socket = deadline < 0 ? -1 : tcp_connect(ip, port, deadline);
    if (socket < 0) {
        perror("Error connecting to the peer");
        return -1;
    }
    char request[32];
    snprintf(request, sizeof(request), "GET %s\n", filename);
    TcpReader reader = {.fd = socket};
    size_t size;
    int status = tcp_write_all(socket, request, strlen(request), deadline) < 0
        ? -1 : read_download_header(&reader, &size, deadline);
    if (status <= 0) {
        if (status < 0)
            printf("Error: invalid, incomplete or missing GET response.\n");
        close(socket);
        return -1;
    }

    char temporary[] = ".netbox-download-XXXXXX";
    int fd = mkstemp(temporary);
    if (fd < 0) {
        perror("Error creating a temporary file");
        close(socket);
        return -1;
    }
    FILE *file = fdopen(fd, "wb");
    int result = -1;
    if (file) {
        result = receive_file(&reader, file, size, deadline);
        if (fclose(file) != 0)
            result = -1;
    } else {
        close(fd);
    }
    close(socket);
    if (result < 0) {
        printf("Error: invalid or incomplete transfer, or failed to save the file.\n");
    } else if (link(temporary, filename) < 0) {
        /* link creates the final name atomically without replacing a file. */
        perror("Error saving the received file");
        result = -1;
    } else {
        printf("Downloaded %s (%zu bytes) to the current directory.\n", filename, size);
    }
    unlink(temporary);
    return result;
}
