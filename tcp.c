#define _POSIX_C_SOURCE 200809L
#include "net.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <time.h>
#include <unistd.h>

static long long milliseconds(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        return -1;
    return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

long long net_deadline(int timeout_ms)
{
    long long now = milliseconds();
    return now < 0 ? -1 : now + timeout_ms;
}

int net_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* An overall deadline bounds the exchange even when data arrives slowly. */
static int wait_socket(int fd, int writing, long long deadline)
{
    if (fd < 0 || fd >= FD_SETSIZE) {
        errno = EINVAL;
        return -1;
    }
    for (;;) {
        long long now = milliseconds();
        if (now < 0 || deadline < 0)
            return -1;
        if (now >= deadline) {
            errno = ETIMEDOUT;
            return -1;
        }
        long long remaining = deadline - now;
        struct timeval timeout = {remaining / 1000, (remaining % 1000) * 1000};
        fd_set watched;
        FD_ZERO(&watched);
        FD_SET(fd, &watched);
        int ready = select(fd + 1, writing ? NULL : &watched,
                           writing ? &watched : NULL, NULL, &timeout);
        if (ready > 0)
            return 0; /* read, write or SO_ERROR handles HUP/ERR. */
        if (ready == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (errno != EINTR)
            return -1;
    }
}

static int socket_address(const char *ip, const char *port, struct addrinfo **address)
{
    struct addrinfo hints = {
        .ai_family = AF_INET,
        .ai_socktype = SOCK_STREAM,
        .ai_flags = AI_NUMERICSERV | (ip ? AI_NUMERICHOST : AI_PASSIVE)
    };
    int status = getaddrinfo(ip, port, &hints, address);
    if (status != 0) {
        if (status != EAI_SYSTEM)
            errno = EINVAL;
        return -1;
    }
    return 0;
}

static int close_on_error(int fd)
{
    int saved = errno;
    close(fd);
    errno = saved;
    return -1;
}

int tcp_connect(const char *ip, const char *port, long long deadline)
{
    struct addrinfo *address;
    if (socket_address(ip, port, &address) < 0)
        return -1;
    int fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
    int status = -1;
    if (fd >= 0 && net_nonblocking(fd) == 0)
        status = connect(fd, address->ai_addr, address->ai_addrlen);
    int saved = errno;
    freeaddrinfo(address);
    errno = saved;
    if (fd < 0 || status == 0)
        return fd;
    if (errno != EINPROGRESS || wait_socket(fd, 1, deadline) < 0)
        return close_on_error(fd);
    /* A writable socket can also indicate a failed connection attempt. */
    int error;
    socklen_t length = sizeof(error);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) < 0)
        return close_on_error(fd);
    if (error != 0) {
        errno = error;
        return close_on_error(fd);
    }
    return fd;
}

int tcp_listen(const char *port, int backlog)
{
    struct addrinfo *address;
    if (socket_address(NULL, port, &address) < 0)
        return -1;
    int fd = socket(address->ai_family, address->ai_socktype, address->ai_protocol);
    int one = 1;
    if (fd >= 0 &&
        (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0 ||
         bind(fd, address->ai_addr, address->ai_addrlen) < 0 ||
         listen(fd, backlog) < 0 || net_nonblocking(fd) < 0))
        fd = close_on_error(fd);
    int saved = errno;
    freeaddrinfo(address);
    errno = saved;
    return fd;
}

int tcp_write_all(int fd, const void *data, size_t size, long long deadline)
{
    const unsigned char *cursor = data;
    while (size > 0) {
        if (wait_socket(fd, 1, deadline) < 0)
            return -1;
        ssize_t sent = write(fd, cursor, size);
        if (sent < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (sent <= 0) {
            if (sent == 0)
                errno = EPIPE;
            return -1;
        }
        cursor += sent;
        size -= (size_t)sent;
    }
    return 0;
}

ssize_t tcp_read(TcpReader *reader, void *data, size_t size, long long deadline)
{
    if (size == 0)
        return 0;
    /* One read may contain the end of the header and the start of the file. */
    while (reader->start == reader->end) {
        if (wait_socket(reader->fd, 0, deadline) < 0)
            return -1;
        ssize_t received = read(reader->fd, reader->buffer, sizeof(reader->buffer));
        if (received < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (received <= 0)
            return received;
        reader->start = 0;
        reader->end = (size_t)received;
    }
    size_t available = reader->end - reader->start;
    if (size > available)
        size = available;
    memcpy(data, reader->buffer + reader->start, size);
    reader->start += size;
    return (ssize_t)size;
}

int tcp_read_exact(TcpReader *reader, void *data, size_t size, long long deadline)
{
    unsigned char *cursor = data;
    while (size > 0) {
        ssize_t received = tcp_read(reader, cursor, size, deadline);
        if (received <= 0) {
            if (received == 0)
                errno = EPROTO;
            return -1;
        }
        cursor += received;
        size -= (size_t)received;
    }
    return 0;
}

int tcp_read_field(TcpReader *reader, char *field, size_t capacity, long long deadline)
{
    for (size_t i = 0;; ++i) {
        unsigned char byte;
        if (tcp_read_exact(reader, &byte, 1, deadline) < 0)
            return -1;
        if (byte == ' ' || byte == '\n') {
            if (i == 0)
                break;
            field[i] = '\0';
            return byte;
        }
        if (i >= capacity - 1 || byte < 33 || byte > 126)
            break;
        field[i] = (char)byte;
    }
    errno = EPROTO;
    return -1;
}

int tcp_read_line(TcpReader *reader, char **line, size_t max_bytes, long long deadline)
{
    size_t used = 0, capacity = 128;
    *line = NULL;
    char *buffer = malloc(capacity);
    if (!buffer)
        return -1;
    while (used < max_bytes) {
        unsigned char byte;
        if (tcp_read_exact(reader, &byte, 1, deadline) < 0)
            goto invalid;
        if (byte == '\0') {
            errno = EPROTO;
            goto invalid;
        }
        if (used + 1 == capacity) {
            size_t next = capacity > max_bytes / 2 ? max_bytes + 1 : capacity * 2;
            char *grown = realloc(buffer, next);
            if (!grown)
                goto invalid;
            buffer = grown;
            capacity = next;
        }
        buffer[used++] = (char)byte;
        if (byte == '\n') {
            if (reader->start != reader->end) {
                errno = EPROTO;
                goto invalid;
            }
            buffer[used] = '\0';
            *line = buffer;
            return 0;
        }
    }
    errno = EMSGSIZE;
invalid:
    free(buffer);
    return -1;
}

int send_and_receive_tcp(const char *ip, const char *port,
                         const char *request, char **reply)
{
    /* Client memory limit, independent of the 50-name RLS limit. */
    const size_t max_reply = 4 * 1024 * 1024;
    long long deadline = net_deadline(5000);
    *reply = NULL;
    int fd = deadline < 0 ? -1 : tcp_connect(ip, port, deadline);
    if (fd < 0) {
        perror("Error communicating with the directory server over TCP");
        return -1;
    }
    TcpReader reader = {.fd = fd};
    int result = tcp_write_all(fd, request, strlen(request), deadline);
    if (result == 0)
        result = tcp_read_line(&reader, reply, max_reply, deadline);
    if (result < 0)
        perror("Error communicating with the directory server over TCP");
    close(fd);
    return result;
}
