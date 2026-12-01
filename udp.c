#define _POSIX_C_SOURCE 200809L
#include "net.h"
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int send_and_receive_udp(const char *ip, const char *port,
                         const char *msg_out, char *msg_in, size_t max_len) {
    struct addrinfo hints = {0}, *res;
    struct sockaddr_in sender;
    struct timeval timeout = {3, 0};
    socklen_t sender_len = sizeof(sender);
    int fd, error, result = -1;
    ssize_t n;
    size_t out_len = strlen(msg_out);

    if (max_len < 2) return -1;
    msg_in[0] = '\0';
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    error = getaddrinfo(ip, port, &hints, &res);
    if (error != 0) {
        fprintf(stderr, "Erro no endereco do DS: %s\n", gai_strerror(error));
        return -1;
    }
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == -1) {
        perror("socket");
        freeaddrinfo(res);
        return -1;
    }
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == -1) {
        perror("setsockopt");
        goto done;
    }
    n = sendto(fd, msg_out, out_len, 0, res->ai_addr, res->ai_addrlen);
    if (n == -1) {
        perror("sendto");
        goto done;
    }
    if ((size_t)n != out_len) {
        fprintf(stderr, "Erro: pedido UDP incompleto.\n");
        goto done;
    }
    /* Ler ate ao limite permite rejeitar datagramas demasiado longos. */
    n = recvfrom(fd, msg_in, max_len, 0, (struct sockaddr *)&sender, &sender_len);
    if (n == -1) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            fprintf(stderr, "Erro: DS sem resposta em 3 segundos; resultado do pedido desconhecido.\n");
        else perror("recvfrom");
        goto done;
    }
    const struct sockaddr_in *expected = (const struct sockaddr_in *)res->ai_addr;
    if (sender_len != sizeof(sender) || sender.sin_family != AF_INET ||
        sender.sin_port != expected->sin_port ||
        sender.sin_addr.s_addr != expected->sin_addr.s_addr) {
        fprintf(stderr, "Erro: resposta recebida de uma origem diferente do DS.\n");
        goto done;
    }
    if (n == 0 || (size_t)n >= max_len || memchr(msg_in, '\0', (size_t)n) != NULL) {
        fprintf(stderr, "Erro: resposta UDP invalida.\n");
        goto done;
    }
    msg_in[n] = '\0';
    result = 0;
done:
    freeaddrinfo(res);
    close(fd);
    return result;
}

