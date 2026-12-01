#ifndef NET_H
#define NET_H
#include <stddef.h>
#include <sys/types.h>

typedef struct {
    int fd;
    size_t start;
    size_t end;
    unsigned char buffer[8192];
} TcpReader;

/* Todos os prazos usam o mesmo relogio monotonico, em milissegundos. */
long long net_deadline(int timeout_ms);
int net_nonblocking(int fd);
int tcp_connect(const char *ip, const char *port, long long deadline);
int tcp_listen(const char *port, int backlog);
int tcp_write_all(int fd, const void *data, size_t size, long long deadline);
ssize_t tcp_read(TcpReader *reader, void *data, size_t size, long long deadline);
int tcp_read_exact(TcpReader *reader, void *data, size_t size, long long deadline);
/* Le um campo ASCII e devolve o separador, espaco ou newline. */
int tcp_read_field(TcpReader *reader, char *field, size_t capacity, long long deadline);
int tcp_read_line(TcpReader *reader, char **line, size_t max_bytes, long long deadline);

/* Recebe uma linha TCP completa. O chamador liberta *reply com free(). */
int send_and_receive_tcp(const char *ip, const char *port,
                         const char *request, char **reply);

/* Uma troca UDP, sem retransmissoes. Devolve 0 ou -1 e apresenta os erros. */
int send_and_receive_udp(const char *ip, const char *port,
                         const char *msg_out, char *msg_in, size_t max_len);
#endif
