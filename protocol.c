#include "protocol.h"
#include "net.h"
#include "peer.h"
#include <arpa/inet.h>
#include <stdio.h>
#include "fields.h"
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>

static void clear_session(UserSession *sess) {
    shares_deactivate(sess->shares);
    sess->logged_in = 0;
    memset(sess->uid, 0, sizeof(sess->uid));
    memset(sess->password, 0, sizeof(sess->password));
}

/* Comparar a mensagem inteira, incluindo espacos e newline obrigatorios. */
static int reply_is(const char *reply, const char *opcode, const char *status) {
    char expected[16];
    snprintf(expected, sizeof(expected), "%s %s\n", opcode, status);
    return strcmp(reply, expected) == 0;
}

static void report_error(const char *reply, const char *opcode) {
    if (reply_is(reply, opcode, "ERR"))
        printf("Erro: o DS rejeitou a sintaxe ou os parametros do pedido.\n");
    else if (strcmp(reply, "ERR\n") == 0)
        printf("Erro: o DS nao reconheceu a mensagem de protocolo.\n");
    else
        printf("Erro: resposta do DS invalida ou inesperada; operacao nao confirmada.\n");
}

void handle_login(UserSession *sess, const char *uid, const char *password) {
    char request[128], reply[128];
    if (sess->logged_in) {
        printf("Ja tens sessao iniciada com o UID %s.\n", sess->uid);
        return;
    }
    if (!valid_uid(uid) || !valid_password(password)) {
        printf("Erro: UID deve ter 6 digitos e password 8 caracteres ASCII alfanumericos.\n");
        return;
    }
    snprintf(request, sizeof(request), "LIN %s %s %s\n", uid, password, sess->peerport);
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port, request, reply, sizeof(reply)) < 0)
        return;
    int registered = reply_is(reply, "RLI", "REG");
    if (reply_is(reply, "RLI", "OK") || registered) {
        sess->logged_in = 1;
        strcpy(sess->uid, uid);
        strcpy(sess->password, password);
        shares_activate(sess->shares, uid, registered);
        if (registered)
            printf("Novo utilizador registado e login bem-sucedido.\n");
        else printf("Login bem-sucedido.\n");
    } else if (reply_is(reply, "RLI", "NOK")) {
        printf("Erro: password incorreta.\n");
    } else report_error(reply, "RLI");
}

void handle_logout(UserSession *sess) {
    char request[128], reply[128];
    if (!sess->logged_in) {
        printf("Erro: nao estas autenticado. Faz login primeiro.\n");
        return;
    }
    /* A partilha fica suspensa mesmo que se perca a resposta ao logout. */
    shares_pause(sess->shares);
    printf("Partilha local suspensa.\n");
    snprintf(request, sizeof(request), "LOU %s %s\n", sess->uid, sess->password);
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port, request, reply, sizeof(reply)) < 0) {
        printf("Logout no DS nao confirmado. Podes repetir logout.\n");
        return;
    }
    if (reply_is(reply, "RLO", "OK")) {
        clear_session(sess); 
        printf("Logout efetuado com sucesso.\n");
    } else if (reply_is(reply, "RLO", "NLG")) {
        clear_session(sess);
        printf("Erro: utilizador nao estava autenticado no DS.\n");
    } else if (reply_is(reply, "RLO", "UNR")) {
        clear_session(sess);
        printf("Erro: utilizador desconhecido (nao registado no DS).\n");
    } else if (reply_is(reply, "RLO", "WRP")) {
        printf("Erro: password incorreta; logout nao efetuado.\n");
    } else report_error(reply, "RLO");
}

void handle_unregister(UserSession *sess) {
    char request[128], reply[128];
    if (!sess->logged_in) {
        printf("Erro: nao estas autenticado. Faz login primeiro.\n");
        return;
    }
    shares_pause(sess->shares);
    printf("Partilha local suspensa.\n");
    snprintf(request, sizeof(request), "UNR %s %s\n", sess->uid, sess->password);
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port, request, reply, sizeof(reply)) < 0) {
        printf("Desregisto no DS nao confirmado. Podes repetir unregister.\n");
        return;
    }
    if (reply_is(reply, "RUR", "OK")) {
        shares_forget(sess->shares);
        clear_session(sess);
        printf("Utilizador desregistado e logout efetuado com sucesso.\n");
    } else if (reply_is(reply, "RUR", "NOK")) {
        clear_session(sess);
        printf("Erro: utilizador nao estava autenticado; desregisto nao efetuado.\n");
    } else if (reply_is(reply, "RUR", "UNR")) {
        shares_forget(sess->shares);
        clear_session(sess);
        printf("Erro: utilizador desconhecido (nao registado no DS).\n");
    } else if (reply_is(reply, "RUR", "WRP")) {
        printf("Erro: password incorreta; desregisto nao efetuado.\n");
    } else report_error(reply, "RUR");
}

void handle_publish(UserSession *sess, const char *filename, const char *label) {
    size_t size;
    char request[128], reply[128];
    int length;

    if (!sess->logged_in) {
        printf("Erro: nao estas autenticado. Faz login primeiro.\n");
        return;
    }
    if (!valid_filename(filename)) {
        printf("Erro: filename invalido (maximo 24 caracteres, extensao de 3 caracteres).\n");
        return;
    }
    if (!valid_label(label)) {
        printf("Erro: label invalida (1-20 caracteres ASCII: letras, digitos, - ou _).\n");
        return;
    }

    SharedFile *file = shares_prepare(filename, &size);
    if (!file) {
        perror("Erro: preparar recurso local");
        return;
    }

    length = snprintf(request, sizeof(request),
                      "PUB %s %s %s %zu %s\n",
                      sess->uid, sess->password, filename,
                      size, label);
    if (length < 0 || (size_t)length >= sizeof(request)) {
        free(file);
        printf("Erro: nao foi possivel construir o pedido PUB.\n");
        return;
    }
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port,
                             request, reply, sizeof(reply)) < 0) {
        free(file);
        printf("Publicacao no DS nao confirmada.\n");
        return;
    }

    if (reply_is(reply, "RPB", "OK")) {
        shares_confirm(sess->shares, file);
        printf("Publicacao efetuada com sucesso.\n");
        return;
    }
    free(file);
    if (reply_is(reply, "RPB", "NOK"))
        printf("Erro: o DS nao conseguiu publicar o recurso.\n");
    else if (reply_is(reply, "RPB", "NLG")) {
        clear_session(sess);
        printf("Erro: utilizador sem sessao iniciada no DS.\n");
    } else if (reply_is(reply, "RPB", "UNR")) {
        clear_session(sess);
        printf("Erro: utilizador nao registado no DS.\n");
    } else if (reply_is(reply, "RPB", "WRP"))
        printf("Erro: password incorreta.\n");
    else
        report_error(reply, "RPB");
}

void handle_remove(UserSession *sess, const char *filename) {
    char request[128], reply[128];
    int length;

    if (!sess->logged_in) {
        printf("Erro: nao estas autenticado. Faz login primeiro.\n");
        return;
    }
    if (!valid_filename(filename)) {
        printf("Erro: filename invalido (maximo 24 caracteres, extensao de 3 caracteres).\n");
        return;
    }

    /* A retirada local nao depende do disco nem da resposta UDP. */
    length = snprintf(request, sizeof(request), "REM %s %s %s\n",
                      sess->uid, sess->password, filename);
    if (length < 0 || (size_t)length >= sizeof(request)) {
        printf("Erro: nao foi possivel construir o pedido REM.\n");
        return;
    }
    shares_remove(sess->shares, filename);
    printf("Recurso indisponivel localmente.\n");
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port,
                             request, reply, sizeof(reply)) < 0) {
        printf("Remocao no DS nao confirmada. Podes repetir remove.\n");
        return;
    }

    if (reply_is(reply, "RRM", "OK")) {
        printf("Recurso removido com sucesso.\n");
    } else if (reply_is(reply, "RRM", "NOK")) {
        printf("Erro: recurso nao publicado por este utilizador.\n");
    } else if (reply_is(reply, "RRM", "NLG")) {
        clear_session(sess);
        printf("Erro: utilizador sem sessao iniciada no DS.\n");
    } else if (reply_is(reply, "RRM", "UNR")) {
        clear_session(sess);
        printf("Erro: utilizador nao registado no DS.\n");
    } else if (reply_is(reply, "RRM", "WRP"))
        printf("Erro: password incorreta.\n");
    else
        report_error(reply, "RRM");
}

/* Primeiro verificar a linha; depois trocar os separadores por NUL. */
static size_t split_reply(char *reply)
{
    size_t length = strlen(reply);
    if (length < 2 || reply[length - 1] != '\n' || reply[length - 2] == ' ')
        return 0;
    for (size_t i = 0; i + 1 < length; ++i) {
        unsigned char byte = (unsigned char)reply[i];
        if (byte < 32 || byte > 126 ||
            (byte == ' ' && (i == 0 || reply[i - 1] == ' ')))
            return 0;
    }

    size_t count = 1;
    for (size_t i = 0; i + 1 < length; ++i)
        if (reply[i] == ' ') {
            reply[i] = '\0';
            ++count;
        }
    reply[length - 1] = '\0';
    return count;
}

/* Usar apenas depois de validar o numero de campos. */
static char *take_field(char **cursor)
{
    char *field = *cursor;
    *cursor += strlen(field) + 1;
    return field;
}

void handle_list(UserSession *sess)
{
    enum { MAX_NAMES = 50 };
    /* RLS OK + nome e espaco por entrada + newline + NUL. */
    char reply[8 + MAX_NAMES * (1 + NETBOX_FILENAME_MAX)];
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port, "LST\n", reply, sizeof(reply)) < 0)
        return;
    if (reply_is(reply, "RLS", "NOK")) {
        printf("Nao existem recursos publicados.\n");
        return;
    }
    if (strncmp(reply, "RLS OK ", 7) != 0) {
        report_error(reply, "RLS");
        return;
    }
    size_t count = split_reply(reply);
    if (count < 3 || count > 2 + MAX_NAMES)
        goto invalid;
    char *cursor = reply + 7;
    const char *names[MAX_NAMES];
    count -= 2;
    for (size_t i = 0; i < count; ++i) {
        names[i] = take_field(&cursor);
        if (!valid_filename(names[i]))
            goto invalid;
        for (size_t j = 0; j < i; ++j)
            if (strcmp(names[i], names[j]) == 0)
                goto invalid;
    }
    printf("Recursos publicados (%zu):\n", count);
    for (size_t i = 0; i < count; ++i)
        printf("  %s\n", names[i]);
    return;
invalid:
    printf("Erro: lista do DS invalida ou inesperada.\n");
}

typedef struct {
    const char *uid;
    const char *size;
    const char *label;
    const char *time;
    const char *status;
} Version;

static Version take_version(char **cursor)
{
    Version item;
    item.uid = take_field(cursor);
    item.size = take_field(cursor);
    item.label = take_field(cursor);
    item.time = take_field(cursor);
    item.status = take_field(cursor);
    return item;
}

static int available(const Version *item)
{
    return strcmp(item->status, "AVL") == 0;
}

static char *query_versions(UserSession *sess, const char *filename, size_t *count)
{
    char request[32], *reply;
    snprintf(request, sizeof(request), "VRS %s\n", filename);
    if (send_and_receive_tcp(sess->ds_ip, sess->ds_port, request, &reply) < 0)
        return NULL;
    if (reply_is(reply, "RVR", "NOK")) {
        printf("Nao existem versoes para %s.\n", filename);
    } else if (strncmp(reply, "RVR OK ", 7) != 0) {
        report_error(reply, "RVR");
    } else {
        size_t fields = split_reply(reply);
        if (fields < 7 || (fields - 2) % 5 != 0)
            goto invalid;
        *count = (fields - 2) / 5;
        char *cursor = reply + 7;
        for (size_t i = 0; i < *count; ++i) {
            Version item = take_version(&cursor);
            size_t size;
            if (!valid_uid(item.uid) || !parse_file_size(item.size, &size) ||
                !valid_label(item.label) ||
                (!available(&item) && strcmp(item.status, "NAV") != 0))
                goto invalid;
        }
        return reply; /* Uma so alocacao. Os campos estao na linha recebida. */
    }
    free(reply);
    return NULL;
invalid:
    printf("Erro: lista de versoes do DS invalida ou inesperada.\n");
    free(reply);
    return NULL;
}

void handle_versions(UserSession *sess, const char *filename)
{
    if (!valid_filename(filename)) {
        printf("Erro: filename invalido.\n");
        return;
    }
    size_t count;
    char *reply = query_versions(sess, filename, &count);
    if (!reply)
        return;
    printf("Versoes de %s (%zu):\n", filename, count);
    printf("UID     Tamanho(bytes)  Label                 Publicacao  Disponibilidade\n");
    char *cursor = reply + 7;
    for (size_t i = 0; i < count; ++i) {
        Version item = take_version(&cursor);
        printf("%s  %-14s  %-20s  %s  %s\n", item.uid, item.size,
               item.label, item.time, available(&item) ? "online (AVL)" : "offline (NAV)");
    }
    free(reply);
}

typedef struct {
    char ip[INET_ADDRSTRLEN];
    char port[6];
} PeerAddress;

/* WHR confirma se o anuncio e a sessao continuam disponiveis. */
static int query_peer(UserSession *sess, const char *filename, const char *uid, PeerAddress *peer)
{
    char request[48], reply[128];
    snprintf(request, sizeof(request), "WHR %s %s\n", filename, uid);
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port, request, reply, sizeof(reply)) < 0)
        return -1;
    if (reply_is(reply, "RWH", "NOK"))
        return 0;
    if (strncmp(reply, "RWH OK ", 7) != 0) {
        report_error(reply, "RWH");
        return -1;
    }
    if (split_reply(reply) == 4) {
        char *cursor = reply + 7;
        const char *ip = take_field(&cursor);
        struct in_addr address;
        if (inet_pton(AF_INET, ip, &address) == 1 && parse_port(cursor, peer->port)) {
            strcpy(peer->ip, ip);
            return 1;
        }
    }
    printf("Erro: localizacao do peer invalida.\n");
    return -1;
}

void handle_where(UserSession *sess, const char *filename, const char *uid)
{
    if (!valid_filename(filename) || !valid_uid(uid)) {
        printf("Erro: filename ou UID invalido.\n");
        return;
    }
    PeerAddress peer;
    int status = query_peer(sess, filename, uid, &peer);
    if (status > 0) {
        strcpy(sess->selected_file, filename);
        strcpy(sess->selected_uid, uid);
        printf("Peer %s para %s: %s:%s (selecionado para get).\n",
               uid, filename, peer.ip, peer.port);
    } else if (status == 0) {
        printf("O peer %s nao esta disponivel para %s.\n", uid, filename);
    }
}

void handle_get(UserSession *sess, const char *filename)
{
    if (!valid_filename(filename)) {
        printf("Erro: filename invalido.\n");
        return;
    }
    char uid[7] = "";
    if (strcmp(sess->selected_file, filename) == 0) {
        strcpy(uid, sess->selected_uid);
    } else {
        size_t count;
        char *reply = query_versions(sess, filename, &count);
        if (!reply)
            return;
        char *cursor = reply + 7;
        for (size_t i = 0; i < count; ++i) {
            Version item = take_version(&cursor);
            if (available(&item)) {
                strcpy(uid, item.uid);
                break;
            }
        }
        free(reply);
    }
    PeerAddress peer;
    int status = *uid ? query_peer(sess, filename, uid, &peer) : 0;
    if (status > 0)
        peer_download(peer.ip, peer.port, filename);
    else if (status == 0)
        printf("Nao existe um peer disponivel para %s. Consulta versions e usa where para escolher.\n",
               filename);
}

