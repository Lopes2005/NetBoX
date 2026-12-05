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

/* Compare the entire message, including required spaces and the final newline. */
static int reply_is(const char *reply, const char *opcode, const char *status) {
    char expected[16];
    snprintf(expected, sizeof(expected), "%s %s\n", opcode, status);
    return strcmp(reply, expected) == 0;
}

static void report_error(const char *reply, const char *opcode) {
    if (reply_is(reply, opcode, "ERR"))
        printf("Error: the directory server rejected the request syntax or parameters.\n");
    else if (strcmp(reply, "ERR\n") == 0)
        printf("Error: the directory server did not recognize the protocol message.\n");
    else
        printf("Error: invalid or unexpected directory server reply. Operation unconfirmed.\n");
}

void handle_login(UserSession *sess, const char *uid, const char *password) {
    char request[128], reply[128];
    if (sess->logged_in) {
        printf("Already signed in as UID %s.\n", sess->uid);
        return;
    }
    if (!valid_uid(uid) || !valid_password(password)) {
        printf("Error: UID must have 6 digits and password must have 8 ASCII alphanumeric characters.\n");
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
            printf("Registered a new user and signed in.\n");
        else printf("Signed in.\n");
    } else if (reply_is(reply, "RLI", "NOK")) {
        printf("Error: incorrect password.\n");
    } else report_error(reply, "RLI");
}

void handle_logout(UserSession *sess) {
    char request[128], reply[128];
    if (!sess->logged_in) {
        printf("Error: sign in first.\n");
        return;
    }
    /* Sharing stays suspended even if the sign-out reply is lost. */
    shares_pause(sess->shares);
    printf("Local sharing suspended.\n");
    snprintf(request, sizeof(request), "LOU %s %s\n", sess->uid, sess->password);
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port, request, reply, sizeof(reply)) < 0) {
        printf("Directory server sign-out unconfirmed. You can retry logout.\n");
        return;
    }
    if (reply_is(reply, "RLO", "OK")) {
        clear_session(sess); 
        printf("Signed out.\n");
    } else if (reply_is(reply, "RLO", "NLG")) {
        clear_session(sess);
        printf("Error: the directory server had no active session for this user.\n");
    } else if (reply_is(reply, "RLO", "UNR")) {
        clear_session(sess);
        printf("Error: user is not registered with the directory server.\n");
    } else if (reply_is(reply, "RLO", "WRP")) {
        printf("Error: incorrect password. Sign-out failed.\n");
    } else report_error(reply, "RLO");
}

void handle_unregister(UserSession *sess) {
    char request[128], reply[128];
    if (!sess->logged_in) {
        printf("Error: sign in first.\n");
        return;
    }
    shares_pause(sess->shares);
    printf("Local sharing suspended.\n");
    snprintf(request, sizeof(request), "UNR %s %s\n", sess->uid, sess->password);
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port, request, reply, sizeof(reply)) < 0) {
        printf("Account removal unconfirmed. You can retry unregister.\n");
        return;
    }
    if (reply_is(reply, "RUR", "OK")) {
        shares_forget(sess->shares);
        clear_session(sess);
        printf("Removed the account and signed out.\n");
    } else if (reply_is(reply, "RUR", "NOK")) {
        clear_session(sess);
        printf("Error: user was not signed in. Account was not removed.\n");
    } else if (reply_is(reply, "RUR", "UNR")) {
        shares_forget(sess->shares);
        clear_session(sess);
        printf("Error: user is not registered with the directory server.\n");
    } else if (reply_is(reply, "RUR", "WRP")) {
        printf("Error: incorrect password. Account was not removed.\n");
    } else report_error(reply, "RUR");
}

void handle_publish(UserSession *sess, const char *filename, const char *label) {
    size_t size;
    char request[128], reply[128];
    int length;

    if (!sess->logged_in) {
        printf("Error: sign in first.\n");
        return;
    }
    if (!valid_filename(filename)) {
        printf("Error: invalid filename (at most 24 characters with a 3-character extension).\n");
        return;
    }
    if (!valid_label(label)) {
        printf("Error: invalid label (1–20 ASCII letters, digits, hyphens or underscores).\n");
        return;
    }

    SharedFile *file = shares_prepare(filename, &size);
    if (!file) {
        perror("Error preparing the local file");
        return;
    }

    length = snprintf(request, sizeof(request),
                      "PUB %s %s %s %zu %s\n",
                      sess->uid, sess->password, filename,
                      size, label);
    if (length < 0 || (size_t)length >= sizeof(request)) {
        free(file);
        printf("Error: could not build the PUB request.\n");
        return;
    }
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port,
                             request, reply, sizeof(reply)) < 0) {
        free(file);
        printf("Directory server publication unconfirmed.\n");
        return;
    }

    if (reply_is(reply, "RPB", "OK")) {
        shares_confirm(sess->shares, file);
        printf("File published.\n");
        return;
    }
    free(file);
    if (reply_is(reply, "RPB", "NOK"))
        printf("Error: the directory server could not publish the file.\n");
    else if (reply_is(reply, "RPB", "NLG")) {
        clear_session(sess);
        printf("Error: the user has no active directory server session.\n");
    } else if (reply_is(reply, "RPB", "UNR")) {
        clear_session(sess);
        printf("Error: user is not registered with the directory server.\n");
    } else if (reply_is(reply, "RPB", "WRP"))
        printf("Error: incorrect password.\n");
    else
        report_error(reply, "RPB");
}

void handle_remove(UserSession *sess, const char *filename) {
    char request[128], reply[128];
    int length;

    if (!sess->logged_in) {
        printf("Error: sign in first.\n");
        return;
    }
    if (!valid_filename(filename)) {
        printf("Error: invalid filename (at most 24 characters with a 3-character extension).\n");
        return;
    }

    /* Local withdrawal is independent of disk state and the UDP reply. */
    length = snprintf(request, sizeof(request), "REM %s %s %s\n",
                      sess->uid, sess->password, filename);
    if (length < 0 || (size_t)length >= sizeof(request)) {
        printf("Error: could not build the REM request.\n");
        return;
    }
    shares_remove(sess->shares, filename);
    printf("File unavailable for local sharing.\n");
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port,
                             request, reply, sizeof(reply)) < 0) {
        printf("Directory server removal unconfirmed. You can retry remove.\n");
        return;
    }

    if (reply_is(reply, "RRM", "OK")) {
        printf("Publication removed.\n");
    } else if (reply_is(reply, "RRM", "NOK")) {
        printf("Error: this user did not publish the file.\n");
    } else if (reply_is(reply, "RRM", "NLG")) {
        clear_session(sess);
        printf("Error: the user has no active directory server session.\n");
    } else if (reply_is(reply, "RRM", "UNR")) {
        clear_session(sess);
        printf("Error: user is not registered with the directory server.\n");
    } else if (reply_is(reply, "RRM", "WRP"))
        printf("Error: incorrect password.\n");
    else
        report_error(reply, "RRM");
}

/* Validate the line first, then replace separators with NUL. */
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

/* Use only after validating the field count. */
static char *take_field(char **cursor)
{
    char *field = *cursor;
    *cursor += strlen(field) + 1;
    return field;
}

void handle_list(UserSession *sess)
{
    enum { MAX_NAMES = 50 };
    /* RLS OK plus a name and space per entry, a newline and NUL. */
    char reply[8 + MAX_NAMES * (1 + NETBOX_FILENAME_MAX)];
    if (send_and_receive_udp(sess->ds_ip, sess->ds_port, "LST\n", reply, sizeof(reply)) < 0)
        return;
    if (reply_is(reply, "RLS", "NOK")) {
        printf("No published files.\n");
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
    printf("Published files (%zu):\n", count);
    for (size_t i = 0; i < count; ++i)
        printf("  %s\n", names[i]);
    return;
invalid:
    printf("Error: invalid or unexpected file list from the directory server.\n");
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
        printf("No versions found for %s.\n", filename);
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
        return reply; /* Single allocation. The fields point into the received line. */
    }
    free(reply);
    return NULL;
invalid:
    printf("Error: invalid or unexpected version list from the directory server.\n");
    free(reply);
    return NULL;
}

void handle_versions(UserSession *sess, const char *filename)
{
    if (!valid_filename(filename)) {
        printf("Error: invalid filename.\n");
        return;
    }
    size_t count;
    char *reply = query_versions(sess, filename, &count);
    if (!reply)
        return;
    printf("Versions of %s (%zu):\n", filename, count);
    printf("UID     Size (bytes)    Label                 Published   Availability\n");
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

/* WHR checks whether the publication and session are still available. */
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
    printf("Error: invalid peer location.\n");
    return -1;
}

void handle_where(UserSession *sess, const char *filename, const char *uid)
{
    if (!valid_filename(filename) || !valid_uid(uid)) {
        printf("Error: invalid filename or UID.\n");
        return;
    }
    PeerAddress peer;
    int status = query_peer(sess, filename, uid, &peer);
    if (status > 0) {
        strcpy(sess->selected_file, filename);
        strcpy(sess->selected_uid, uid);
        printf("Peer %s for %s: %s:%s (selected for get).\n",
               uid, filename, peer.ip, peer.port);
    } else if (status == 0) {
        printf("Peer %s is unavailable for %s.\n", uid, filename);
    }
}

void handle_get(UserSession *sess, const char *filename)
{
    if (!valid_filename(filename)) {
        printf("Error: invalid filename.\n");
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
        printf("No peer available for %s. Use versions to list peers and where to choose one.\n",
               filename);
}

