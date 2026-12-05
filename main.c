#define _POSIX_C_SOURCE 200809L
#include "peer.h"
#include "protocol.h"

#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum Command {
    LOGIN, LOGOUT, UNREGISTER, PUBLISH, REMOVE, LIST, VERSIONS, WHERE, GET, EXIT
};

static const struct {
    const char *name;
    const char *usage;
    size_t fields;
    enum Command command;
} commands[] = {
    {"login",      "login UID password",     3, LOGIN},
    {"logout",     "logout",                 1, LOGOUT},
    {"unregister", "unregister",             1, UNREGISTER},
    {"publish",    "publish filename label", 3, PUBLISH},
    {"remove",     "remove filename",        2, REMOVE},
    {"list",       "list",                   1, LIST},
    {"versions",   "versions filename",      2, VERSIONS},
    {"where",      "where filename UID",     3, WHERE},
    {"get",        "get filename",           2, GET},
    {"exit",       "exit",                   1, EXIT}
};

static void usage(const char *program)
{
    fprintf(stderr, "Usage: %s -m peerport [-n DSIP] [-p DSport]\n", program);
}

static int parse_options(int argc, char **argv, UserSession *session)
{
    strcpy(session->ds_ip, "193.136.138.142");
    strcpy(session->ds_port, "59000");
    int option;
    struct in_addr address;
    while ((option = getopt(argc, argv, "m:n:p:")) != -1) {
        switch (option) {
        case 'm':
            if (!parse_port(optarg, session->peerport)) {
                fprintf(stderr, "Error: peer port must be between 1 and 65535.\n");
                return 0;
            }
            break;
        case 'p':
            if (!parse_port(optarg, session->ds_port)) {
                fprintf(stderr, "Error: directory server port must be between 1 and 65535.\n");
                return 0;
            }
            break;
        case 'n':
            if (inet_pton(AF_INET, optarg, &address) != 1) {
                fprintf(stderr, "Error: directory server address must be valid IPv4.\n");
                return 0;
            }
            strcpy(session->ds_ip, optarg);
            break;
        default:
            usage(argv[0]);
            return 0;
        }
    }
    if (!session->peerport[0] || optind != argc) {
        usage(argv[0]);
        return 0;
    }
    return 1;
}

static int dispatch(UserSession *session, const char *fields[], size_t count)
{
    if (count == 0)
        return 0;
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i) {
        if (strcmp(fields[0], commands[i].name) != 0)
            continue;
        if (count != commands[i].fields) {
            printf("Usage: %s\n", commands[i].usage);
            return 0;
        }
        switch (commands[i].command) {
        case LOGIN: handle_login(session, fields[1], fields[2]); break;
        case LOGOUT: handle_logout(session); break;
        case UNREGISTER: handle_unregister(session); break;
        case PUBLISH: handle_publish(session, fields[1], fields[2]); break;
        case REMOVE: handle_remove(session, fields[1]); break;
        case LIST: handle_list(session); break;
        case VERSIONS: handle_versions(session, fields[1]); break;
        case WHERE: handle_where(session, fields[1], fields[2]); break;
        case GET: handle_get(session, fields[1]); break;
        case EXIT:
            if (session->logged_in)
                printf("Log out before exiting.\n");
            else
                return 1;
            break;
        }
        return 0;
    }
    printf("Unknown command. Commands:");
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i)
        printf(" %s", commands[i].name);
    putchar('\n');
    return 0;
}

static int run_cli(UserSession *session)
{
    char line[256];
    for (;;) {
        printf("> ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) {
            if (ferror(stdin))
                perror("Error reading command");
            if (session->logged_in)
                fprintf(stderr, "Input closed before the directory server session ended.\n");
            return ferror(stdin) || session->logged_in ? EXIT_FAILURE : EXIT_SUCCESS;
        }
        if (strlen(line) == sizeof(line) - 1 && !strchr(line, '\n')) {
            int next;
            while ((next = getchar()) != '\n' && next != EOF) {}
            printf("Error: command is too long.\n");
            continue;
        }
        const char *fields[4];
        size_t count = 0;
        char *rest;
        for (char *word = strtok_r(line, " \t\r\n", &rest);
             word && count < 4; word = strtok_r(NULL, " \t\r\n", &rest))
            fields[count++] = word;
        if (dispatch(session, fields, count))
            return EXIT_SUCCESS;
    }
}

int main(int argc, char **argv)
{
    ShareStore shares;
    UserSession session = {.shares = &shares};
    if (!parse_options(argc, argv, &session))
        return EXIT_FAILURE;

    /* A closed TCP connection should cause EPIPE instead of terminating the process. */
    struct sigaction action = {.sa_handler = SIG_IGN};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGPIPE, &action, NULL) < 0) {
        perror("Error configuring SIGPIPE");
        return EXIT_FAILURE;
    }
    if (shares_init(&shares) != 0) {
        fprintf(stderr, "Error initializing local publications.\n");
        return EXIT_FAILURE;
    }
    PeerServer server;
    if (peer_start(&server, &shares, session.peerport) < 0) {
        perror("Error starting the peer TCP server");
        shares_destroy(&shares);
        return EXIT_FAILURE;
    }

    printf("NetBoX - DS: %s:%s | Peer TCP port: %s\n",
           session.ds_ip, session.ds_port, session.peerport);
    /* Commands use the session sequentially. The server runs on its own thread. */
    int result = run_cli(&session);
    peer_stop(&server);
    shares_destroy(&shares);
    return result;
}
