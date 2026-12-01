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
    fprintf(stderr, "Uso: %s -m peerport [-n DSIP] [-p DSport]\n", program);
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
                fprintf(stderr, "Erro: peerport deve estar entre 1 e 65535.\n");
                return 0;
            }
            break;
        case 'p':
            if (!parse_port(optarg, session->ds_port)) {
                fprintf(stderr, "Erro: DSport deve estar entre 1 e 65535.\n");
                return 0;
            }
            break;
        case 'n':
            if (inet_pton(AF_INET, optarg, &address) != 1) {
                fprintf(stderr, "Erro: DSIP deve ser um endereco IPv4 valido.\n");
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
            printf("Uso: %s\n", commands[i].usage);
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
                printf("Faz logout antes de sair.\n");
            else
                return 1;
            break;
        }
        return 0;
    }
    printf("Comando desconhecido. Comandos:");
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
                perror("Erro ao ler o comando");
            if (session->logged_in)
                fprintf(stderr, "Entrada terminada: a sessao no DS nao foi encerrada.\n");
            return ferror(stdin) || session->logged_in ? EXIT_FAILURE : EXIT_SUCCESS;
        }
        if (strlen(line) == sizeof(line) - 1 && !strchr(line, '\n')) {
            int next;
            while ((next = getchar()) != '\n' && next != EOF) {}
            printf("Erro: comando demasiado longo.\n");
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

    /* Uma ligacao TCP fechada deve produzir EPIPE em vez de matar o processo. */
    struct sigaction action = {.sa_handler = SIG_IGN};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGPIPE, &action, NULL) < 0) {
        perror("Erro: configurar SIGPIPE");
        return EXIT_FAILURE;
    }
    if (shares_init(&shares) != 0) {
        fprintf(stderr, "Erro: inicializar publicacoes locais.\n");
        return EXIT_FAILURE;
    }
    PeerServer server;
    if (peer_start(&server, &shares, session.peerport) < 0) {
        perror("Erro: abrir servidor TCP de peers");
        shares_destroy(&shares);
        return EXIT_FAILURE;
    }

    printf("NetBoX - DS: %s:%s | Porto TCP de peers: %s\n",
           session.ds_ip, session.ds_port, session.peerport);
    /* Os comandos usam a sessao em serie; o servidor vive na sua propria thread. */
    int result = run_cli(&session);
    peer_stop(&server);
    shares_destroy(&shares);
    return result;
}
