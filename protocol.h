#ifndef PROTOCOL_H
#define PROTOCOL_H

#include "fields.h"
#include "shares.h"

typedef struct {
    int logged_in;
    char uid[7];
    char password[9];
    char peerport[6];
    char ds_ip[16];
    char ds_port[6];
    ShareStore *shares;
    char selected_file[NETBOX_FILENAME_MAX + 1];
    char selected_uid[7];
} UserSession;

void handle_login(UserSession *sess, const char *uid, const char *password);
void handle_logout(UserSession *sess);
void handle_unregister(UserSession *sess);
void handle_publish(UserSession *sess, const char *filename, const char *label);
void handle_remove(UserSession *sess, const char *filename);
void handle_list(UserSession *sess);
void handle_versions(UserSession *sess, const char *filename);
void handle_where(UserSession *sess, const char *filename, const char *uid);
void handle_get(UserSession *sess, const char *filename);

#endif
