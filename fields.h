#ifndef FIELDS_H
#define FIELDS_H

#include <stddef.h>

enum {
    NETBOX_FILENAME_MAX = 24,
    NETBOX_FILE_MAX = 10000000
};

int valid_uid(const char *text);
int valid_password(const char *text);
int valid_filename(const char *text);
int valid_label(const char *text);
int parse_file_size(const char *text, size_t *value);
int parse_port(const char *text, char port[6]);

#endif
