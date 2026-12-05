#include "fields.h"

#include <stdio.h>
#include <string.h>

static int digit(char c)
{
    return c >= '0' && c <= '9';
}

static int ascii_alnum(char c)
{
    return digit(c) || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int name_char(char c)
{
    return ascii_alnum(c) || c == '-' || c == '_';
}

int valid_uid(const char *text)
{
    if (strlen(text) != 6)
        return 0;
    for (size_t i = 0; i < 6; ++i)
        if (!digit(text[i]))
            return 0;
    return 1;
}

int valid_password(const char *text)
{
    if (strlen(text) != 8)
        return 0;
    for (size_t i = 0; i < 8; ++i)
        if (!ascii_alnum(text[i]))
            return 0;
    return 1;
}

int valid_filename(const char *text)
{
    size_t length = strlen(text);
    if (length < 5 || length > NETBOX_FILENAME_MAX)
        return 0;

    /* Validation also guarantees the filename contains no path components. */
    size_t dot = length - 4;
    if (text[dot] != '.')
        return 0;
    for (size_t i = 0; i < dot; ++i)
        if (!name_char(text[i]))
            return 0;
    for (size_t i = dot + 1; i < length; ++i)
        if (!ascii_alnum(text[i]))
            return 0;
    return 1;
}

int valid_label(const char *text)
{
    size_t length = strlen(text);
    if (length == 0 || length > 20)
        return 0;
    for (size_t i = 0; i < length; ++i)
        if (!name_char(text[i]))
            return 0;
    return 1;
}

static int parse_decimal(const char *text, size_t limit, size_t *value)
{
    size_t parsed = 0;
    if (*text == '\0')
        return 0;
    for (; *text; ++text) {
        if (!digit(*text))
            return 0;
        size_t next = (size_t)(*text - '0');
        if (parsed > (limit - next) / 10)
            return 0;
        parsed = parsed * 10 + next;
    }
    *value = parsed;
    return 1;
}

int parse_file_size(const char *text, size_t *value)
{
    return strlen(text) <= 8 && parse_decimal(text, NETBOX_FILE_MAX, value);
}

int parse_port(const char *text, char port[6])
{
    size_t value;
    if (!parse_decimal(text, 65535, &value) || value == 0)
        return 0;
    snprintf(port, 6, "%u", (unsigned)value);
    return 1;
}
