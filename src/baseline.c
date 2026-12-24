#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include "baseline.h"
#include "cli.h"
#include <openssl/sha.h>
#include <sys/stat.h>
#include <errno.h>
#include <ctype.h>

static int is_unsigned_decimal(const char *value)
{
    if (value == NULL || *value == '\0')
        return 0;

    for (size_t i = 0; value[i] != '\0'; i++)
    {
        if (value[i] < '0' || value[i] > '9')
            return 0;
    }

    return 1;
}

static int is_signed_decimal(const char *value)
{
    if (value == NULL || *value == '\0')
        return 0;

    if (*value == '-')
        value++;

    return is_unsigned_decimal(value);
}


FILE *create_baseline(const char *filename)
{
    FILE *ptr = fopen(filename, "w");
    if(ptr==NULL)
    {
        printf("Baseline File Creation Failed\n");
        return NULL;
    }
    return ptr;
}
int close_baseline(FILE *baseline)
{
if(baseline==NULL)
{
    printf("Baseline File Close Failed\n");
    return 0;
}
if(fclose(baseline)!=0)
{
    printf("Baseline File Close Failed\n");
    return 0;
}
return 1;
}

int save_baseline_entry(FILE *baseline, const char *filepath,
                        const unsigned char *hash,
                        const struct stat *meta)
{
    if (baseline == NULL || filepath == NULL ||
        hash == NULL || meta == NULL)
    {
        fprintf(stderr, "Baseline Entry Invalid\n");
        return 0;
    }

    if (strpbrk(filepath, "|\n\r") != NULL)
    {
        fprintf(stderr, "Unsupported Character in File Path: %s\n",
                filepath);
        return 0;
    }

    if (meta->st_size < 0)
    {
        fprintf(stderr, "Invalid File Size\n");
        return 0;
    }

    if (fprintf(baseline, "%s|", filepath) < 0)
        return 0;

    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
    {
        if (fprintf(baseline, "%02x", hash[i]) < 0)
            return 0;
    }

    if (fprintf(baseline, "|%jd|%o|%ju|%ju|%jd\n",
                (intmax_t)meta->st_size,
                (unsigned int)(meta->st_mode & 07777),
                (uintmax_t)meta->st_uid,
                (uintmax_t)meta->st_gid,
                (intmax_t)meta->st_mtime) < 0)
    {
        fprintf(stderr, "Baseline Entry Write Failed\n");
        return 0;
    }

    return 1;
}

int validate_baseline(FILE *baseline)
{
    if (baseline == NULL)
    {
        printf("Baseline Validation Failed\n");
        return 0;
    }

    rewind(baseline);

    char line[4096];
    int valid = 1;

  while (fgets(line, sizeof(line), baseline) != NULL)
{
    if (strchr(line, '\n') == NULL && !feof(baseline))
    {
        printf("Invalid Baseline Entry: Line Too Long\n");
        valid = 0;

        int ch;
        while ((ch = fgetc(baseline)) != '\n' && ch != EOF)
        {
            // Discard remaining characters
        }

        continue;
    }

    line[strcspn(line, "\n")] = '\0';
        int separators = 0;
        char *scan = line;

        while ((scan = strchr(scan, '|')) != NULL)
        {
            separators++;
            scan++;
        }

        if (separators != 6)
        {
            printf("Invalid Baseline Entry\n");
            valid = 0;
            continue;
        }

        // Validate path
        char *path_sep = strchr(line, '|');

        if (path_sep == NULL || path_sep == line)
        {
            printf("Invalid Baseline Path\n");
            valid = 0;
            continue;
        }

        *path_sep = '\0';

        // Validate hash
        char *hash = path_sep + 1;
        char *size_sep = strchr(hash, '|');

        if (size_sep == NULL || size_sep == hash)
        {
            printf("Invalid Baseline Hash\n");
            valid = 0;
            continue;
        }

        *size_sep = '\0';

        if (strlen(hash) != SHA256_DIGEST_LENGTH * 2)
        {
            printf("Invalid Baseline Hash\n");
            valid = 0;
            continue;
        }

        int hash_valid = 1;

        for (int i = 0; i < SHA256_DIGEST_LENGTH * 2; i++)
        {
            if (!isxdigit((unsigned char)hash[i]))
            {
                hash_valid = 0;
                break;
            }
        }

        if (!hash_valid)
        {
            printf("Invalid Baseline Hash\n");
            valid = 0;
            continue;
        }

        char *endptr;

        // Validate file size
        char *size = size_sep + 1;
        char *perm_sep = strchr(size, '|');

        if (perm_sep == NULL || perm_sep == size)
        {
            printf("Invalid Baseline Size\n");
            valid = 0;
            continue;
        }

        *perm_sep = '\0';

        errno = 0;
        intmax_t file_size = strtoimax(size, &endptr, 10);

        if (!is_unsigned_decimal(size) || errno == ERANGE || endptr == size ||
            *endptr != '\0' || file_size < 0)
        {
            printf("Invalid Baseline Size\n");
            valid = 0;
            continue;
        }

        // Validate permissions
        char *permissions = perm_sep + 1;
        char *uid_sep = strchr(permissions, '|');

        if (uid_sep == NULL || uid_sep == permissions)
        {
            printf("Invalid Baseline Permissions\n");
            valid = 0;
            continue;
        }

        *uid_sep = '\0';

        int perm_valid = 1;

        for (size_t i = 0; permissions[i] != '\0'; i++)
        {
            if (permissions[i] < '0' || permissions[i] > '7')
            {
                perm_valid = 0;
                break;
            }
        }

        errno = 0;
        unsigned long mode = strtoul(permissions, &endptr, 8);

        if (!perm_valid || errno == ERANGE ||
            endptr == permissions || *endptr != '\0' ||
            mode > 07777)
        {
            printf("Invalid Baseline Permissions\n");
            valid = 0;
            continue;
        }

        // Validate UID
        char *uid = uid_sep + 1;
        char *gid_sep = strchr(uid, '|');

        if (gid_sep == NULL || gid_sep == uid)
        {
            printf("Invalid Baseline UID\n");
            valid = 0;
            continue;
        }

        *gid_sep = '\0';

        if (!is_unsigned_decimal(uid))
        {
            printf("Invalid Baseline UID\n");
            valid = 0;
            continue;
        }

        errno = 0;
        uintmax_t owner = strtoumax(uid, &endptr, 10);

        if (errno == ERANGE || endptr == uid || *endptr != '\0')
        {
            printf("Invalid Baseline UID\n");
            valid = 0;
            continue;
        }

        // Validate GID
        char *gid = gid_sep + 1;
        char *mtime_sep = strchr(gid, '|');

        if (mtime_sep == NULL || mtime_sep == gid)
        {
            printf("Invalid Baseline GID\n");
            valid = 0;
            continue;
        }

        *mtime_sep = '\0';

        if (!is_unsigned_decimal(gid))
        {
            printf("Invalid Baseline GID\n");
            valid = 0;
            continue;
        }

        errno = 0;
        uintmax_t group = strtoumax(gid, &endptr, 10);

        if (errno == ERANGE || endptr == gid || *endptr != '\0')
        {
            printf("Invalid Baseline GID\n");
            valid = 0;
            continue;
        }

        // Validate modification time
        char *mtime = mtime_sep + 1;

        if (mtime[0] == '\0')
        {
            printf("Invalid Baseline Modification Time\n");
            valid = 0;
            continue;
        }

        errno = 0;
        (void)strtoimax(mtime, &endptr, 10);

        if (!is_signed_decimal(mtime) || errno == ERANGE || endptr == mtime || *endptr != '\0')
        {
            printf("Invalid Baseline Modification Time\n");
            valid = 0;
            continue;
        }

        (void)file_size;
        (void)mode;
        (void)owner;
        (void)group;
    }

    if (ferror(baseline))
    {
        printf("Baseline Read Error\n");
        valid = 0;
    }

    rewind(baseline);
    return valid;
}


void read_baseline(FILE *baseline, const char *filepath,
                   const unsigned char *hash, const struct stat *meta,
                   ScanStats *stats)
{
    if (baseline == NULL || hash == NULL || filepath == NULL || meta == NULL || stats == NULL)
    {
        printf("Baseline File Read Failed\n");
        return;
    }

    char line[4096];
    char current_hash[SHA256_DIGEST_LENGTH * 2 + 1];

    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
    {
        sprintf(&current_hash[i * 2], "%02x", hash[i]);
    }

    current_hash[SHA256_DIGEST_LENGTH * 2] = '\0';

    int found = 0;
    int status_counted = 0;

    rewind(baseline);

    while (fgets(line, sizeof(line), baseline) != NULL)
    {
        line[strcspn(line, "\n")] = '\0';

        char *separator = strchr(line, '|');

        if (separator == NULL)
        {
            printf("Invalid Baseline Entry\n");
            continue;
        }

        *separator = '\0';
        char *stored_hash = separator + 1;

        char *size_separator = strchr(stored_hash, '|');
        if (size_separator == NULL)
        {
            printf("Invalid Baseline Entry\n");
            continue;
        }

        *size_separator = '\0';
        char *stored_size = size_separator + 1;

        char *perm_separator = strchr(stored_size, '|');
        if (perm_separator == NULL)
        {
            printf("Invalid Baseline Entry\n");
            continue;
        }

        *perm_separator = '\0';
        char *stored_perm = perm_separator + 1;

        char *uid_separator = strchr(stored_perm, '|');
        if (uid_separator == NULL)
        {
            printf("Invalid Baseline Entry\n");
            continue;
        }

        *uid_separator = '\0';
        char *stored_uid = uid_separator + 1;

        char *gid_separator = strchr(stored_uid, '|');
        if (gid_separator == NULL)
        {
            printf("Invalid Baseline Entry\n");
            continue;
        }

        *gid_separator = '\0';
        char *stored_gid = gid_separator + 1;

        char *mtime_separator = strchr(stored_gid, '|');
        if (mtime_separator == NULL)
        {
            printf("Invalid Baseline Entry\n");
            continue;
        }

        *mtime_separator = '\0';
        char *stored_mtime = mtime_separator + 1;

        if (strlen(stored_hash) != SHA256_DIGEST_LENGTH * 2)
        {
            printf("Invalid Baseline Hash\n");
            continue;
        }

        int valid_hash = 1;

        for (int i = 0; i < SHA256_DIGEST_LENGTH * 2; i++)
        {
            if (!isxdigit((unsigned char)stored_hash[i]))
            {
                valid_hash = 0;
                break;
            }
        }

        if (valid_hash == 0)
        {
            printf("Invalid Baseline Hash\n");
            continue;
        }

        char *endptr;

        errno = 0;
        intmax_t stored_file_size = strtoimax(stored_size, &endptr, 10);

        if (errno == ERANGE || stored_size[0] == '\0' ||
            endptr == stored_size || *endptr != '\0' ||
            stored_file_size < 0)
        {
            printf("Invalid Baseline Size\n");
            continue;
        }

        errno = 0;
        unsigned long stored_permissions = strtoul(stored_perm, &endptr, 8);

        if (errno == ERANGE || stored_perm[0] == '\0' ||
            endptr == stored_perm || *endptr != '\0' ||
            stored_permissions > 07777)
        {
            printf("Invalid Baseline Permissions\n");
            continue;
        }

        errno = 0;
        uintmax_t stored_owner = strtoumax(stored_uid, &endptr, 10);

        if (errno == ERANGE || stored_uid[0] == '\0' ||
            endptr == stored_uid || *endptr != '\0')
        {
            printf("Invalid Baseline UID\n");
            continue;
        }

        errno = 0;
        uintmax_t stored_group = strtoumax(stored_gid, &endptr, 10);

        if (errno == ERANGE || stored_gid[0] == '\0' ||
            endptr == stored_gid || *endptr != '\0')
        {
            printf("Invalid Baseline GID\n");
            continue;
        }

        errno = 0;
        intmax_t stored_modified = strtoimax(stored_mtime, &endptr, 10);

        if (errno == ERANGE || stored_mtime[0] == '\0' ||
            endptr == stored_mtime || *endptr != '\0')
        {
            printf("Invalid Baseline Modification Time\n");
            continue;
        }

        if (strcmp(line, filepath) == 0)
        {
            found = 1;

            if (status_counted == 0)
            {
                if (strcmp(stored_hash, current_hash) == 0 &&
                    stored_file_size == (intmax_t)meta->st_size &&
                    stored_permissions == (unsigned long)(meta->st_mode & 07777) &&
                    stored_owner == (uintmax_t)meta->st_uid &&
                    stored_group == (uintmax_t)meta->st_gid &&
                    stored_modified == (intmax_t)meta->st_mtime)
                {
                    printf("%sFile: %s : UNCHANGED%s\n", COLOR_GREEN, filepath, COLOR_RESET);
                    stats->unchanged++;
                }
                else
                {
                    printf("%sFile: %s : MODIFIED%s\n", COLOR_RED, filepath, COLOR_RESET);
                    stats->modified++;
                }

                status_counted = 1;
            }
        }
    }

    if (ferror(baseline))
    {
        printf("Baseline Read Error\n");
        return;
    }

    if (found == 0)
    {
        printf("%sFile: %s : NEW FILE%s\n", COLOR_YELLOW, filepath, COLOR_RESET);
        stats->new_files++;
    }
}

void check_deleted_files(FILE *baseline, const char *directory, ScanStats *stats)
{
    if (baseline == NULL || directory == NULL || stats == NULL)
    {
        printf("Deleted File Check Failed\n");
        return;
    }

    rewind(baseline);

    size_t dir_len = strlen(directory);

    if (dir_len > 1 && directory[dir_len - 1] == '/')
    {
        dir_len--;
    }

    char line[4096];

    while (fgets(line, sizeof(line), baseline) != NULL)
    {
        line[strcspn(line, "\n")] = '\0';

        char *separator = strchr(line, '|');

        if (separator == NULL)
        {
            printf("Invalid Baseline Entry\n");
            continue;
        }

        *separator = '\0';

        char *stored_hash = separator + 1;
        char *size_separator = strchr(stored_hash, '|');

        if (size_separator == NULL)
        {
            printf("Invalid Baseline Entry\n");
            continue;
        }

        *size_separator = '\0';

        if (strlen(stored_hash) != SHA256_DIGEST_LENGTH * 2)
        {
            printf("Invalid Baseline Hash\n");
            continue;
        }

        int valid_hash = 1;

        for (int i = 0; i < SHA256_DIGEST_LENGTH * 2; i++)
        {
            if (!isxdigit((unsigned char)stored_hash[i]))
            {
                valid_hash = 0;
                break;
            }
        }

        if (valid_hash == 0)
        {
            printf("Invalid Baseline Hash\n");
            continue;
        }

        if (strncmp(line, directory, dir_len) != 0 || line[dir_len] != '/')
        {
            continue;
        }

        struct stat var;

        if (stat(line, &var) == -1 && errno == ENOENT)
        {
            printf("%sFile: %s : DELETED%s\n", COLOR_RED, line, COLOR_RESET);
            stats->deleted++;
        }
    }
    if (ferror(baseline))
{
    printf("Baseline Read Error\n");
    return;
}
}

int generate_report(const char *filename)
{
    if (filename == NULL)
    {
        printf("%sInvalid Report Filename%s\n", COLOR_RED, COLOR_RESET);
        return 0;
    }

    FILE *baseline = fopen(filename, "r");

    if (baseline == NULL)
    {
        printf("%sReport File Open Failed%s\n", COLOR_RED, COLOR_RESET);
        return 0;
    }

    if (validate_baseline(baseline) == 0)
    {
        printf("%sReport Aborted: Invalid Baseline%s\n", COLOR_RED, COLOR_RESET);
        fclose(baseline);
        return 0;
    }

    char line[4096];
    unsigned long file_count = 0;

    printf("\n%s+==============================================================+%s\n",
           COLOR_CYAN, COLOR_RESET);
    printf("%s|                  FIM BASELINE REPORT                         |%s\n",
           COLOR_CYAN, COLOR_RESET);
    printf("%s+==============================================================+%s\n",
           COLOR_CYAN, COLOR_RESET);

    rewind(baseline);

    while (fgets(line, sizeof(line), baseline) != NULL)
    {
        line[strcspn(line, "\n")] = '\0';

        char *saveptr = NULL;

        char *path = strtok_r(line, "|", &saveptr);
        char *hash = strtok_r(NULL, "|", &saveptr);
        char *size = strtok_r(NULL, "|", &saveptr);
        char *permissions = strtok_r(NULL, "|", &saveptr);
        char *uid = strtok_r(NULL, "|", &saveptr);
        char *gid = strtok_r(NULL, "|", &saveptr);
        char *mtime = strtok_r(NULL, "|", &saveptr);

        if (path == NULL || hash == NULL || size == NULL ||
            permissions == NULL || uid == NULL ||
            gid == NULL || mtime == NULL)
        {
            printf("%sReport Entry Read Failed%s\n", COLOR_RED, COLOR_RESET);
            fclose(baseline);
            return 0;
        }

        file_count++;

        printf("\n%s+--------------------------------------------------------------+%s\n",
               COLOR_BLUE, COLOR_RESET);
        printf("%s| FILE %-54lu |%s\n",
               COLOR_BLUE, file_count, COLOR_RESET);
        printf("%s+--------------------------------------------------------------+%s\n",
               COLOR_BLUE, COLOR_RESET);

        printf("%sPath          :%s %s\n", COLOR_CYAN, COLOR_RESET, path);
        printf("%sSHA-256       :%s %s\n", COLOR_CYAN, COLOR_RESET, hash);
        printf("%sFile Size     :%s %s bytes\n", COLOR_CYAN, COLOR_RESET, size);
        unsigned long permission_value = strtoul(permissions, NULL, 8);
        printf("%sPermissions   :%s %04lo\n",
               COLOR_CYAN, COLOR_RESET, permission_value);
        printf("%sOwner UID     :%s %s\n", COLOR_CYAN, COLOR_RESET, uid);
        printf("%sGroup GID     :%s %s\n", COLOR_CYAN, COLOR_RESET, gid);
        char *time_end = NULL;
        errno = 0;
        intmax_t timestamp = strtoimax(mtime, &time_end, 10);
        time_t modified_time = (time_t)timestamp;
        struct tm time_info;
        char formatted_time[64];

        if (errno != ERANGE && time_end != mtime &&
            *time_end == '\0' &&
            (intmax_t)modified_time == timestamp &&
            localtime_r(&modified_time, &time_info) != NULL &&
            strftime(formatted_time, sizeof(formatted_time),
                     "%Y-%m-%d %H:%M:%S %Z", &time_info) > 0)
        {
            printf("%sModified Time :%s %s\n",
                   COLOR_CYAN, COLOR_RESET, formatted_time);
        }
        else
        {
            printf("%sModified Time :%s %s (Unix Timestamp)\n",
                   COLOR_CYAN, COLOR_RESET, mtime);
        }
    }

    if (ferror(baseline))
    {
        printf("%sReport Read Error%s\n", COLOR_RED, COLOR_RESET);
        fclose(baseline);
        return 0;
    }

    printf("\n%s+==============================================================+%s\n",
           COLOR_CYAN, COLOR_RESET);
    printf("%s| TOTAL BASELINE FILES : %-36lu |%s\n",
           COLOR_CYAN, file_count, COLOR_RESET);
    printf("%s|                 REPORT COMPLETED                             |%s\n",
           COLOR_GREEN, COLOR_RESET);
    printf("%s+==============================================================+%s\n",
           COLOR_CYAN, COLOR_RESET);

    fclose(baseline);
    return 1;
}
