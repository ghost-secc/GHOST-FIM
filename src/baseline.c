#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include "baseline.h"
#include <openssl/sha.h>
#include <sys/stat.h>
#include <errno.h>
#include <ctype.h>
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
    if (baseline == NULL || filepath == NULL || hash == NULL || meta == NULL)
    {
        printf("Baseline Entry Invalid\n");
        return 0;
    }

    // Write file path
    if (fprintf(baseline, "%s|", filepath) < 0)
    {
        printf("Baseline Path Write Failed\n");
        return 0;
    }

    // Write SHA-256 hash
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
    {
        if (fprintf(baseline, "%02x", hash[i]) < 0)
        {
            printf("Baseline Hash Write Failed\n");
            return 0;
        }
    }

    // Write file size
    if (fprintf(baseline, "|%ld", (long)meta->st_size) < 0)
    {
        printf("Baseline Size Write Failed\n");
        return 0;
    }
// Save file permissions
if (fprintf(baseline, "|%o", (unsigned int)(meta->st_mode & 07777)) < 0)
{
    printf("Baseline Permission Write Failed\n");
    return 0;
}

// Save owner UID
if (fprintf(baseline, "|%u", (unsigned int)meta->st_uid) < 0)
{
    printf("Baseline UID Write Failed\n");
    return 0;
}

// Save group GID
if (fprintf(baseline, "|%u", (unsigned int)meta->st_gid) < 0)
{
    printf("Baseline GID Write Failed\n");
    return 0;
}

// Save modification time
if (fprintf(baseline, "|%ld", (long)meta->st_mtime) < 0)
{
    printf("Baseline Modification Time Write Failed\n");
    return 0;
}

    // Write newline
    if (fprintf(baseline, "\n") < 0)
    {
        printf("Baseline Newline Write Failed\n");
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
        long file_size = strtol(size, &endptr, 10);

        if (errno == ERANGE || endptr == size ||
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

        if (uid[0] < '0' || uid[0] > '9')
        {
            printf("Invalid Baseline UID\n");
            valid = 0;
            continue;
        }

        errno = 0;
        unsigned long owner = strtoul(uid, &endptr, 10);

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

        if (gid[0] < '0' || gid[0] > '9')
        {
            printf("Invalid Baseline GID\n");
            valid = 0;
            continue;
        }

        errno = 0;
        unsigned long group = strtoul(gid, &endptr, 10);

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
        (void)strtol(mtime, &endptr, 10);

        if (errno == ERANGE || endptr == mtime || *endptr != '\0')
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
                   const unsigned char *hash, const struct stat *meta)
{
    if (baseline == NULL || hash == NULL || filepath == NULL || meta == NULL)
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
        long stored_file_size = strtol(stored_size, &endptr, 10);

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
        unsigned long stored_owner = strtoul(stored_uid, &endptr, 10);

        if (errno == ERANGE || stored_uid[0] == '\0' ||
            endptr == stored_uid || *endptr != '\0')
        {
            printf("Invalid Baseline UID\n");
            continue;
        }

        errno = 0;
        unsigned long stored_group = strtoul(stored_gid, &endptr, 10);

        if (errno == ERANGE || stored_gid[0] == '\0' ||
            endptr == stored_gid || *endptr != '\0')
        {
            printf("Invalid Baseline GID\n");
            continue;
        }

        errno = 0;
        long stored_modified = strtol(stored_mtime, &endptr, 10);

        if (errno == ERANGE || stored_mtime[0] == '\0' ||
            endptr == stored_mtime || *endptr != '\0')
        {
            printf("Invalid Baseline Modification Time\n");
            continue;
        }

        if (strcmp(line, filepath) == 0)
        {
            found = 1;

            if (strcmp(stored_hash, current_hash) == 0 &&
                stored_file_size == (long)meta->st_size &&
                stored_permissions == (unsigned long)(meta->st_mode & 07777) &&
                stored_owner == (unsigned long)meta->st_uid &&
                stored_group == (unsigned long)meta->st_gid &&
                stored_modified == (long)meta->st_mtime)
            {
                printf("File: %s : UNCHANGED\n", filepath);
            }
            else
            {
                printf("File: %s : MODIFIED\n", filepath);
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
        printf("File: %s : NEW FILE\n", filepath);
    }
}

void check_deleted_files(FILE *baseline, const char *directory)
{
    if (baseline == NULL || directory == NULL)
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
            printf("File: %s : DELETED\n", line);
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
        printf("Invalid Report Filename\n");
        return 0;
    }

    FILE *baseline = fopen(filename, "r");

    if (baseline == NULL)
    {
        printf("Report File Open Failed\n");
        return 0;
    }

    if (validate_baseline(baseline) == 0)
    {
        printf("Report Aborted: Invalid Baseline\n");
        fclose(baseline);
        return 0;
    }

    char line[4096];
    int file_count = 0;

    printf("\n");
    printf("========================================\n");
    printf("       FILE INTEGRITY MONITOR\n");
    printf("            BASELINE REPORT\n");
    printf("========================================\n");

    rewind(baseline);

    while (fgets(line, sizeof(line), baseline) != NULL)
    {
        line[strcspn(line, "\n")] = '\0';

        char *path = strtok(line, "|");
        char *hash = strtok(NULL, "|");
        char *size = strtok(NULL, "|");
        char *permissions = strtok(NULL, "|");
        char *uid = strtok(NULL, "|");
        char *gid = strtok(NULL, "|");
        char *mtime = strtok(NULL, "|");

        if (path == NULL || hash == NULL || size == NULL ||
            permissions == NULL || uid == NULL ||
            gid == NULL || mtime == NULL)
        {
            printf("Report Entry Read Failed\n");
            fclose(baseline);
            return 0;
        }

        file_count++;

        printf("\n----------------------------------------\n");
        printf("File %d\n", file_count);
        printf("----------------------------------------\n");

        printf("Path          : %s\n", path);
        printf("SHA-256       : %s\n", hash);
        printf("File Size     : %s bytes\n", size);
        printf("Permissions   : %s\n", permissions);
        printf("Owner UID     : %s\n", uid);
        printf("Group GID     : %s\n", gid);
        printf("Modified Time : %s\n", mtime);
    }

    if (ferror(baseline))
    {
        printf("Report Read Error\n");
        fclose(baseline);
        return 0;
    }

    printf("\n========================================\n");
    printf("Total Files : %d\n", file_count);
    printf("          REPORT COMPLETED\n");
    printf("========================================\n");

    fclose(baseline);
    return 1;
}
