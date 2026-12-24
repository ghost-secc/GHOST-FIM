#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include "hash.h"

int calculate_sha256(const char *filepath, unsigned char *hash)
{
    if (filepath == NULL || hash == NULL)
    {
        fprintf(stderr, "Invalid Hash Arguments\n");
        return 0;
    }

    FILE *ptr = fopen(filepath, "rb");

    if (ptr == NULL)
    {
        fprintf(stderr, "File Opening Failed: %s\n", filepath);
        return 0;
    }

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
    {
        fprintf(stderr, "CTX Allocation Failed\n");
        fclose(ptr);
        return 0;
    }

    unsigned char buffer[4096];
    unsigned int hash_len = 0;
    int success = 0;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
    {
        fprintf(stderr, "Digest Initialization Failed\n");
        goto cleanup;
    }

    size_t bytes_read;

    while ((bytes_read = fread(buffer, 1, sizeof(buffer), ptr)) > 0)
    {
        if (EVP_DigestUpdate(ctx, buffer, bytes_read) != 1)
        {
            fprintf(stderr, "Digest Update Failed\n");
            goto cleanup;
        }
    }

    if (ferror(ptr))
    {
        fprintf(stderr, "File Reading Failed: %s\n", filepath);
        goto cleanup;
    }

    if (EVP_DigestFinal_ex(ctx, hash, &hash_len) != 1)
    {
        fprintf(stderr, "Digest Finalization Failed\n");
        goto cleanup;
    }

    if (hash_len != SHA256_DIGEST_LENGTH)
    {
        fprintf(stderr, "Invalid SHA-256 Digest Length\n");
        goto cleanup;
    }

    success = 1;

cleanup:

    EVP_MD_CTX_free(ctx);

    if (fclose(ptr) != 0)
    {
        fprintf(stderr, "File Closing Failed: %s\n", filepath);
        success = 0;
    }

    return success;
}
