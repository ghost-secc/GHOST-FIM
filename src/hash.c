#include <stdio.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include "hash.h"
int calculate_sha256(const char *filepath,unsigned char *hash)
{
    unsigned char buffer[4096];
    FILE *ptr = fopen(filepath, "rb");
    if (ptr == NULL)
    {
        printf("File Opening Failed\n");
        return 0;
    }
 EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    if (ctx == NULL)
    {
        printf("CTX Failed\n");
        fclose(ptr);
        return 0;
    }

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
    {
        printf("Initialization Failed\n");
        EVP_MD_CTX_free(ctx);
        fclose(ptr);
        return 0;
    }

    size_t bytes_read;

    while ((bytes_read = fread(buffer, 1, sizeof(buffer), ptr)) > 0)
    {
        if (EVP_DigestUpdate(ctx, buffer, bytes_read) != 1)
        {
            printf("Digest Update Failed\n");
            EVP_MD_CTX_free(ctx);
            fclose(ptr);
            return 0;
        }
    }
    if (ferror(ptr))
{
    printf("File Reading Failed\n");
    EVP_MD_CTX_free(ctx);
    fclose(ptr);
    return 0;
}
    unsigned int hash_len;
    if(EVP_DigestFinal_ex(ctx,hash,&hash_len)!=1)
    {
        printf("Digest Final Failed\n");
        EVP_MD_CTX_free(ctx);
        fclose(ptr);
        return 0;
    }
    EVP_MD_CTX_free(ctx);
    fclose(ptr);
    return 1;
}
