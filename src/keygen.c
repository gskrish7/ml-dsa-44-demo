#define _POSIX_C_SOURCE 200809L
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#define PUBLIC_KEY_BYTES 1312

static int write_file(const char *path, const unsigned char *data, size_t size, int private_file)
{
    int flags = O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC;
    int fd = open(path, flags, private_file ? 0600 : 0666);
    if (fd < 0) { perror(path); return 0; }
    if (private_file && fchmod(fd, 0600) != 0) {
        perror("fchmod"); close(fd); return 0;
    }
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = write(fd, data + offset, size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            if (count == 0) errno = EIO;
            perror(path); close(fd); return 0;
        }
        offset += (size_t)count;
    }
    if (close(fd) != 0) { perror(path); return 0; }
    return 1;
}

static int write_bio(const char *path, BIO *bio, int private_file)
{
    char *data = NULL;
    long size = BIO_get_mem_data(bio, &data);
    return size >= 0 && write_file(path, (const unsigned char *)data, (size_t)size, private_file);
}

int main(void)
{
    if (mkdir("keys", 0700) != 0 && errno != EEXIST) { perror("keys"); return 1; }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-44", NULL);
    EVP_PKEY *key = NULL;
    int ok = ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_generate(ctx, &key) == 1;
    if (!ok) { fprintf(stderr, "ML-DSA-44 key generation failed\n"); ERR_print_errors_fp(stderr); goto done; }

    BIO *priv = BIO_new(BIO_s_mem());
    BIO *pub = BIO_new(BIO_s_mem());
    unsigned char raw[PUBLIC_KEY_BYTES];
    size_t raw_len = 0;
    ok = priv && pub && PEM_write_bio_PrivateKey(priv, key, NULL, NULL, 0, NULL, NULL) == 1 &&
         PEM_write_bio_PUBKEY(pub, key) == 1 &&
         EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                         raw, sizeof(raw), &raw_len) == 1 && raw_len == sizeof(raw);
    if (ok) ok = write_bio("keys/private_key.pem", priv, 1) &&
                 write_bio("keys/public_key.pem", pub, 0) &&
                 write_file("keys/public_key.bin", raw, sizeof(raw), 0);
    BIO_free(priv); BIO_free(pub);
    if (!ok) {
        fprintf(stderr, "Writing key files failed\n"); ERR_print_errors_fp(stderr); ok = 0;
    } else {
        puts("Generated keys/private_key.pem, keys/public_key.pem, and keys/public_key.bin");
    }
done:
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : 1;
}
