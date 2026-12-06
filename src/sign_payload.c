#define _POSIX_C_SOURCE 200809L
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned char *read_file(const char *path, size_t *size_out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { perror(path); return NULL; }
    struct stat info;
    if (fstat(fd, &info) != 0) { perror(path); close(fd); return NULL; }
    if (info.st_size < 0 || (uintmax_t)info.st_size > SIZE_MAX) {
        errno = EFBIG; perror(path); close(fd); return NULL;
    }
    size_t size = (size_t)info.st_size;
    unsigned char *data = malloc(size ? size : 1);
    if (!data) { fprintf(stderr, "Out of memory reading %s\n", path); close(fd); return NULL; }
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = read(fd, data + offset, size - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            if (count == 0) errno = EIO;
            perror(path); free(data); close(fd); return NULL;
        }
        offset += (size_t)count;
    }
    if (close(fd) != 0) { perror(path); free(data); return NULL; }
    *size_out = size;
    return data;
}

static int write_file(const char *path, const unsigned char *data, size_t size)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (fd < 0) { perror(path); return 0; }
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

int main(int argc, char **argv)
{
    if (argc != 4) { fprintf(stderr, "Usage: %s PRIVATE_KEY.pem PAYLOAD SIGNATURE\n", argv[0]); return 2; }
    size_t sig_len = 0;
    size_t msg_len = 0, key_pem_len = 0;
    unsigned char *msg = read_file(argv[2], &msg_len);
    unsigned char *key_pem = read_file(argv[1], &key_pem_len);
    if (!msg || !key_pem) { free(msg); free(key_pem); return 1; }
    BIO *key_bio = key_pem_len <= INT_MAX ? BIO_new_mem_buf(key_pem, (int)key_pem_len) : NULL;
    EVP_PKEY *key = key_bio ? PEM_read_bio_PrivateKey(key_bio, NULL, NULL, NULL) : NULL;
    BIO_free(key_bio);
    if (!key || EVP_PKEY_is_a(key, "ML-DSA-44") != 1) {
        fprintf(stderr, "Could not load an ML-DSA-44 private key\n"); ERR_print_errors_fp(stderr);
        EVP_PKEY_free(key); free(msg); free(key_pem); return 1;
    }
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned char *sig = NULL;
    int ok = md && EVP_DigestSignInit_ex(md, NULL, NULL, NULL, NULL, key, NULL) == 1 &&
             EVP_DigestSign(md, NULL, &sig_len, msg, msg_len) == 1;
    if (ok) {
        sig = malloc(sig_len ? sig_len : 1);
        ok = sig && EVP_DigestSign(md, sig, &sig_len, msg, msg_len) == 1;
    }
    if (ok) {
        ok = write_file(argv[3], sig, sig_len);
    }
    if (!ok) { fprintf(stderr, "Signing failed\n"); ERR_print_errors_fp(stderr); }
    else printf("Wrote %zu-byte signature to %s\n", sig_len, argv[3]);
    free(sig); free(msg); free(key_pem);
    EVP_MD_CTX_free(md); EVP_PKEY_free(key);
    return ok ? 0 : 1;
}
