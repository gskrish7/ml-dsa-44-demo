#define _POSIX_C_SOURCE 200809L
#include <mldsa_native.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define PUBLIC_KEY_BYTES MLDSA44_PUBLICKEYBYTES
#define SIGNATURE_BYTES MLDSA44_BYTES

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

int main(int argc, char **argv)
{
    if (argc != 4) { fprintf(stderr, "Usage: %s PUBLIC_KEY.bin SIGNATURE PAYLOAD\n", argv[0]); return 2; }
    size_t pk_len = 0, sig_len = 0, msg_len = 0;
    unsigned char *pk = read_file(argv[1], &pk_len);
    unsigned char *sig = read_file(argv[2], &sig_len);
    unsigned char *msg = read_file(argv[3], &msg_len);
    int result = 1;
    if (!pk || !sig || !msg) goto done;
    if (pk_len != PUBLIC_KEY_BYTES) { fprintf(stderr, "Invalid ML-DSA-44 public key length: %zu\n", pk_len); goto done; }
    if (sig_len != SIGNATURE_BYTES) { fprintf(stderr, "Invalid ML-DSA-44 signature length: %zu\n", sig_len); goto done; }
    int rc = PQCP_MLDSA_NATIVE_MLDSA44_verify(sig, msg, msg_len, NULL, 0, pk);
    if (rc == 0) { puts("Verification: SUCCESS"); result = 0; }
    else puts("Verification: FAILED");
done:
    free(pk); free(sig); free(msg);
    return result;
}
