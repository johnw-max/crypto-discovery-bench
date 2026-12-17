/* Native journal digest, one record on stdin. A separate verification step compares
   this with a portable digest of the exact same bytes. No keys or network. */
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <io.h>
#include <fcntl.h>
int main(void) {
    BCRYPT_ALG_HANDLE provider = NULL;
    BCRYPT_HASH_HANDLE state = NULL;
    unsigned char buf[4096], value[48];
    size_t length, total = 0;
    int rc = 1;
    _setmode(_fileno(stdin), _O_BINARY);
    if (BCryptOpenAlgorithmProvider(&provider, BCRYPT_SHA384_ALGORITHM, NULL, 0) < 0) goto finish;
    if (BCryptCreateHash(provider, &state, NULL, 0, NULL, 0, 0) < 0) goto finish;
    while ((length = fread(buf, 1, sizeof(buf), stdin)) != 0) {
        total += length;
        if (total > 1048576 || BCryptHashData(state, buf, (ULONG) length, 0) < 0) goto finish;
    }
    if (total == 0 || ferror(stdin)) goto finish;
    if (BCryptFinishHash(state, value, sizeof(value), 0) < 0) goto finish;
    for (size_t i = 0; i < sizeof(value); ++i) printf("%02x", value[i]);
    putchar('\n');
    rc = 0;
finish:
    if (state) BCryptDestroyHash(state);
    if (provider) BCryptCloseAlgorithmProvider(provider, 0);
    return rc;
}
