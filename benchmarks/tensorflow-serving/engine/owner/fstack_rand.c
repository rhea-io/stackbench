/* F-Stack's randomness in TF Serving: ff_arc4rand (ff_host_interface.o) was
 * compiled against OpenSSL's RAND_bytes. TF Serving links BoringSSL
 * statically, whose RAND_bytes has another prototype, so the owner core
 * renames F-Stack's reference to this function (objcopy --redefine-sym,
 * engine.nix), which has OpenSSL's prototype and calls BoringSSL's. */
#include <stddef.h>
#include <stdint.h>

/* BoringSSL's prototype (its openssl/rand.h): always returns 1, aborts if
 * the system's entropy source fails. */
int RAND_bytes(uint8_t *buf, size_t len);

int tfs_fstack_RAND_bytes(unsigned char *buf, int num);

int tfs_fstack_RAND_bytes(unsigned char *buf, int num)
{
    /* OpenSSL returns 0 for a negative length. */
    if (num < 0) return 0;
    return RAND_bytes(buf, (size_t)num);
}
