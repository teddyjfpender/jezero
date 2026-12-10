#include "starknet_zig.h"
#include <assert.h>
#include <string.h>

int main(void) {
    uint8_t descriptor[14];
    uint8_t fields[144] = {0};
    uint8_t genesis[48] = {0};
    uint8_t id[32];
    uint8_t selector[32] = {0};
    uint8_t executable[6];
    uint32_t size = 0;
    assert(sz_version() == 1);
    assert(sz_descriptor(2, descriptor) == SZ_OK);
    assert(!memcmp(descriptor, "PSTC", 4));
    assert(descriptor[7] == 2);
    assert(sz_check_executable(NULL, 0, selector, executable) == SZ_OK);
    assert(executable[0] == SZ_EXECUTABLE_INVALID_CASM);
    assert(sz_prepare(2, genesis, fields, 5, NULL, 0, NULL, 0, id, NULL, 0, &size) == SZ_BUFFER_TOO_SMALL);
    assert(size == 237);
    uint8_t *data = sz_alloc(size);
    assert(data);
    assert(sz_prepare(2, genesis, fields, 5, NULL, 0, NULL, 0, id, data, size, &size) == SZ_OK);
    assert(!memcmp(data, "PVID", 4));
    sz_free(data, size);
    return 0;
}
