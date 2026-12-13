#include <windows.h>
#include <stdio.h>



int main(int argc, char **argv) {
    int fail = 0;
    for (int i = 1; i < argc; i++) {
        HMODULE h = LoadLibraryA(argv[i]);
        if (h) {
            printf("OK   %s\n", argv[i]);
            FreeLibrary(h);
        } else {
            printf("FAIL %s err=%lu\n", argv[i], GetLastError());
            fail = 1;
        }
    }
    return fail;
}
