#include "chrome/installer/mini_installer/mini_installer.h"

int WINAPI WinMain(HINSTANCE module, HINSTANCE, LPSTR, int) {
    return mini_installer::WMain(module).exit_code;
}
