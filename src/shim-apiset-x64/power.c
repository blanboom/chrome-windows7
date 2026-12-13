#include "miniwin.h"
__declspec(dllimport) int WINAPI PowerDeterminePlatformRole(void);
__declspec(dllimport) long WINAPI CallNtPowerInformation(int information_level, void* input, unsigned long input_len, void* output, unsigned long output_len);
__declspec(dllimport) long WINAPI PowerGetActiveScheme(void* root_key, void*** scheme_policy);
__declspec(dllimport) long WINAPI PowerReadACValue(void* root_key, void* scheme_guid, void* subgroup_guid, void* power_setting_guid, unsigned long* type, unsigned char* buffer, unsigned long* buffer_size);
__declspec(dllimport) long WINAPI PowerReadDCValue(void* root_key, void* scheme_guid, void* subgroup_guid, void* power_setting_guid, unsigned long* type, unsigned char* buffer, unsigned long* buffer_size);
int WINAPI PowerDeterminePlatformRoleExImpl(unsigned long version) { return PowerDeterminePlatformRole(); }
int WINAPI DllMainCRTStartup(void* instance, unsigned long reason, void* reserved) { return 1; }
