#ifndef HASHES_H
#define HASHES_H

#define H_KERNEL32		0x367DC15A
#define H_NTDLL			0x4898F593
#define H_WINHTTP		0x4338CE14
#define H_IPHLPAPI		0xF34C9A44
#define H_ADVAPI32		0x00367FD5

#define H_CreateToolhelp32Snapshot	0x9333B63F
#define H_Process32First		0x2ED7346E
#define H_Process32Next			0xDFC29499
#define H_CreateProcessA		0x4D5F406E
#define H_CreatePipe			0xD9EA4301
#define H_SetHandleInformation		0xA59CC2C9
#define H_ReadFile			0x6D0D0E8F
#define H_WriteFile			0xA2DB925B
#define H_CloseHandle			0xE288B704
#define H_CreateFileA			0x941AAD00
#define H_GetFileSize			0xE4EDD918
#define H_LocalAlloc			0x299C89B8
#define H_LocalReAlloc			0xD60BE199
#define H_LocalFree			0x500DAC68
#define H_WaitForSingleObject		0xFC32385F
#define H_GetComputerNameExA		0x91F73EEC
#define H_GetUserNameA			0xB8C4233B
#define H_GetModuleFileNameA		0x1476BEF2
#define H_GetCurrentProcessId		0x74DE260F
#define H_GetTickCount			0xA5C1F9B7
#define H_Sleep				0xC57A081D
#define H_GetLocalTime			0x8DB209B3
#define H_CreateThread			0xF26E0212
#define H_TerminateThread		0x523DF9F0
#define H_ExitProcess			0xCB11CBC6
#define H_OpenProcess			0xC88D2AEC
#define H_VirtualAllocEx		0x66E2C7CE
#define H_VirtualProtect		0xB40194F8
#define H_VirtualAlloc			0xF625556A
#define H_VirtualFree			0xE2CA922F
#define H_WriteProcessMemory		0xBADBB20B
#define H_CreateRemoteThread		0x95FEA306
#define H_GetNativeSystemInfo		0x90A26E0F
#define H_GetModuleHandleA		0x54C332DA
#define H_GetProcAddress		0x84C96E3E
#define H_LoadLibraryA			0x19F0EEAF

#define H_OpenProcessToken		0x819BD5BD
#define H_GetTokenInformation		0x19F25F05
#define H_ConvertSidToStringSidA	0xE5389DBB
#define H_LookupPrivilegeNameA		0xCE64C8D3
#define H_LookupAccountSidA		0xFF9D8FEF
#define H_GetSidSubAuthority		0xC9155E84
#define H_GetSidSubAuthorityCount	0x1FE84F3C
#define H_GetCurrentProcess		0x26C2CE8D
#define H_GetTickCount64		0xA8F7330F
#define H_GlobalMemoryStatusEx		0x7CF2036B

#define H_NETAPI32			0xCE87FB51
#define H_PSAPI				0xBE045658
#define H_NetShareEnum			0xB31E80D4
#define H_NetSessionEnum		0x705B4351
#define H_NetApiBufferFree		0x46FDDD9E
#define H_EnumDeviceDrivers		0x45E078F5
#define H_GetDeviceDriverBaseNameA	0x835E1EFA

#define H_RtlGetVersion			0xFFB66EDE
#define H_RtlRandomEx			0x4FCDAC4F

#define H_EtwEventWrite			0x97F72F81
#define H_EtwEventWriteFull		0xA9FF6776
#define H_EtwEventWriteEx		0x2E100206
#define H_EtwEventWriteString		0x841A71B0
#define H_EtwEventWriteTransfer		0x585BD082
#define H_NtTraceEvent			0x9DF5F434

#define H_GetAdaptersInfo		0xD73288B5

#define H_WinHttpOpen			0x9A511652
#define H_WinHttpConnect		0x21C6719D
#define H_WinHttpOpenRequest		0x2A0511D0
#define H_WinHttpSetOption		0x0BE7EDB2
#define H_WinHttpSendRequest		0x61948B40
#define H_WinHttpReceiveResponse	0x0E98CC51
#define H_WinHttpReadData		0x9F98E89C
#define H_WinHttpCloseHandle		0x3F4B1074

#endif
