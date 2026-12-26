#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>

namespace {

std::atomic<bool> g_running{true};
HANDLE g_pipe = INVALID_HANDLE_VALUE;

void EnableDebugPrivilege() {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) return;
    TOKEN_PRIVILEGES tp{};
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }
    CloseHandle(hToken);
}

DWORD FindPidByName(const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

bool IsTarget64Bit(HANDLE hProc) {
    BOOL wow64 = FALSE;
    if (!IsWow64Process(hProc, &wow64)) return false;
    #ifdef _WIN64
    return wow64 == FALSE;
#else
    return wow64 == TRUE;
#endif
}

bool InjectDll(DWORD pid, const wchar_t* dll_path) {
    HANDLE hProc = OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
        FALSE, pid
    );
    if (!hProc) {
        std::fwprintf(stderr, L"[ERR] OpenProcess(%lu) failed: %lu\n", pid, GetLastError());
        return false;
    }
    if (!IsTarget64Bit(hProc)) {
        std::fwprintf(stderr, L"[ERR] Target process is not x64\n");
        CloseHandle(hProc);
        return false;
    }

    const size_t sz = (wcslen(dll_path) + 1) * sizeof(wchar_t);
    void* rem = VirtualAllocEx(hProc, nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!rem) {
        std::fwprintf(stderr, L"[ERR] VirtualAllocEx failed: %lu\n", GetLastError());
        CloseHandle(hProc);
        return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProc, rem, dll_path, sz, &written) || written != sz) {
        std::fwprintf(stderr, L"[ERR] WriteProcessMemory failed: %lu\n", GetLastError());
        VirtualFreeEx(hProc, rem, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    auto fn = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(hK32, "LoadLibraryW"));
    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0, fn, rem, 0, nullptr);
    if (!hThread) {
        std::fwprintf(stderr, L"[ERR] CreateRemoteThread failed: %lu\n", GetLastError());
        VirtualFreeEx(hProc, rem, 0, MEM_RELEASE);
        CloseHandle(hProc);
        return false;
    }

    const DWORD wait_result = WaitForSingleObject(hThread, 15000);
    DWORD remote_module = 0;
    const bool loaded = wait_result == WAIT_OBJECT_0 &&
                        GetExitCodeThread(hThread, &remote_module) &&
                        remote_module != 0;
    if (wait_result == WAIT_TIMEOUT) {
        std::fwprintf(stderr, L"[ERR] Remote LoadLibrary timed out\\n");
    } else if (wait_result == WAIT_OBJECT_0 && !loaded) {
        std::fwprintf(stderr, L"[ERR] Remote LoadLibraryW failed (thread exit code: 0)\\n");
    } else if (wait_result != WAIT_OBJECT_0) {
        std::fwprintf(stderr, L"[ERR] Waiting for remote loader thread failed: %lu\\n", GetLastError());
    }
    CloseHandle(hThread);
    VirtualFreeEx(hProc, rem, 0, MEM_RELEASE);
    CloseHandle(hProc);
    return loaded;
}

DWORD WINAPI ReaderThread(LPVOID) {
    char buf[512];
    while (g_running.load(std::memory_order_acquire)) {
        if (g_pipe == INVALID_HANDLE_VALUE) { Sleep(200); continue; }
        DWORD got = 0;
        if (ReadFile(g_pipe, buf, sizeof(buf) - 1, &got, nullptr) && got > 0) {
            buf[got] = '\0';
            std::printf("%s", buf);
            std::fflush(stdout);
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) {
                std::printf("[INFO] Pipe disconnected\n");
                break;
            }
            Sleep(50);
        }
    }
    return 0;
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    // Double-click friendly mode: ask for the YY process instead of exiting immediately.
    wchar_t interactive_target[MAX_PATH] = {};
    bool interactive = (argc < 2);
    if (interactive) {
        SetConsoleOutputCP(CP_UTF8);
        const wchar_t* prompt = L"YY Voice Bot Loader\r\n请输入 YY 客户端进程名或 PID（例如 YY.exe），直接回车退出：\r\n> ";
        DWORD prompt_written = 0;
        WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), prompt, static_cast<DWORD>(wcslen(prompt)), &prompt_written, nullptr);
        DWORD input_len = 0;
        if (!ReadConsoleW(GetStdHandle(STD_INPUT_HANDLE), interactive_target, MAX_PATH - 1, &input_len, nullptr)) return 1;
        interactive_target[input_len] = L'\0';
        size_t len = wcslen(interactive_target);
        while (len > 0 && (interactive_target[len - 1] == L'\n' || interactive_target[len - 1] == L'\r')) {
            interactive_target[--len] = L'\0';
        }
        if (len == 0) {
            std::wprintf(L"未输入进程名，程序退出。\n");
            return 1;
        }
        argv[1] = interactive_target;
        argc = 2;
    }

    EnableDebugPrivilege();

    bool attach_only = false;
    #ifdef _WIN64
    const wchar_t* dll_path = L"bot_hook_x64.dll";
#else
    const wchar_t* dll_path = L"bot_hook_x86.dll";
#endif
    for (int i = 2; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--attach-only") == 0) attach_only = true;
        else dll_path = argv[i];
    }

    DWORD pid = static_cast<DWORD>(wcstoul(argv[1], nullptr, 10));
    if (pid == 0) pid = FindPidByName(argv[1]);
    if (pid == 0) {
        std::fwprintf(stderr, L"[ERR] Cannot resolve target process: %ls\n", argv[1]);
        return 2;
    }

    wchar_t full_dll[MAX_PATH]{};
    if (!attach_only) {
        if (GetFullPathNameW(dll_path, MAX_PATH, full_dll, nullptr) == 0 || GetFileAttributesW(full_dll) == INVALID_FILE_ATTRIBUTES) {
            std::fwprintf(stderr, L"[ERR] DLL not found: %ls\n", dll_path);
            return 3;
        }
        if (!InjectDll(pid, full_dll)) return 4;
        std::wprintf(L"[OK] Injected into PID %lu\n", pid);
    }

    wchar_t pipe_name[128];
    _snwprintf_s(pipe_name, _TRUNCATE, L"\\\\.\\pipe\\yy_bot_v1_%lu", pid);

    // Retry startup races and busy single-instance pipe connections.
    const ULONGLONG connect_deadline = GetTickCount64() + 30000ULL;
    DWORD pipe_error = ERROR_SUCCESS;
    while (GetTickCount64() < connect_deadline) {
        g_pipe = CreateFileW(pipe_name, GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                             OPEN_EXISTING, 0, nullptr);
        if (g_pipe != INVALID_HANDLE_VALUE) break;

        pipe_error = GetLastError();
        if (pipe_error == ERROR_PIPE_BUSY) {
            WaitNamedPipeW(pipe_name, 1000);
        } else if (pipe_error == ERROR_FILE_NOT_FOUND) {
            Sleep(200);
        } else {
            break;
        }
    }
    if (g_pipe == INVALID_HANDLE_VALUE) {
        std::fwprintf(stderr, L"[ERR] Pipe connect failed: %lu\\n", pipe_error);
        return 5;
    }

    HANDLE hReader = CreateThread(nullptr, 0, ReaderThread, nullptr, 0, nullptr);
    std::printf("Commands: stats | gc | pause | resume | test <uid> <nick> | stop | quit\n");

    char cmd[256];
    while (g_running.load(std::memory_order_acquire) && std::fgets(cmd, sizeof(cmd), stdin)) {
        if (std::strncmp(cmd, "quit", 4) == 0) break;
        DWORD written = 0;
        if (std::strncmp(cmd, "stats", 5) == 0) WriteFile(g_pipe, "STATS\n", 6, &written, nullptr);
        else if (std::strncmp(cmd, "gc", 2) == 0) WriteFile(g_pipe, "GC\n", 3, &written, nullptr);
        else if (std::strncmp(cmd, "pause", 5) == 0) WriteFile(g_pipe, "PAUSE\n", 6, &written, nullptr);
        else if (std::strncmp(cmd, "resume", 6) == 0) WriteFile(g_pipe, "RESUME\n", 7, &written, nullptr);
        else if (std::strncmp(cmd, "stop", 4) == 0) { WriteFile(g_pipe, "STOP\n", 5, &written, nullptr); break; }
        else if (std::strncmp(cmd, "test ", 5) == 0) {
            char line[300];
            int n = std::snprintf(line, sizeof(line), "TEST %s\n", cmd + 5);
            if (n > 0) WriteFile(g_pipe, line, static_cast<DWORD>(n), &written, nullptr);
        }
    }

    g_running.store(false, std::memory_order_release);
    if (g_pipe != INVALID_HANDLE_VALUE) {
        CancelIoEx(g_pipe, nullptr);
        CloseHandle(g_pipe);
        g_pipe = INVALID_HANDLE_VALUE;
    }
    if (hReader) {
        WaitForSingleObject(hReader, 2000);
        CloseHandle(hReader);
    }
    return 0;
}
