#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <limits>

#include "MinHook.h"

namespace {

// ==================== v1.0.0 可调参数 ====================
constexpr DWORD       kWelcomeCooldownMs      = 3000;
constexpr DWORD       kDedupTtlMs             = 3600000; // 1 小时后允许再次欢迎
constexpr size_t      kDedupCapacity        = 4096;    // 硬上限，防内存膨胀
constexpr size_t      kQueueCapacity        = 256;     // 环形事件队列槽位
constexpr size_t      kUidMaxLen            = 64;
constexpr size_t      kNickMaxLen           = 128;
constexpr size_t      kMsgMaxLen            = 320;
constexpr ULONGLONG   kManualGcIntervalMs   = 15000;   // 手动 GC 周期

struct DedupEntry {
    uint64_t  hash = 0;
    ULONGLONG expire_tick = 0;
    bool      used = false;
};

struct WelcomeEvent {
    char      uid[kUidMaxLen];
    char      nick[kNickMaxLen];
    char      formatted[kMsgMaxLen];
    ULONGLONG tick;
};

struct BotStats {
    uint64_t hooks_enabled;
    uint64_t events_enqueued;
    uint64_t events_dropped;
    uint64_t welcomes_emitted;
    uint64_t gc_runs;
    uint64_t gc_evicted;
    uint64_t seh_caught;
};

struct BotRuntime {
    HMODULE           module = nullptr;
    HANDLE            worker_thread = nullptr;
    HANDLE            pipe_thread = nullptr;
    std::atomic<bool> running{false};
    std::atomic<bool> hook_ready{false};

    CRITICAL_SECTION  state_cs{};
    bool              cs_initialized = false;

    // 定长环形队列（生产者-消费者）
    WelcomeEvent      queue[kQueueCapacity]{};
    size_t            q_head = 0;
    size_t            q_tail = 0;
    size_t            q_count = 0;

    // 手动 GC 去重表（开放寻址定长数组）
    DedupEntry        dedup[kDedupCapacity]{};
    ULONGLONG         last_welcome_tick = 0;
    ULONGLONG         last_gc_tick = 0;

    // 统计计数
    std::atomic<uint64_t> hooks_enabled{0};
    std::atomic<uint64_t> events_enqueued{0};
    std::atomic<uint64_t> events_dropped{0};
    std::atomic<uint64_t> welcomes_emitted{0};
    std::atomic<uint64_t> gc_runs{0};
    std::atomic<uint64_t> gc_evicted{0};
    std::atomic<uint64_t> seh_caught{0};

    wchar_t           log_path[MAX_PATH]{};
    wchar_t           pipe_name[128]{};
} g_bot;

uint64_t HashStr64(const char* s) {
    uint64_t h = 14695981039346656037ULL;
    if (!s) return h;
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p; ++p) {
        h ^= *p;
        h *= 1099511628211ULL;
    }
    return h ? h : 1ULL;
}

void SafeCopy(char* dst, size_t dst_sz, const char* src) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    for (; i + 1 < dst_sz && src[i] != '\0'; ++i) {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

void AppendLog(const char* level, const char* text) {
    if (g_bot.log_path[0] == L'\0') return;
    HANDLE hFile = CreateFileW(
        g_bot.log_path,
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (hFile == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME st{};
    GetLocalTime(&st);
    char line[512];
    int n = std::snprintf(
        line, sizeof(line),
        "%02u:%02u:%02u.%03u [%s] %s\r\n",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        level ? level : "INFO",
        text ? text : ""
    );
    if (n > 0) {
        DWORD written = 0;
        WriteFile(hFile, line, static_cast<DWORD>(n), &written, nullptr);
    }
    CloseHandle(hFile);
}

// 显式手动 GC：清理过期去重槽位，必要时淘汰最旧槽位，保持内存恒定
void ManualGC(ULONGLONG now, bool force_trim) {
    uint64_t evicted = 0;
    size_t used_count = 0;
    size_t oldest_idx = 0;
    ULONGLONG oldest_expire = (std::numeric_limits<ULONGLONG>::max)();

    for (size_t i = 0; i < kDedupCapacity; ++i) {
        if (!g_bot.dedup[i].used) continue;
        if (now >= g_bot.dedup[i].expire_tick) {
            g_bot.dedup[i].used = false;
            g_bot.dedup[i].hash = 0;
            g_bot.dedup[i].expire_tick = 0;
            ++evicted;
        } else {
            ++used_count;
            if (g_bot.dedup[i].expire_tick < oldest_expire) {
                oldest_expire = g_bot.dedup[i].expire_tick;
                oldest_idx = i;
            }
        }
    }

    if (force_trim && used_count >= (kDedupCapacity * 3) / 4) {
        g_bot.dedup[oldest_idx].used = false;
        g_bot.dedup[oldest_idx].hash = 0;
        g_bot.dedup[oldest_idx].expire_tick = 0;
        ++evicted;
    }

    g_bot.last_gc_tick = now;
    g_bot.gc_runs.fetch_add(1, std::memory_order_relaxed);
    if (evicted > 0) {
        g_bot.gc_evicted.fetch_add(evicted, std::memory_order_relaxed);
    }
}

bool CheckAndMarkDedup(uint64_t h, ULONGLONG now) {
    size_t slot = static_cast<size_t>(h % kDedupCapacity);
    size_t free_slot = kDedupCapacity;

    for (size_t probe = 0; probe < kDedupCapacity; ++probe) {
        size_t idx = (slot + probe) % kDedupCapacity;
        DedupEntry& e = g_bot.dedup[idx];
        if (!e.used) {
            if (free_slot == kDedupCapacity) free_slot = idx;
            break;
        }
        if (e.hash == h) {
            if (now < e.expire_tick) {
                return false; // 冷却期内已欢迎
            }
            e.expire_tick = now + kDedupTtlMs;
            return true;
        }
    }

    if (free_slot == kDedupCapacity) {
        ManualGC(now, true);
        for (size_t probe = 0; probe < kDedupCapacity; ++probe) {
            size_t idx = (slot + probe) % kDedupCapacity;
            if (!g_bot.dedup[idx].used) {
                free_slot = idx;
                break;
            }
        }
        if (free_slot == kDedupCapacity) return false;
    }

    g_bot.dedup[free_slot].used = true;
    g_bot.dedup[free_slot].hash = h;
    g_bot.dedup[free_slot].expire_tick = now + kDedupTtlMs;
    return true;
}

// 欢迎事件投递（无阻塞、定长队列）
void EnqueueWelcome(const char* uid, const char* nick) {
    if (!uid || uid[0] == '\0') return;
    const ULONGLONG now = GetTickCount64();

    EnterCriticalSection(&g_bot.state_cs);
    if (now - g_bot.last_welcome_tick < kWelcomeCooldownMs) {
        LeaveCriticalSection(&g_bot.state_cs);
        g_bot.events_dropped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    const uint64_t h = HashStr64(uid);
    if (!CheckAndMarkDedup(h, now)) {
        LeaveCriticalSection(&g_bot.state_cs);
        g_bot.events_dropped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (g_bot.q_count >= kQueueCapacity) {
        LeaveCriticalSection(&g_bot.state_cs);
        g_bot.events_dropped.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    WelcomeEvent& ev = g_bot.queue[g_bot.q_tail];
    SafeCopy(ev.uid, sizeof(ev.uid), uid);
    SafeCopy(ev.nick, sizeof(ev.nick), (nick && nick[0]) ? nick : uid);
    std::snprintf(ev.formatted, sizeof(ev.formatted), "WELCOME|%s|%s", ev.uid, ev.nick);
    ev.tick = now;

    g_bot.q_tail = (g_bot.q_tail + 1) % kQueueCapacity;
    ++g_bot.q_count;
    g_bot.last_welcome_tick = now;
    LeaveCriticalSection(&g_bot.state_cs);

    g_bot.events_enqueued.fetch_add(1, std::memory_order_relaxed);
}

bool PopWelcome(WelcomeEvent* out) {
    if (!out) return false;
    bool ok = false;
    EnterCriticalSection(&g_bot.state_cs);
    if (g_bot.q_count > 0) {
        *out = g_bot.queue[g_bot.q_head];
        g_bot.q_head = (g_bot.q_head + 1) % kQueueCapacity;
        --g_bot.q_count;
        ok = true;
    }
    LeaveCriticalSection(&g_bot.state_cs);
    return ok;
}

// 特征码扫描（支持空格和 ?? 通配符）
uintptr_t FindPattern(uintptr_t base, size_t size, const char* sig) {
    if (!base || size < 4 || !sig) return 0;
    uint8_t bytes[128]{};
    char mask[128]{};
    size_t len = 0;

    const char* p = sig;
    while (*p && len < sizeof(bytes)) {
        while (*p == ' ') ++p;
        if (*p == '\0') break;
        if (p[0] == '?' && p[1] == '?') {
            bytes[len] = 0;
            mask[len] = '?';
            ++len;
            p += 2;
        } else {
            char hex[3] = { p[0], p[1], '\0' };
            char* endp = nullptr;
            unsigned long v = std::strtoul(hex, &endp, 16);
            if (endp != hex + 2) return 0;
            bytes[len] = static_cast<uint8_t>(v);
            mask[len] = 'x';
            ++len;
            p += 2;
        }
    }
    if (len == 0) return 0;

    const uint8_t* mem = reinterpret_cast<const uint8_t*>(base);
    for (size_t i = 0; i + len <= size; ++i) {
        bool match = true;
        for (size_t j = 0; j < len; ++j) {
            if (mask[j] == 'x' && mem[i + j] != bytes[j]) {
                match = false;
                break;
            }
        }
        if (match) return base + i;
    }
    return 0;
}

// 示例 Hook 跳板（接入真实 YY 进频道函数时替换签名与目标地址）
using JoinChannelFn = void(__fastcall*)(void* ctx, const char* uid, const char* nick);
JoinChannelFn g_orig_join = nullptr;
void*         g_target_join = nullptr;

void __fastcall HookedJoinChannel(void* ctx, const char* uid, const char* nick) {
    thread_local bool in_hook = false;
    if (!in_hook && g_bot.running.load(std::memory_order_acquire)) {
        in_hook = true;
        __try {
            char safe_uid[kUidMaxLen] = {};
            char safe_nick[kNickMaxLen] = {};
            if (uid && !IsBadStringPtrA(uid, kUidMaxLen)) {
                SafeCopy(safe_uid, sizeof(safe_uid), uid);
            }
            if (nick && !IsBadStringPtrA(nick, kNickMaxLen)) {
                SafeCopy(safe_nick, sizeof(safe_nick), nick);
            }
            if (safe_uid[0] != '\0') {
                EnqueueWelcome(safe_uid, safe_nick);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            g_bot.seh_caught.fetch_add(1, std::memory_order_relaxed);
        }
        in_hook = false;
    }

    if (g_orig_join) {
        g_orig_join(ctx, uid, nick);
    }
}

// 只读命名管道广播线程（方便外部控制端订阅欢迎事件）
DWORD WINAPI PipeBroadcastThread(LPVOID) {
    while (g_bot.running.load(std::memory_order_acquire)) {
        HANDLE hPipe = CreateNamedPipeW(
            g_bot.pipe_name,
            PIPE_ACCESS_OUTBOUND,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            4096,
            4096,
            0,
            nullptr
        );
        if (hPipe == INVALID_HANDLE_VALUE) {
            Sleep(500);
            continue;
        }

        BOOL connected = ConnectNamedPipe(hPipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            const char* hello = "READY|v1.0.0\n";
            DWORD written = 0;
            WriteFile(hPipe, hello, static_cast<DWORD>(std::strlen(hello)), &written, nullptr);

            while (g_bot.running.load(std::memory_order_acquire)) {
                WelcomeEvent ev{};
                if (PopWelcome(&ev)) {
                    char line[kMsgMaxLen + 16];
                    int n = std::snprintf(line, sizeof(line), "%s\n", ev.formatted);
                    if (n > 0) {
                        if (!WriteFile(hPipe, line, static_cast<DWORD>(n), &written, nullptr)) {
                            break;
                        }
                    }
                    char log_buf[kMsgMaxLen + 32];
                    std::snprintf(log_buf, sizeof(log_buf), "欢迎已广播: %s", ev.formatted);
                    AppendLog("WELCOME", log_buf);
                    g_bot.welcomes_emitted.fetch_add(1, std::memory_order_relaxed);
                } else {
                    Sleep(50);
                }
            }
        }
        DisconnectNamedPipe(hPipe);
        CloseHandle(hPipe);
    }
    return 0;
}

void InitPaths(HMODULE hMod) {
    wchar_t dir[MAX_PATH]{};
    const DWORD pid = GetCurrentProcessId();
    if (GetModuleFileNameW(hMod, dir, MAX_PATH) > 0) {
        wchar_t* slash = wcsrchr(dir, L'\\');
        if (slash) *(slash + 1) = L'\0';
        _snwprintf_s(g_bot.log_path, MAX_PATH, _TRUNCATE, L"%syy_bot_%lu.log", dir, pid);
    } else {
        _snwprintf_s(g_bot.log_path, MAX_PATH, _TRUNCATE, L"yy_bot_%lu.log", pid);
    }
    _snwprintf_s(g_bot.pipe_name, 128, _TRUNCATE, L"\\\\.\\pipe\\yy_bot_v1_%lu", pid);
}

DWORD WINAPI WorkerThread(LPVOID) {
    AppendLog("INFO", "YY Bot v1.0.0 started");

    if (MH_Initialize() == MH_OK) {
        // 如已确认主模块特征码，可在此启用：
        // HMODULE main_mod = GetModuleHandleW(nullptr);
        // MODULEINFO mi{};
        // if (main_mod && GetModuleInformation(GetCurrentProcess(), main_mod, &mi, sizeof(mi))) {
        //     uintptr_t addr = FindPattern(reinterpret_cast<uintptr_t>(mi.lpBaseOfDll), mi.SizeOfImage, "...");
        //     if (addr && MH_CreateHook(reinterpret_cast<void*>(addr), &HookedJoinChannel, reinterpret_cast<void**>(&g_orig_join)) == MH_OK) {
        //         if (MH_EnableHook(reinterpret_cast<void*>(addr)) == MH_OK) {
        //             g_bot.hooks_enabled.fetch_add(1, std::memory_order_relaxed);
        //             g_bot.hook_ready.store(true, std::memory_order_release);
        //         }
        //     }
        // }
    } else {
        AppendLog("ERR", "MH_Initialize failed");
    }

    g_bot.pipe_thread = CreateThread(nullptr, 0, PipeBroadcastThread, nullptr, 0, nullptr);

    // 启动自检欢迎事件（验证去重、队列与管道）
    EnqueueWelcome("10001", "频道访客");

    while (g_bot.running.load(std::memory_order_acquire)) {
        const ULONGLONG now = GetTickCount64();
        if (now - g_bot.last_gc_tick >= kManualGcIntervalMs) {
            EnterCriticalSection(&g_bot.state_cs);
            ManualGC(now, false);
            LeaveCriticalSection(&g_bot.state_cs);
        }
        Sleep(200);
    }

    if (g_bot.pipe_thread) {
        WaitForSingleObject(g_bot.pipe_thread, 2000);
        CloseHandle(g_bot.pipe_thread);
        g_bot.pipe_thread = nullptr;
    }

    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    AppendLog("INFO", "YY Bot v1.0.0 stopped");
    return 0;
}

} // namespace

extern "C" __declspec(dllexport) void YYBot_GetStats(BotStats* out) {
    if (!out) return;
    out->hooks_enabled    = g_bot.hooks_enabled.load(std::memory_order_relaxed);
    out->events_enqueued  = g_bot.events_enqueued.load(std::memory_order_relaxed);
    out->events_dropped   = g_bot.events_dropped.load(std::memory_order_relaxed);
    out->welcomes_emitted = g_bot.welcomes_emitted.load(std::memory_order_relaxed);
    out->gc_runs          = g_bot.gc_runs.load(std::memory_order_relaxed);
    out->gc_evicted       = g_bot.gc_evicted.load(std::memory_order_relaxed);
    out->seh_caught       = g_bot.seh_caught.load(std::memory_order_relaxed);
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH: {
        DisableThreadLibraryCalls(hModule);
        g_bot.module = hModule;
        InitializeCriticalSection(&g_bot.state_cs);
        g_bot.cs_initialized = true;
        g_bot.running.store(true, std::memory_order_release);
        InitPaths(hModule);

        g_bot.worker_thread = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
        if (!g_bot.worker_thread) {
            g_bot.running.store(false, std::memory_order_release);
            DeleteCriticalSection(&g_bot.state_cs);
            g_bot.cs_initialized = false;
            return FALSE;
        }
        break;
    }
    case DLL_PROCESS_DETACH: {
        g_bot.running.store(false, std::memory_order_release);
        if (g_bot.worker_thread) {
            WaitForSingleObject(g_bot.worker_thread, 3000);
            CloseHandle(g_bot.worker_thread);
            g_bot.worker_thread = nullptr;
        }
        if (g_bot.cs_initialized) {
            DeleteCriticalSection(&g_bot.state_cs);
            g_bot.cs_initialized = false;
        }
        break;
    }
    }
    return TRUE;
}
