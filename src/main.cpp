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
#include <string>
#include <cwctype>
#include <ole2.h>
#include <UIAutomation.h>
#include <oleauto.h>

#include "MinHook.h"

namespace {

constexpr size_t      kUidMaxLen          = 64;
constexpr size_t      kNickMaxLen         = 128;
constexpr size_t      kTplMaxLen          = 160;
constexpr size_t      kMsgMaxLen          = 384;
constexpr size_t      kQueueCapacity      = 512;
constexpr size_t      kDedupCapacity      = 8192;
constexpr size_t      kSigMaxBytes        = 128;

struct DedupEntry {
    uint64_t  hash = 0;
    ULONGLONG expire_tick = 0;
    bool      used = false;
};

struct WelcomeEvent {
    char      uid[kUidMaxLen];
    char      nick[kNickMaxLen];
    char      formatted[kMsgMaxLen];
    char      message[kMsgMaxLen];
    ULONGLONG tick;
};

struct BotConfig {
    DWORD       cooldown_ms        = 3000;
    ULONGLONG   dedup_ttl_ms       = 3600000ULL;
    ULONGLONG   gc_interval_ms     = 15000ULL;
    bool        dry_run            = true;
    bool        hook_enabled       = false;
    bool        chat_enabled       = true;
    bool        send_startup_message = true;
    bool        send_welcome_messages = true;
    wchar_t     target_module[128] = L"";
    char        pattern[512]       = "";
    char        welcome_tpl[kTplMaxLen] = "欢迎 {nick} ({uid}) 进入频道！";
};

struct BotStats {
    uint64_t hooks_installed;
    uint64_t hooks_enabled;
    uint64_t events_enqueued;
    uint64_t events_dropped;
    uint64_t welcomes_emitted;
    uint64_t gc_runs;
    uint64_t gc_evicted;
    uint64_t seh_caught;
    uint64_t queue_depth;
    uint64_t dedup_used;
    uint64_t chat_sent;
    uint64_t chat_failed;
    uint32_t dry_run;
    uint32_t reserved;
};

struct BotRuntime {
    HMODULE           module = nullptr;
    HANDLE            worker_thread = nullptr;
    HANDLE            pipe_thread = nullptr;
    std::atomic<bool> running{false};
    std::atomic<bool> paused{false};

    CRITICAL_SECTION  cs{};
    bool              cs_ready = false;

    BotConfig         cfg{};

    WelcomeEvent      queue[kQueueCapacity]{};
    size_t            q_head = 0;
    size_t            q_tail = 0;
    size_t            q_count = 0;

    DedupEntry        dedup[kDedupCapacity]{};
    ULONGLONG         last_welcome_tick = 0;
    ULONGLONG         last_gc_tick = 0;

    void*             target_join = nullptr;
    void*             orig_join = nullptr;

    std::atomic<uint64_t> hooks_installed{0};
    std::atomic<uint64_t> hooks_enabled{0};
    std::atomic<uint64_t> events_enqueued{0};
    std::atomic<uint64_t> events_dropped{0};
    std::atomic<uint64_t> welcomes_emitted{0};
    std::atomic<uint64_t> gc_runs{0};
    std::atomic<uint64_t> gc_evicted{0};
    std::atomic<uint64_t> seh_caught{0};
    std::atomic<uint64_t> chat_sent{0};
    std::atomic<uint64_t> chat_failed{0};

    wchar_t           dir_path[MAX_PATH]{};
    wchar_t           log_path[MAX_PATH]{};
    wchar_t           cfg_path[MAX_PATH]{};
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
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    for (; i + 1 < dst_sz && src[i] != '\0'; ++i) dst[i] = src[i];
    dst[i] = '\0';
}

void AppendLog(const char* level, const char* msg) {
    if (g_bot.log_path[0] == L'\0') return;
    HANDLE h = CreateFileW(
        g_bot.log_path, FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr
    );
    if (h == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME st{};
    GetLocalTime(&st);
    char line[640];
    int n = std::snprintf(
        line, sizeof(line),
        "%02u:%02u:%02u.%03u [%s] %s\r\n",
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        level ? level : "INFO", msg ? msg : ""
    );
    if (n > 0) {
        DWORD written = 0;
        WriteFile(h, line, static_cast<DWORD>(n), &written, nullptr);
    }
    CloseHandle(h);
}


struct MainWindowSearch {
    DWORD pid;
    HWND window;
    long long area;
};

BOOL CALLBACK FindMainWindowForPid(HWND hwnd, LPARAM parameter) {
    auto* search = reinterpret_cast<MainWindowSearch*>(parameter);
    DWORD owner_pid = 0;
    GetWindowThreadProcessId(hwnd, &owner_pid);
    if (owner_pid != search->pid || !IsWindowVisible(hwnd) ||
        GetWindow(hwnd, GW_OWNER) != nullptr) return TRUE;

    RECT rect{};
    if (!GetWindowRect(hwnd, &rect)) return TRUE;
    const long long area = static_cast<long long>(rect.right - rect.left) *
                           static_cast<long long>(rect.bottom - rect.top);
    if (area > search->area) {
        search->area = area;
        search->window = hwnd;
    }
    return TRUE;
}

bool ContainsInsensitive(const std::wstring& text, const wchar_t* token) {
    const size_t token_length = token ? std::wcslen(token) : 0;
    if (token_length == 0 || text.size() < token_length) return false;
    for (size_t i = 0; i + token_length <= text.size(); ++i) {
        size_t j = 0;
        for (; j < token_length; ++j) {
            if (std::towlower(text[i + j]) != std::towlower(token[j])) break;
        }
        if (j == token_length) return true;
    }
    return false;
}

int ChatInputScore(const std::wstring& name, const std::wstring& automation_id) {
    const wchar_t* strong[] = {
        L"聊天输入", L"输入聊天", L"消息输入", L"输入消息",
        L"chatinput", L"chat_input", L"messageinput", L"message_input"
    };
    const wchar_t* weak[] = {
        L"聊天", L"消息", L"chat", L"message", L"input", L"输入"
    };
    for (const wchar_t* token : strong) {
        if (ContainsInsensitive(name, token) || ContainsInsensitive(automation_id, token)) return 100;
    }
    int score = 0;
    for (const wchar_t* token : weak) {
        if (ContainsInsensitive(name, token)) score += 20;
        if (ContainsInsensitive(automation_id, token)) score += 10;
    }
    return score;
}

void SetSendError(char* error, size_t error_size, const char* message) {
    if (error && error_size) std::snprintf(error, error_size, "%s", message ? message : "unknown error");
}

bool SendChatMessageUtf8(const char* message, char* error, size_t error_size) {
    if (!message || !message[0]) {
        SetSendError(error, error_size, "empty chat message");
        return false;
    }
    if (!g_bot.cfg.chat_enabled) {
        SetSendError(error, error_size, "chat sending is disabled in yy_bot.ini");
        return false;
    }

    const int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, message, -1, nullptr, 0);
    if (required <= 1) {
        SetSendError(error, error_size, "message is not valid UTF-8");
        return false;
    }
    std::wstring wide_message(static_cast<size_t>(required), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, message, -1,
                             &wide_message[0], required)) {
        SetSendError(error, error_size, "UTF-8 conversion failed");
        return false;
    }
    wide_message.resize(static_cast<size_t>(required - 1));

    const HRESULT com_result = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool uninitialize_com = (com_result == S_OK || com_result == S_FALSE);
    if (FAILED(com_result) && com_result != RPC_E_CHANGED_MODE) {
        char detail[96];
        std::snprintf(detail, sizeof(detail), "COM initialization failed: 0x%08lX",
                      static_cast<unsigned long>(com_result));
        SetSendError(error, error_size, detail);
        return false;
    }

    bool sent = false;
    IUIAutomation* automation = nullptr;
    IUIAutomationElement* root = nullptr;
    IUIAutomationCondition* condition = nullptr;
    IUIAutomationElementArray* elements = nullptr;
    IUIAutomationElement* chosen = nullptr;
    IUIAutomationValuePattern* chosen_value = nullptr;

    MainWindowSearch search{ GetCurrentProcessId(), nullptr, 0 };
    EnumWindows(FindMainWindowForPid, reinterpret_cast<LPARAM>(&search));
    if (!search.window) {
        SetSendError(error, error_size, "YY main window was not found");
        goto cleanup;
    }

    ShowWindow(search.window, SW_RESTORE);
    SetForegroundWindow(search.window);
    Sleep(120);

    {
        const HRESULT hr = CoCreateInstance(CLSID_CUIAutomation, nullptr, CLSCTX_INPROC_SERVER,
                                             IID_IUIAutomation,
                                             reinterpret_cast<void**>(&automation));
        if (FAILED(hr) || !automation) {
            char detail[96];
            std::snprintf(detail, sizeof(detail), "UI Automation unavailable: 0x%08lX",
                          static_cast<unsigned long>(hr));
            SetSendError(error, error_size, detail);
            goto cleanup;
        }
    }
    {
        const HRESULT hr = automation->ElementFromHandle(search.window, &root);
        if (FAILED(hr) || !root) {
            SetSendError(error, error_size, "cannot inspect YY window accessibility tree");
            goto cleanup;
        }
    }
    {
        VARIANT control_type;
        VariantInit(&control_type);
        V_VT(&control_type) = VT_I4;
        V_I4(&control_type) = UIA_EditControlTypeId;
        const HRESULT hr = automation->CreatePropertyCondition(
            UIA_ControlTypePropertyId, control_type, &condition);
        VariantClear(&control_type);
        if (FAILED(hr) || !condition) {
            SetSendError(error, error_size, "cannot create UI Automation edit-control query");
            goto cleanup;
        }
    }
    {
        const HRESULT hr = root->FindAll(TreeScope_Subtree, condition, &elements);
        if (FAILED(hr) || !elements) {
            SetSendError(error, error_size, "cannot enumerate YY text input controls");
            goto cleanup;
        }
    }

    {
        int count = 0;
        int best_score = 0;
        bool ambiguous = false;
        static std::atomic<bool> scan_logged{false};
        const bool log_scan = !scan_logged.exchange(true, std::memory_order_acq_rel);
        elements->get_Length(&count);
        if (log_scan) {
            char summary[96];
            std::snprintf(summary, sizeof(summary), "YY UI Automation exposed %d edit controls", count);
            AppendLog("UIA_SCAN", summary);
        }
        for (int i = 0; i < count; ++i) {
            IUIAutomationElement* element = nullptr;
            if (FAILED(elements->GetElement(i, &element)) || !element) continue;

            BOOL enabled = FALSE;
            BOOL focusable = FALSE;
            element->get_CurrentIsEnabled(&enabled);
            element->get_CurrentIsKeyboardFocusable(&focusable);

            BSTR name = nullptr;
            BSTR automation_id = nullptr;
            element->get_CurrentName(&name);
            element->get_CurrentAutomationId(&automation_id);
            const std::wstring name_text = name ? name : L"";
            const std::wstring id_text = automation_id ? automation_id : L"";
            if (name) SysFreeString(name);
            if (automation_id) SysFreeString(automation_id);

            const int score = (enabled && focusable) ? ChatInputScore(name_text, id_text) : 0;
            if (log_scan) {
                char name_utf8[128]{};
                char id_utf8[128]{};
                if (!name_text.empty()) WideCharToMultiByte(CP_UTF8, 0, name_text.c_str(), -1,
                                                             name_utf8, sizeof(name_utf8), nullptr, nullptr);
                if (!id_text.empty()) WideCharToMultiByte(CP_UTF8, 0, id_text.c_str(), -1,
                                                          id_utf8, sizeof(id_utf8), nullptr, nullptr);
                char detail[320];
                std::snprintf(detail, sizeof(detail), "name=%s | automation_id=%s | enabled=%d | focusable=%d | score=%d",
                              name_utf8, id_utf8, enabled ? 1 : 0, focusable ? 1 : 0, score);
                AppendLog("UIA_EDIT", detail);
            }
            if (score > 0) {
                IUnknown* unknown_pattern = nullptr;
                IUIAutomationValuePattern* value_pattern = nullptr;
                if (SUCCEEDED(element->GetCurrentPattern(UIA_ValuePatternId, &unknown_pattern)) &&
                    unknown_pattern) {
                    unknown_pattern->QueryInterface(IID_IUIAutomationValuePattern,
                                                    reinterpret_cast<void**>(&value_pattern));
                    unknown_pattern->Release();
                }
                if (value_pattern) {
                    if (score > best_score) {
                        if (chosen) chosen->Release();
                        if (chosen_value) chosen_value->Release();
                        chosen = element;
                        chosen_value = value_pattern;
                        element->AddRef();
                        best_score = score;
                        ambiguous = false;
                    } else if (score == best_score) {
                        ambiguous = true;
                        value_pattern->Release();
                    } else {
                        value_pattern->Release();
                    }
                }
            }
            element->Release();
        }

        if (!chosen) {
            char detail[128];
            std::snprintf(detail, sizeof(detail),
                          "no accessible YY chat input found (edit controls=%d); nothing was sent", count);
            SetSendError(error, error_size, detail);
            goto cleanup;
        }
        if (ambiguous) {
            SetSendError(error, error_size,
                         "multiple chat input candidates found; refusing to send to an uncertain control");
            goto cleanup;
        }
    }

    {
        BSTR current_value = nullptr;
        const HRESULT value_result = chosen_value->get_CurrentValue(&current_value);
        if (FAILED(value_result)) {
            SetSendError(error, error_size, "cannot verify whether YY chat input is empty");
            goto cleanup;
        }
        const bool has_text = current_value && SysStringLen(current_value) != 0;
        if (current_value) SysFreeString(current_value);
        if (has_text) {
            SetSendError(error, error_size,
                         "YY chat input already contains text; refusing to overwrite user text");
            goto cleanup;
        }

        if (FAILED(chosen->SetFocus())) {
            SetSendError(error, error_size, "cannot focus YY chat input");
            goto cleanup;
        }
        Sleep(100);

        DWORD foreground_pid = 0;
        const HWND foreground = GetForegroundWindow();
        if (foreground) GetWindowThreadProcessId(foreground, &foreground_pid);
        if (foreground_pid != GetCurrentProcessId()) {
            SetSendError(error, error_size, "YY is not foreground; message was not sent");
            goto cleanup;
        }

        IUIAutomationElement* focused = nullptr;
        BOOL same_element = FALSE;
        if (SUCCEEDED(automation->GetFocusedElement(&focused)) && focused) {
            automation->CompareElements(chosen, focused, &same_element);
            focused->Release();
        }
        if (!same_element) {
            SetSendError(error, error_size,
                         "keyboard focus is not on the selected YY chat input; message was not sent");
            goto cleanup;
        }

        BSTR value_to_set = SysAllocString(wide_message.c_str());
        if (!value_to_set) {
            SetSendError(error, error_size, "cannot allocate chat message text");
            goto cleanup;
        }
        const HRESULT set_result = chosen_value->SetValue(value_to_set);
        SysFreeString(value_to_set);
        if (FAILED(set_result)) {
            char detail[96];
            std::snprintf(detail, sizeof(detail), "setting YY chat text failed: 0x%08lX",
                          static_cast<unsigned long>(set_result));
            SetSendError(error, error_size, detail);
            goto cleanup;
        }

        INPUT enter[2]{};
        enter[0].type = INPUT_KEYBOARD;
        enter[0].ki.wVk = VK_RETURN;
        enter[1] = enter[0];
        enter[1].ki.dwFlags = KEYEVENTF_KEYUP;
        if (SendInput(2, enter, sizeof(INPUT)) != 2) {
            SetSendError(error, error_size,
                         "text was placed in the chat input, but Enter could not be sent");
            goto cleanup;
        }
        sent = true;
    }

cleanup:
    if (chosen_value) chosen_value->Release();
    if (chosen) chosen->Release();
    if (elements) elements->Release();
    if (condition) condition->Release();
    if (root) root->Release();
    if (automation) automation->Release();
    if (uninitialize_com) CoUninitialize();
    return sent;
}

void FormatWelcome(const char* uid, const char* nick, const char* tpl, char* out, size_t out_sz) {
    const char* safe_nick = (nick && nick[0]) ? nick : uid;
    size_t oi = 0;
    for (size_t i = 0; tpl[i] != '\0' && oi + 1 < out_sz; ) {
        if (std::strncmp(&tpl[i], "{nick}", 6) == 0) {
            for (size_t k = 0; safe_nick[k] && oi + 1 < out_sz; ++k) out[oi++] = safe_nick[k];
            i += 6;
        } else if (std::strncmp(&tpl[i], "{uid}", 5) == 0) {
            for (size_t k = 0; uid[k] && oi + 1 < out_sz; ++k) out[oi++] = uid[k];
            i += 5;
        } else {
            out[oi++] = tpl[i++];
        }
    }
    out[oi] = '\0';
}

void ManualGC_Locked(ULONGLONG now, bool force_trim) {
    uint64_t evicted = 0;
    size_t used = 0;
    size_t oldest_idx = 0;
    ULONGLONG oldest_exp = (std::numeric_limits<ULONGLONG>::max)();

    for (size_t i = 0; i < kDedupCapacity; ++i) {
        if (!g_bot.dedup[i].used) continue;
        if (now >= g_bot.dedup[i].expire_tick) {
            g_bot.dedup[i].used = false;
            g_bot.dedup[i].hash = 0;
            g_bot.dedup[i].expire_tick = 0;
            ++evicted;
        } else {
            ++used;
            if (g_bot.dedup[i].expire_tick < oldest_exp) {
                oldest_exp = g_bot.dedup[i].expire_tick;
                oldest_idx = i;
            }
        }
    }

    if (force_trim && used >= (kDedupCapacity * 3) / 4) {
        g_bot.dedup[oldest_idx].used = false;
        g_bot.dedup[oldest_idx].hash = 0;
        g_bot.dedup[oldest_idx].expire_tick = 0;
        ++evicted;
    }

    g_bot.last_gc_tick = now;
    g_bot.gc_runs.fetch_add(1, std::memory_order_relaxed);
    if (evicted > 0) g_bot.gc_evicted.fetch_add(evicted, std::memory_order_relaxed);
}

bool CheckAndMarkDedup_Locked(uint64_t h, ULONGLONG now) {
    size_t slot = static_cast<size_t>(h % kDedupCapacity);
    size_t free_slot = kDedupCapacity;

    for (size_t p = 0; p < kDedupCapacity; ++p) {
        size_t idx = (slot + p) % kDedupCapacity;
        DedupEntry& e = g_bot.dedup[idx];
        if (!e.used) {
            if (free_slot == kDedupCapacity) free_slot = idx;
            break;
        }
        if (e.hash == h) {
            if (now < e.expire_tick) return false;
            e.expire_tick = now + g_bot.cfg.dedup_ttl_ms;
            return true;
        }
    }

    if (free_slot == kDedupCapacity) {
        ManualGC_Locked(now, true);
        for (size_t p = 0; p < kDedupCapacity; ++p) {
            size_t idx = (slot + p) % kDedupCapacity;
            if (!g_bot.dedup[idx].used) { free_slot = idx; break; }
        }
        if (free_slot == kDedupCapacity) return false;
    }

    g_bot.dedup[free_slot].used = true;
    g_bot.dedup[free_slot].hash = h;
    g_bot.dedup[free_slot].expire_tick = now + g_bot.cfg.dedup_ttl_ms;
    return true;
}

void EnqueueWelcome(const char* uid, const char* nick, bool bypass_cooldown) {
    if (!uid || !uid[0] || g_bot.paused.load(std::memory_order_acquire)) return;
    const ULONGLONG now = GetTickCount64();

    EnterCriticalSection(&g_bot.cs);
    if (!bypass_cooldown && (now - g_bot.last_welcome_tick < g_bot.cfg.cooldown_ms)) {
        LeaveCriticalSection(&g_bot.cs);
        g_bot.events_dropped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    const uint64_t h = HashStr64(uid);
    if (!bypass_cooldown && !CheckAndMarkDedup_Locked(h, now)) {
        LeaveCriticalSection(&g_bot.cs);
        g_bot.events_dropped.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (g_bot.q_count >= kQueueCapacity) {
        LeaveCriticalSection(&g_bot.cs);
        g_bot.events_dropped.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    WelcomeEvent& ev = g_bot.queue[g_bot.q_tail];
    SafeCopy(ev.uid, sizeof(ev.uid), uid);
    SafeCopy(ev.nick, sizeof(ev.nick), (nick && nick[0]) ? nick : uid);
    FormatWelcome(ev.uid, ev.nick, g_bot.cfg.welcome_tpl, ev.message, sizeof(ev.message));
    std::snprintf(ev.formatted, sizeof(ev.formatted), "WELCOME|%s|%s|%s", ev.uid, ev.nick, ev.message);
    ev.tick = now;

    g_bot.q_tail = (g_bot.q_tail + 1) % kQueueCapacity;
    ++g_bot.q_count;
    if (!bypass_cooldown) g_bot.last_welcome_tick = now;
    LeaveCriticalSection(&g_bot.cs);

    g_bot.events_enqueued.fetch_add(1, std::memory_order_relaxed);
}

bool PopWelcome(WelcomeEvent* out) {
    if (!out) return false;
    bool ok = false;
    EnterCriticalSection(&g_bot.cs);
    if (g_bot.q_count > 0) {
        *out = g_bot.queue[g_bot.q_head];
        g_bot.q_head = (g_bot.q_head + 1) % kQueueCapacity;
        --g_bot.q_count;
        ok = true;
    }
    LeaveCriticalSection(&g_bot.cs);
    return ok;
}

uintptr_t FindPattern(uintptr_t base, size_t size, const char* sig) {
    if (!base || size < 4 || !sig || !sig[0]) return 0;
    uint8_t bytes[kSigMaxBytes]{};
    char mask[kSigMaxBytes]{};
    size_t len = 0;

    const char* p = sig;
    while (*p && len < kSigMaxBytes) {
        while (*p == ' ') ++p;
        if (!*p) break;
        if (p[0] == '?' && p[1] == '?') {
            bytes[len] = 0; mask[len] = '?'; ++len; p += 2;
        } else {
            char hex[3] = { p[0], p[1], '\0' };
            char* endp = nullptr;
            unsigned long v = std::strtoul(hex, &endp, 16);
            if (endp != hex + 2) return 0;
            bytes[len] = static_cast<uint8_t>(v); mask[len] = 'x'; ++len; p += 2;
        }
    }
    if (len == 0) return 0;

    const uint8_t* mem = reinterpret_cast<const uint8_t*>(base);
    for (size_t i = 0; i + len <= size; ++i) {
        bool ok = true;
        for (size_t j = 0; j < len; ++j) {
            if (mask[j] == 'x' && mem[i + j] != bytes[j]) { ok = false; break; }
        }
        if (ok) return base + i;
    }
    return 0;
}

using JoinChannelFn = void(__fastcall*)(void* ctx, const char* uid, const char* nick);

void __fastcall HookedJoinChannel(void* ctx, const char* uid, const char* nick) {
    thread_local bool reentrancy_guard = false;
    if (!reentrancy_guard && g_bot.running.load(std::memory_order_acquire)) {
        reentrancy_guard = true;
        __try {
            char safe_uid[kUidMaxLen] = {};
            char safe_nick[kNickMaxLen] = {};
            if (uid && !IsBadStringPtrA(uid, kUidMaxLen)) SafeCopy(safe_uid, sizeof(safe_uid), uid);
            if (nick && !IsBadStringPtrA(nick, kNickMaxLen)) SafeCopy(safe_nick, sizeof(safe_nick), nick);
            if (safe_uid[0] != '\0') EnqueueWelcome(safe_uid, safe_nick, false);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            g_bot.seh_caught.fetch_add(1, std::memory_order_relaxed);
        }
        reentrancy_guard = false;
    }
    auto orig = reinterpret_cast<JoinChannelFn>(g_bot.orig_join);
    if (orig) orig(ctx, uid, nick);
}

void LoadConfig() {
    if (g_bot.cfg_path[0] == L'\0') return;
    g_bot.cfg.cooldown_ms   = GetPrivateProfileIntA("bot", "cooldown_ms", 3000, "yy_bot.ini");
    g_bot.cfg.dedup_ttl_ms  = static_cast<ULONGLONG>(GetPrivateProfileIntA("bot", "dedup_ttl_sec", 3600, "yy_bot.ini")) * 1000ULL;
    g_bot.cfg.gc_interval_ms= static_cast<ULONGLONG>(GetPrivateProfileIntA("bot", "gc_interval_sec", 15, "yy_bot.ini")) * 1000ULL;
    g_bot.cfg.dry_run       = GetPrivateProfileIntA("hook", "dry_run", 1, "yy_bot.ini") != 0;
    g_bot.cfg.chat_enabled  = GetPrivateProfileIntA("chat", "enabled", 1, "yy_bot.ini") != 0;
    g_bot.cfg.send_startup_message = GetPrivateProfileIntA("chat", "send_startup_message", 1, "yy_bot.ini") != 0;
    g_bot.cfg.send_welcome_messages = GetPrivateProfileIntA("chat", "send_welcome_messages", 1, "yy_bot.ini") != 0;

    GetPrivateProfileStringW(L"hook", L"target_module", L"", g_bot.cfg.target_module, 128, g_bot.cfg_path);
    GetPrivateProfileStringA("hook", "pattern", "", g_bot.cfg.pattern, sizeof(g_bot.cfg.pattern), "yy_bot.ini");
    GetPrivateProfileStringA("bot", "welcome_template", "欢迎 {nick} ({uid}) 进入频道！",
                             g_bot.cfg.welcome_tpl, sizeof(g_bot.cfg.welcome_tpl), "yy_bot.ini");

    // 若配置目录不在当前工作目录，改用完整路径读取
    char cfg_utf8[MAX_PATH]{};
    WideCharToMultiByte(CP_ACP, 0, g_bot.cfg_path, -1, cfg_utf8, MAX_PATH, nullptr, nullptr);
    if (cfg_utf8[0]) {
        g_bot.cfg.cooldown_ms    = GetPrivateProfileIntA("bot", "cooldown_ms", g_bot.cfg.cooldown_ms, cfg_utf8);
        g_bot.cfg.dedup_ttl_ms   = static_cast<ULONGLONG>(GetPrivateProfileIntA("bot", "dedup_ttl_sec", static_cast<int>(g_bot.cfg.dedup_ttl_ms / 1000ULL), cfg_utf8)) * 1000ULL;
        g_bot.cfg.gc_interval_ms = static_cast<ULONGLONG>(GetPrivateProfileIntA("bot", "gc_interval_sec", static_cast<int>(g_bot.cfg.gc_interval_ms / 1000ULL), cfg_utf8)) * 1000ULL;
        g_bot.cfg.dry_run        = GetPrivateProfileIntA("hook", "dry_run", g_bot.cfg.dry_run ? 1 : 0, cfg_utf8) != 0;
        g_bot.cfg.chat_enabled = GetPrivateProfileIntA("chat", "enabled", g_bot.cfg.chat_enabled ? 1 : 0, cfg_utf8) != 0;
        g_bot.cfg.send_startup_message = GetPrivateProfileIntA("chat", "send_startup_message", g_bot.cfg.send_startup_message ? 1 : 0, cfg_utf8) != 0;
        g_bot.cfg.send_welcome_messages = GetPrivateProfileIntA("chat", "send_welcome_messages", g_bot.cfg.send_welcome_messages ? 1 : 0, cfg_utf8) != 0;
        GetPrivateProfileStringA("hook", "pattern", g_bot.cfg.pattern, g_bot.cfg.pattern, sizeof(g_bot.cfg.pattern), cfg_utf8);
        GetPrivateProfileStringA("bot", "welcome_template", g_bot.cfg.welcome_tpl, g_bot.cfg.welcome_tpl, sizeof(g_bot.cfg.welcome_tpl), cfg_utf8);
    }
}

void HandleControlLine(HANDLE hPipe, const char* cmd) {
    DWORD written = 0;
    auto send_line = [&](const char* s) {
        WriteFile(hPipe, s, static_cast<DWORD>(std::strlen(s)), &written, nullptr);
    };

    if (std::strncmp(cmd, "PING", 4) == 0) {
        send_line("PONG|v1.0.0\n");
    } else if (std::strncmp(cmd, "GC", 2) == 0) {
        EnterCriticalSection(&g_bot.cs);
        ManualGC_Locked(GetTickCount64(), true);
        LeaveCriticalSection(&g_bot.cs);
        send_line("GC|OK\n");
    } else if (std::strncmp(cmd, "PAUSE", 5) == 0) {
        g_bot.paused.store(true, std::memory_order_release);
        send_line("STATE|PAUSED\n");
    } else if (std::strncmp(cmd, "RESUME", 6) == 0) {
        g_bot.paused.store(false, std::memory_order_release);
        send_line("STATE|RUNNING\n");
    } else if (std::strncmp(cmd, "STATS", 5) == 0) {
        size_t used = 0;
        EnterCriticalSection(&g_bot.cs);
        for (size_t i = 0; i < kDedupCapacity; ++i) if (g_bot.dedup[i].used) ++used;
        size_t qd = g_bot.q_count;
        LeaveCriticalSection(&g_bot.cs);

        char buf[320];
        std::snprintf(
            buf, sizeof(buf),
            "STATS|hooks=%llu/%llu|enq=%llu|drop=%llu|emit=%llu|tx=%llu|txfail=%llu|gc=%llu(%llu)|seh=%llu|q=%zu|dedup=%zu|dry=%d\n",
            static_cast<unsigned long long>(g_bot.hooks_enabled.load()),
            static_cast<unsigned long long>(g_bot.hooks_installed.load()),
            static_cast<unsigned long long>(g_bot.events_enqueued.load()),
            static_cast<unsigned long long>(g_bot.events_dropped.load()),
            static_cast<unsigned long long>(g_bot.welcomes_emitted.load()),
            static_cast<unsigned long long>(g_bot.chat_sent.load()),
            static_cast<unsigned long long>(g_bot.chat_failed.load()),
            static_cast<unsigned long long>(g_bot.gc_runs.load()),
            static_cast<unsigned long long>(g_bot.gc_evicted.load()),
            static_cast<unsigned long long>(g_bot.seh_caught.load()),
            qd, used, g_bot.cfg.dry_run ? 1 : 0
        );
        send_line(buf);
     } else if (std::strncmp(cmd, "TEST ", 5) == 0) {
        char uid[kUidMaxLen] = {};
        char nick[kNickMaxLen] = {};
        if (sscanf_s(cmd + 5, "%63s %127[^\r\n]",
                     uid, static_cast<unsigned>(sizeof(uid)),
                     nick, static_cast<unsigned>(sizeof(nick))) >= 1) {
            EnqueueWelcome(uid, nick[0] ? nick : uid, true);
            send_line("TEST|QUEUED\n");
        } else {
            send_line("ERR|BAD_TEST_ARGS\n");
        }
    } else if (std::strncmp(cmd, "STOP", 4) == 0) {
        send_line("STATE|STOPPING\n");
        g_bot.running.store(false, std::memory_order_release);
    }
}

DWORD WINAPI PipeServerThread(LPVOID) {
    while (g_bot.running.load(std::memory_order_acquire)) {
        HANDLE hPipe = CreateNamedPipeW(
            g_bot.pipe_name,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1, 8192, 8192, 0, nullptr
        );
        if (hPipe == INVALID_HANDLE_VALUE) { Sleep(400); continue; }

        BOOL connected = ConnectNamedPipe(hPipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            const char* hello = "READY|v1.0.0\n";
            DWORD written = 0;
            WriteFile(hPipe, hello, static_cast<DWORD>(std::strlen(hello)), &written, nullptr);

            char read_buf[512];
            while (g_bot.running.load(std::memory_order_acquire)) {
                WelcomeEvent ev{};
                while (PopWelcome(&ev)) {
                    AppendLog("WELCOME_EVENT", ev.formatted);
                    char status_line[640]{};
                    int n = 0;
                    if (g_bot.cfg.send_welcome_messages) {
                        char send_error[192]{};
                        if (SendChatMessageUtf8(ev.message, send_error, sizeof(send_error))) {
                            g_bot.chat_sent.fetch_add(1, std::memory_order_relaxed);
                            g_bot.welcomes_emitted.fetch_add(1, std::memory_order_relaxed);
                            AppendLog("WELCOME_SENT", ev.message);
                            n = std::snprintf(status_line, sizeof(status_line),
                                              "CHAT_SENT|WELCOME|%s|%s\n", ev.nick, ev.message);
                        } else {
                            g_bot.chat_failed.fetch_add(1, std::memory_order_relaxed);
                            AppendLog("WELCOME_SEND_FAIL", send_error);
                            n = std::snprintf(status_line, sizeof(status_line),
                                              "CHAT_SEND_FAIL|WELCOME|%s\n", send_error);
                        }
                    } else {
                        AppendLog("WELCOME_SKIPPED", "send_welcome_messages=0");
                        n = std::snprintf(status_line, sizeof(status_line),
                                          "CHAT_SEND_DISABLED|WELCOME\n");
                    }
                    if (n > 0 && !WriteFile(hPipe, status_line, static_cast<DWORD>(n),
                                            &written, nullptr)) goto pipe_done;
                }

                DWORD avail = 0;
                if (PeekNamedPipe(hPipe, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
                    DWORD got = 0;
                    if (ReadFile(hPipe, read_buf, sizeof(read_buf) - 1, &got, nullptr) && got > 0) {
                        read_buf[got] = '\0';
                        HandleControlLine(hPipe, read_buf);
                    }
                }
                Sleep(40);
            }
        }
    pipe_done:
        DisconnectNamedPipe(hPipe);
        CloseHandle(hPipe);
    }
    return 0;
}

void InstallConfiguredHook() {
    if (MH_Initialize() != MH_OK) {
        AppendLog("ERR", "MH_Initialize failed");
        return;
    }

    if (g_bot.cfg.dry_run || g_bot.cfg.pattern[0] == '\0') {
        AppendLog("WARN", "Join hook inactive: dry_run=1 or no target pattern configured; startup chat sender remains available");
        return;
    }

    HMODULE hMod = g_bot.cfg.target_module[0]
        ? GetModuleHandleW(g_bot.cfg.target_module)
        : GetModuleHandleW(nullptr);
    MODULEINFO mi{};
    if (!hMod || !GetModuleInformation(GetCurrentProcess(), hMod, &mi, sizeof(mi))) {
        AppendLog("ERR", "Target module not found, fallback to DRY_RUN");
        g_bot.cfg.dry_run = true;
        return;
    }

    uintptr_t addr = FindPattern(reinterpret_cast<uintptr_t>(mi.lpBaseOfDll), mi.SizeOfImage, g_bot.cfg.pattern);
    if (!addr) {
        AppendLog("ERR", "Signature not found, fallback to DRY_RUN");
        g_bot.cfg.dry_run = true;
        return;
    }

    g_bot.target_join = reinterpret_cast<void*>(addr);
    if (MH_CreateHook(g_bot.target_join, &HookedJoinChannel, &g_bot.orig_join) == MH_OK &&
        MH_EnableHook(g_bot.target_join) == MH_OK) {
        g_bot.hooks_installed.store(1, std::memory_order_relaxed);
        g_bot.hooks_enabled.store(1, std::memory_order_relaxed);
        AppendLog("INFO", "Hook installed and enabled");
    } else {
        AppendLog("ERR", "MH_CreateHook/Enable failed");
    }
}

DWORD WINAPI WorkerThread(LPVOID) {
    LoadConfig();
    AppendLog("INFO", "YY Bot Hook v1.0.0 initialized");
    InstallConfiguredHook();

    g_bot.pipe_thread = CreateThread(nullptr, 0, PipeServerThread, nullptr, 0, nullptr);

    if (g_bot.cfg.chat_enabled && g_bot.cfg.send_startup_message) {
        const char* startup_message = u8"YY机器人已成功启动！";
        char send_error[192]{};
        bool sent = false;
        for (int attempt = 0; attempt < 10 && g_bot.running.load(std::memory_order_acquire); ++attempt) {
            if (SendChatMessageUtf8(startup_message, send_error, sizeof(send_error))) {
                sent = true;
                break;
            }
            if (attempt != 9) Sleep(700);
        }
        if (sent) {
            g_bot.chat_sent.fetch_add(1, std::memory_order_relaxed);
            AppendLog("CHAT_TX", startup_message);
        } else {
            g_bot.chat_failed.fetch_add(1, std::memory_order_relaxed);
            AppendLog("CHAT_TX_FAIL", send_error);
        }
    }

    while (g_bot.running.load(std::memory_order_acquire)) {
        const ULONGLONG now = GetTickCount64();
        if (now - g_bot.last_gc_tick >= g_bot.cfg.gc_interval_ms) {
            EnterCriticalSection(&g_bot.cs);
            ManualGC_Locked(now, false);
            LeaveCriticalSection(&g_bot.cs);
        }
        Sleep(200);
    }

    if (g_bot.pipe_thread) {
        // ConnectNamedPipe is synchronous; cancel it so shutdown also works
        // when the loader disconnects before the server accepts a client.
        CancelSynchronousIo(g_bot.pipe_thread);
        const DWORD pipe_wait = WaitForSingleObject(g_bot.pipe_thread, 5000);
        if (pipe_wait == WAIT_TIMEOUT) {
            AppendLog("ERR", "Pipe thread is still active; waiting to keep DLL code mapped safely");
            WaitForSingleObject(g_bot.pipe_thread, INFINITE);
        }
        CloseHandle(g_bot.pipe_thread);
        g_bot.pipe_thread = nullptr;
    }

    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    AppendLog("INFO", "YY Bot Hook v1.0.0 unloaded cleanly");
    return 0;
}

void InitPaths(HMODULE hMod) {
    const DWORD pid = GetCurrentProcessId();
    if (GetModuleFileNameW(hMod, g_bot.dir_path, MAX_PATH) > 0) {
        wchar_t* slash = wcsrchr(g_bot.dir_path, L'\\');
        if (slash) *(slash + 1) = L'\0';
    }
    _snwprintf_s(g_bot.log_path, MAX_PATH, _TRUNCATE, L"%syy_bot_%lu.log", g_bot.dir_path, pid);
    _snwprintf_s(g_bot.cfg_path, MAX_PATH, _TRUNCATE, L"%syy_bot.ini", g_bot.dir_path);
    _snwprintf_s(g_bot.pipe_name, 128, _TRUNCATE, L"\\\\.\\pipe\\yy_bot_v1_%lu", pid);
}

} // namespace

extern "C" __declspec(dllexport) void YYBot_GetStats(BotStats* out) {
    if (!out) return;
    out->hooks_installed  = g_bot.hooks_installed.load(std::memory_order_relaxed);
    out->hooks_enabled    = g_bot.hooks_enabled.load(std::memory_order_relaxed);
    out->events_enqueued  = g_bot.events_enqueued.load(std::memory_order_relaxed);
    out->events_dropped   = g_bot.events_dropped.load(std::memory_order_relaxed);
    out->welcomes_emitted = g_bot.welcomes_emitted.load(std::memory_order_relaxed);
    out->gc_runs          = g_bot.gc_runs.load(std::memory_order_relaxed);
    out->gc_evicted       = g_bot.gc_evicted.load(std::memory_order_relaxed);
    out->seh_caught       = g_bot.seh_caught.load(std::memory_order_relaxed);
    out->chat_sent        = g_bot.chat_sent.load(std::memory_order_relaxed);
    out->chat_failed      = g_bot.chat_failed.load(std::memory_order_relaxed);
    out->dry_run          = g_bot.cfg.dry_run ? 1u : 0u;
    out->reserved         = 0;

    size_t used = 0;
    if (g_bot.cs_ready) {
        EnterCriticalSection(&g_bot.cs);
        out->queue_depth = g_bot.q_count;
        for (size_t i = 0; i < kDedupCapacity; ++i) if (g_bot.dedup[i].used) ++used;
        LeaveCriticalSection(&g_bot.cs);
    }
    out->dedup_used = used;
}

extern "C" __declspec(dllexport) void YYBot_ManualGC(int force_trim) {
    if (!g_bot.cs_ready) return;
    EnterCriticalSection(&g_bot.cs);
    ManualGC_Locked(GetTickCount64(), force_trim != 0);
    LeaveCriticalSection(&g_bot.cs);
}

extern "C" __declspec(dllexport) void YYBot_SetPaused(int paused) {
    g_bot.paused.store(paused != 0, std::memory_order_release);
}

// The loader calls this remotely before FreeLibrary, outside the loader lock.
extern "C" __declspec(dllexport) DWORD WINAPI YYBot_StopAndWait(LPVOID timeout_parameter) {
    g_bot.running.store(false, std::memory_order_release);
    if (!g_bot.worker_thread) return 1u;
    DWORD timeout = static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(timeout_parameter));
    if (timeout == 0) timeout = 8000;
    return WaitForSingleObject(g_bot.worker_thread, timeout) == WAIT_OBJECT_0 ? 1u : 0u;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH: {
        DisableThreadLibraryCalls(hModule);
        g_bot.module = hModule;
        InitializeCriticalSection(&g_bot.cs);
        g_bot.cs_ready = true;
        InitPaths(hModule);
        g_bot.running.store(true, std::memory_order_release);

        g_bot.worker_thread = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
        if (!g_bot.worker_thread) {
            g_bot.running.store(false, std::memory_order_release);
            DeleteCriticalSection(&g_bot.cs);
            g_bot.cs_ready = false;
            return FALSE;
        }
        break;
    }
    case DLL_PROCESS_DETACH: {
        g_bot.running.store(false, std::memory_order_release);
        // YYBot_StopAndWait must finish the worker before FreeLibrary.
        // Never wait for a worker while the Windows loader lock is held.
        if (g_bot.worker_thread && WaitForSingleObject(g_bot.worker_thread, 0) == WAIT_OBJECT_0) {
            CloseHandle(g_bot.worker_thread);
            g_bot.worker_thread = nullptr;
        }
        if (g_bot.cs_ready) {
            DeleteCriticalSection(&g_bot.cs);
            g_bot.cs_ready = false;
        }
        break;
    }
    }
    return TRUE;
}
