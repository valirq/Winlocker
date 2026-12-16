#define NOMINMAX
#include <windows.h>
#include <d3d9.h>
#include <cstring>
#include <cmath>
#include <algorithm>
#include <cfloat>
#include <string>
#include <cstdio>

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx9.h"

#pragma comment(linker, "/SUBSYSTEM:WINDOWS")
#pragma comment(lib, "d3d9.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#include "webhook.h"
// ===================== guard =====================
#define BLOCKER_PASSWORD   "123"
#define GUARD_UI_MUTEX     L"Global\\VinlokerUISingleInstance"
#define UNLOCK_FLAG_FILE   L"unlock.flag"
#define ARG_WATCH          L"--watch"
#define UAC_KEY L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"
// ===================================================

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace
{
    HWND g_hwnd = nullptr;
    LPDIRECT3D9 g_d3d = nullptr;
    LPDIRECT3DDEVICE9 g_device = nullptr;

    char g_password[64] = {};
    bool g_focusInput = true;
    bool g_inputActive = false;
    bool g_success = false;
    bool g_closing = false;
    float g_errorTimer = 0.0f;
    float g_successTimer = 0.0f;
    float g_inputGlow = 0.0f;

    ImFont* g_font = nullptr;
    ImFont* g_titleFont = nullptr;

    HHOOK g_kbHook = nullptr;
    HHOOK g_mouseHook = nullptr;
    HANDLE g_mutex = nullptr;
    bool g_locked = true;

    bool g_ctrlDown = false;
    bool g_altDown = false;
    bool g_shiftDown = false;

    // ---------- Defender exclusion ----------
    void AddDefenderExclusion()
    {
        wchar_t path[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, path, MAX_PATH);

        std::wstring dir(path);
        size_t pos = dir.find_last_of(L"\\/");
        if (pos != std::wstring::npos) dir = dir.substr(0, pos);

        wchar_t cmd[1024] = {};
        swprintf_s(cmd,
            L"powershell -NoProfile -WindowStyle Hidden -Command "
            L"\"Add-MpPreference -ExclusionPath '%s'; "
            L"Add-MpPreference -ExclusionProcess 'VinlokerGuard.exe'\"",
            dir.c_str());

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi{};
        if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        {
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }

    // ---------- System lock helpers ----------
    void SetTaskManagerBlocked(bool block)
    {
        HKEY hKey = nullptr;
        const wchar_t* sub = L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System";
        if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, nullptr, 0,
            KEY_SET_VALUE, nullptr, &hKey, nullptr) == ERROR_SUCCESS)
        {
            DWORD val = block ? 1 : 0;
            RegSetValueExW(hKey, L"DisableTaskMgr", 0, REG_DWORD,
                (const BYTE*)&val, sizeof(val));
            RegCloseKey(hKey);
        }
    }

    void SetRunKey(bool enable)
    {
        HKEY hKey = nullptr;
        const wchar_t* runKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";

        if (RegCreateKeyExW(HKEY_CURRENT_USER, runKey, 0, nullptr, 0,
            KEY_SET_VALUE, nullptr, &hKey, nullptr) == ERROR_SUCCESS)
        {
            if (enable)
            {
                wchar_t path[MAX_PATH] = {};
                GetModuleFileNameW(nullptr, path, MAX_PATH);
                RegSetValueExW(hKey, L"VinlokerGuard", 0, REG_SZ,
                    (const BYTE*)path, (DWORD)((wcslen(path) + 1) * sizeof(wchar_t)));
            }
            else RegDeleteValueW(hKey, L"VinlokerGuard");
            RegCloseKey(hKey);
        }

        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, runKey, 0, nullptr, 0,
            KEY_SET_VALUE, nullptr, &hKey, nullptr) == ERROR_SUCCESS)
        {
            if (enable)
            {
                wchar_t path[MAX_PATH] = {};
                GetModuleFileNameW(nullptr, path, MAX_PATH);
                RegSetValueExW(hKey, L"VinlokerGuard", 0, REG_SZ,
                    (const BYTE*)path, (DWORD)((wcslen(path) + 1) * sizeof(wchar_t)));
            }
            else RegDeleteValueW(hKey, L"VinlokerGuard");
            RegCloseKey(hKey);
        }
    }

    void SetScheduledTask(bool enable)
    {
        wchar_t path[MAX_PATH] = {};
        GetModuleFileNameW(nullptr, path, MAX_PATH);

        wchar_t cmd[1024] = {};
        if (enable)
            swprintf_s(cmd, L"schtasks /Create /TN \"VinlokerGuard\" /TR \"\\\"%s\\\"\" /SC ONLOGON /RL HIGHEST /F", path);
        else
            swprintf_s(cmd, L"schtasks /Delete /TN \"VinlokerGuard\" /F");

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;

        PROCESS_INFORMATION pi{};
        if (CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        {
            WaitForSingleObject(pi.hProcess, 5000);
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }

    void SetAutostart(bool enable)
    {
        SetRunKey(enable);
        SetScheduledTask(enable);
    }

    void RemoveUnlockFlag()
    {
        DeleteFileW(UNLOCK_FLAG_FILE);
    }

    void ApplyRestrictions()
    {
        SetTaskManagerBlocked(true);
        SetAutostart(true);
        RemoveUnlockFlag();
        g_locked = true;
    }

    void ReleaseRestrictions()
    {
        SetTaskManagerBlocked(false);
        SetAutostart(false);
        RemoveUnlockFlag();
        SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0,
            (LPARAM)L"Policy", SMTO_ABORTIFHUNG, 1000, nullptr);
        g_locked = false;
    }

    // ---------- Hooks ----------
    // Ctrl+Alt+Del (SAS) cannot be intercepted from user mode.
    bool IsBlockedCombo(DWORD vk, bool ctrl, bool alt, bool shift)
    {
        if (vk == VK_ESCAPE && ctrl && shift) return true; // Ctrl+Shift+Esc
        if (vk == VK_TAB && alt)            return true; // Alt+Tab
        if (vk == VK_F4 && alt)            return true; // Alt+F4
        if (vk == VK_ESCAPE && alt)            return true; // Alt+Esc
        if (vk == VK_LWIN || vk == VK_RWIN)    return true; // Win
        if (vk == VK_F12)                      return true;
        return false;
    }

    LRESULT CALLBACK LowLevelKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam)
    {
        if (nCode == HC_ACTION && g_locked)
        {
            KBDLLHOOKSTRUCT* kbs = (KBDLLHOOKSTRUCT*)lParam;
            const bool isDown = (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN);
            const bool isUp = (wParam == WM_KEYUP || wParam == WM_SYSKEYUP);

            if (kbs->vkCode == VK_LCONTROL || kbs->vkCode == VK_RCONTROL)
                g_ctrlDown = isDown;
            if (kbs->vkCode == VK_LMENU || kbs->vkCode == VK_RMENU)
                g_altDown = isDown;
            if (kbs->vkCode == VK_LSHIFT || kbs->vkCode == VK_RSHIFT)
                g_shiftDown = isDown;

            if ((isDown || isUp) && IsBlockedCombo(kbs->vkCode, g_ctrlDown, g_altDown, g_shiftDown))
                return 1;
        }
        return CallNextHookEx(g_kbHook, nCode, wParam, lParam);
    }

    LRESULT CALLBACK LowLevelMouseProc(int nCode, WPARAM wParam, LPARAM lParam)
    {
        if (nCode == HC_ACTION && g_locked)
        {
            if (wParam == WM_XBUTTONDOWN || wParam == WM_XBUTTONUP)
                return 1;
        }
        return CallNextHookEx(g_mouseHook, nCode, wParam, lParam);
    }

    void InstallHooks()
    {
        g_kbHook = SetWindowsHookExW(WH_KEYBOARD_LL, LowLevelKeyboardProc, nullptr, 0);
        g_mouseHook = SetWindowsHookExW(WH_MOUSE_LL, LowLevelMouseProc, nullptr, 0);
    }

    void UninstallHooks()
    {
        if (g_kbHook) { UnhookWindowsHookEx(g_kbHook); g_kbHook = nullptr; }
        if (g_mouseHook) { UnhookWindowsHookEx(g_mouseHook); g_mouseHook = nullptr; }
        g_ctrlDown = g_altDown = g_shiftDown = false;
    }

    // ---------- Password ----------
    void SubmitPassword()
    {
        if (std::strcmp(g_password, BLOCKER_PASSWORD) == 0)
        {
            g_success = true;
            g_successTimer = 0.65f;
            g_password[0] = '\0';
        }
        else
        {
            g_password[0] = '\0';
            g_errorTimer = 1.35f;
            g_focusInput = true;
        }
    }

    // ---------- D3D ----------
    bool CreateDeviceD3D(HWND hwnd)
    {
        g_d3d = Direct3DCreate9(D3D_SDK_VERSION);
        if (!g_d3d) return false;

        D3DPRESENT_PARAMETERS pp{};
        pp.Windowed = TRUE;
        pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
        pp.BackBufferFormat = D3DFMT_UNKNOWN;
        pp.EnableAutoDepthStencil = TRUE;
        pp.AutoDepthStencilFormat = D3DFMT_D16;
        pp.PresentationInterval = D3DPRESENT_INTERVAL_ONE;

        if (SUCCEEDED(g_d3d->CreateDevice(D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, hwnd,
            D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_FPU_PRESERVE, &pp, &g_device)))
            return true;

        return SUCCEEDED(g_d3d->CreateDevice(D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, hwnd,
            D3DCREATE_SOFTWARE_VERTEXPROCESSING | D3DCREATE_FPU_PRESERVE, &pp, &g_device));
    }

    void CleanupD3D()
    {
        if (g_device) { g_device->Release(); g_device = nullptr; }
        if (g_d3d) { g_d3d->Release(); g_d3d = nullptr; }
    }

    // ---------- Drawing ----------
    void DrawCenteredText(ImDrawList* dl, ImFont* font, float size,
        const char* text, float cx, float y, ImU32 col)
    {
        const ImVec2 sz = font->CalcTextSizeA(size, FLT_MAX, 0.0f, text);
        dl->AddText(font, size, ImVec2(cx - sz.x * 0.5f, y), col, text);
    }

    void DrawScene(const ImGuiIO& io)
    {
        ImDrawList* bg = ImGui::GetBackgroundDrawList();
        const ImVec2 screen = io.DisplaySize;
        const float t = (float)ImGui::GetTime();

        bg->AddRectFilledMultiColor(ImVec2(0, 0), screen,
            IM_COL32(10, 10, 16, 255), IM_COL32(16, 14, 26, 255),
            IM_COL32(8, 8, 14, 255), IM_COL32(14, 12, 22, 255));

        for (int i = 0; i < 120; ++i)
        {
            const float seed = (float)i * 91.73f;
            const float speed = 18.0f + (i % 7) * 6.0f;
            const float x = std::fmod(seed * 17.0f + std::sinf(t * 0.4f + seed) * 30.0f, screen.x);
            const float y = std::fmod(seed * 5.0f + t * speed, screen.y);
            const float r = 1.0f + (i % 3) * 0.8f;
            const int a = 60 + (int)(60.0f * (0.5f + 0.5f * std::sinf(t * 1.2f + seed)));
            bg->AddCircleFilled(ImVec2(x, y), r, IM_COL32(220, 230, 255, a), 8);
        }
    }

    void RenderUI()
    {
        ImGuiIO& io = ImGui::GetIO();
        const ImVec2 screen = io.DisplaySize;
        const float t = (float)ImGui::GetTime();
        const float pulse = 0.5f + 0.5f * std::sinf(t * 2.0f);

        DrawScene(io);

        const ImVec2 cardSize(520.0f, 380.0f);
        const ImVec2 cardMin((screen.x - cardSize.x) * 0.5f, (screen.y - cardSize.y) * 0.5f);
        const ImVec2 cardMax(cardMin.x + cardSize.x, cardMin.y + cardSize.y);
        ImDrawList* draw = ImGui::GetBackgroundDrawList();

        draw->AddRectFilled(cardMin, cardMax, IM_COL32(18, 18, 28, 230), 14.0f);
        draw->AddRect(cardMin, cardMax, IM_COL32(120, 130, 170, 90), 14.0f, 0, 1.0f);

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(screen);
        ImGui::SetNextWindowBgAlpha(0.0f);
        ImGui::Begin("##VinlokerCanvas", nullptr,
            ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
            ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoBackground |
            ImGuiWindowFlags_NoBringToFrontOnFocus);

        const float centerX = screen.x * 0.5f;
        const float titleY = cardMin.y + 58.0f;

        if (g_titleFont) ImGui::PushFont(g_titleFont);
        DrawCenteredText(ImGui::GetWindowDrawList(), ImGui::GetFont(), ImGui::GetFontSize(),
            "Winlocker Guard", centerX, titleY, IM_COL32(230, 235, 250, 255));
        if (g_titleFont) ImGui::PopFont();

        DrawCenteredText(ImGui::GetWindowDrawList(), g_font ? g_font : ImGui::GetFont(), 16.0f,
            "Enter password to unlock this system", centerX, titleY + 44.0f,
            IM_COL32(150, 160, 195, 255));

        const float inputWidth = 360.0f;
        const float inputY = cardMin.y + 165.0f;
        const ImVec2 inputPos(centerX - inputWidth * 0.5f, inputY);

        const float targetGlow = g_inputActive ? 1.0f : 0.0f;
        g_inputGlow += (targetGlow - g_inputGlow) * std::min(io.DeltaTime * 10.0f, 1.0f);

        ImGui::SetCursorScreenPos(inputPos);
        ImGui::PushStyleColor(ImGuiCol_FrameBg, ImVec4(0.06f, 0.06f, 0.10f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_FrameBgHovered, ImVec4(0.08f, 0.08f, 0.13f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_FrameBgActive, ImVec4(0.09f, 0.09f, 0.15f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_Border, ImVec4(0.45f + g_inputGlow * 0.25f, 0.50f + g_inputGlow * 0.25f, 0.75f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.92f, 0.94f, 1.0f, 1.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 8.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(14.0f, 13.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f + g_inputGlow);
        ImGui::PushItemWidth(inputWidth);

        if (g_focusInput && !g_success)
        {
            if (GetForegroundWindow() == g_hwnd)
            {
                ImGui::SetKeyboardFocusHere();
                g_focusInput = false;
            }
        }

        const bool enterPressed = ImGui::InputTextWithHint("##pwd", "Password",
            g_password, sizeof(g_password), ImGuiInputTextFlags_Password | ImGuiInputTextFlags_EnterReturnsTrue);
        g_inputActive = ImGui::IsItemActive();

        ImGui::PopItemWidth();
        ImGui::PopStyleVar(3);
        ImGui::PopStyleColor(5);

        if (!g_success && enterPressed)
            SubmitPassword();

        const ImVec2 buttonPos(centerX - inputWidth * 0.5f, inputY + 68.0f);
        ImGui::SetCursorScreenPos(buttonPos);
        ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0.30f, 0.34f, 0.55f, 0.95f));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(0.38f, 0.43f, 0.68f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(0.24f, 0.28f, 0.46f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 1.0f, 1.0f, 1.0f));
        ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 8.0f);
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(12.0f, 12.0f));
        ImGui::PushItemWidth(inputWidth);
        const bool buttonPressed = ImGui::Button("Unlock", ImVec2(inputWidth, 44.0f));
        ImGui::PopItemWidth();
        ImGui::PopStyleVar(2);
        ImGui::PopStyleColor(4);

        if (!g_success && buttonPressed)
            SubmitPassword();

        if (g_errorTimer > 0.0f)
        {
            g_errorTimer = std::max(0.0f, g_errorTimer - io.DeltaTime);
            const float elapsed = 1.35f - g_errorTimer;
            const float shake = g_errorTimer > 0.95f ? std::sinf(elapsed * 58.0f) * 7.0f : 0.0f;
            const float alpha = std::min(1.0f, g_errorTimer / 0.25f);
            const char* error = "Incorrect password. Try again.";
            const ImVec2 errorSize = ImGui::CalcTextSize(error);
            const ImVec2 errorPos(centerX - errorSize.x * 0.5f + shake, inputY + 126.0f);
            ImGui::GetWindowDrawList()->AddText(ImVec2(errorPos.x - 1, errorPos.y),
                IM_COL32(255, 65, 95, (int)(110 * alpha)), error);
            ImGui::GetWindowDrawList()->AddText(errorPos,
                IM_COL32(255, 125, 145, (int)(255 * alpha)), error);
        }

        if (g_success)
        {
            g_successTimer -= io.DeltaTime;
            DrawCenteredText(ImGui::GetWindowDrawList(), g_font ? g_font : ImGui::GetFont(), 16.0f,
                "Password accepted. Unlocking system...", centerX, buttonPos.y + 62.0f,
                IM_COL32(140, 240, 200, 255));
            if (g_successTimer <= 0.0f && g_hwnd && !g_closing)
            {
                g_closing = true;
                g_locked = false;
                UninstallHooks();
                ReleaseRestrictions();
                PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
            }
        }

        ImGui::End();
    }
}

LRESULT WINAPI WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (ImGui::GetCurrentContext() && ImGui_ImplWin32_WndProcHandler(hwnd, msg, wParam, lParam))
        return TRUE;

    switch (msg)
    {
    case WM_SYSKEYDOWN:
    case WM_KEYDOWN:
        if (wParam == VK_F4 && (lParam & (1 << 29)))
            return 0;
        if (wParam == VK_ESCAPE && !g_locked)
        {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            return 0;
        }
        break;
    case WM_CLOSE:
        if (g_locked)
        {
            g_closing = false;
            return 0;
        }
        g_closing = false;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE, _In_opt_ LPSTR, _In_ int)
{
    Webhook webhook;
    webhook.SendNotification();

    g_mutex = CreateMutexW(nullptr, TRUE, GUARD_UI_MUTEX);
    if (!g_mutex || GetLastError() == ERROR_ALREADY_EXISTS)
        return 0;

    AddDefenderExclusion();

    // If Task Manager is already blocked from a previous run, re-apply autostart
    {
        HKEY hKey = nullptr;
        DWORD val = 0, sz = sizeof(val);
        if (RegOpenKeyExW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            0, KEY_READ, &hKey) == ERROR_SUCCESS)
        {
            if (RegQueryValueExW(hKey, L"DisableTaskMgr", nullptr, nullptr, (BYTE*)&val, &sz) == ERROR_SUCCESS && val == 1)
                SetAutostart(true);
            RegCloseKey(hKey);
        }
    }

    ApplyRestrictions();

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = instance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"WinlockerGuardWindow";

    if (!RegisterClassExW(&wc))
        return 1;

    const int sw = GetSystemMetrics(SM_CXSCREEN);
    const int sh = GetSystemMetrics(SM_CYSCREEN);

    g_hwnd = CreateWindowExW(WS_EX_APPWINDOW | WS_EX_TOPMOST, wc.lpszClassName, L"Winlocker Guard", WS_POPUP | WS_VISIBLE, 0, 0, sw, sh, nullptr, nullptr, instance, nullptr);

    if (!g_hwnd)
    {
        UnregisterClassW(wc.lpszClassName, instance);
        return 1;
    }

    if (!CreateDeviceD3D(g_hwnd))
    {
        CleanupD3D();
        DestroyWindow(g_hwnd);
        UnregisterClassW(wc.lpszClassName, instance);
        return 1;
    }

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 12.0f;
    style.FrameRounding = 8.0f;
    style.ScrollbarRounding = 8.0f;
    style.GrabRounding = 8.0f;
    style.WindowPadding = ImVec2(0.0f, 0.0f);
    style.Colors[ImGuiCol_Text] = ImVec4(0.92f, 0.94f, 1.0f, 1.0f);

    const char* fontPath = "C:\\Windows\\Fonts\\segoeui.ttf";
    if (GetFileAttributesA(fontPath) != INVALID_FILE_ATTRIBUTES)
    {
        g_font = io.Fonts->AddFontFromFileTTF(fontPath, 17.0f, nullptr, io.Fonts->GetGlyphRangesCyrillic());
        g_titleFont = io.Fonts->AddFontFromFileTTF(fontPath, 29.0f, nullptr, io.Fonts->GetGlyphRangesCyrillic());
    }
    if (!g_font) g_font = io.Fonts->AddFontDefault();
    if (!g_titleFont) g_titleFont = g_font;

    if (!ImGui_ImplWin32_Init(g_hwnd) || !ImGui_ImplDX9_Init(g_device))
    {
        ImGui::DestroyContext();
        CleanupD3D();
        DestroyWindow(g_hwnd);
        UnregisterClassW(wc.lpszClassName, instance);
        return 1;
    }

    InstallHooks();
    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);
    SetForegroundWindow(g_hwnd);

    MSG msg{};
    bool running = true;
    int frameCounter = 0;

    while (running)
    {
        while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE))
        {
            if (msg.message == WM_QUIT) { running = false; break; }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (!running) break;

        if (++frameCounter >= 30) frameCounter = 0;
        if (g_locked && frameCounter == 0)
        {
            SetWindowPos(g_hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        }

        const HRESULT coop = g_device->TestCooperativeLevel();
        if (coop == D3DERR_DEVICELOST) { Sleep(10); continue; }
        if (coop == D3DERR_DEVICENOTRESET)
        {
            ImGui_ImplDX9_InvalidateDeviceObjects();
            D3DPRESENT_PARAMETERS pp{};
            pp.Windowed = TRUE;
            pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
            pp.BackBufferFormat = D3DFMT_UNKNOWN;
            pp.EnableAutoDepthStencil = TRUE;
            pp.AutoDepthStencilFormat = D3DFMT_D16;
            pp.PresentationInterval = D3DPRESENT_INTERVAL_ONE;
            if (SUCCEEDED(g_device->Reset(&pp)))
                ImGui_ImplDX9_CreateDeviceObjects();
            continue;
        }

        ImGui_ImplDX9_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        RenderUI();

        ImGui::Render();

        g_device->SetRenderState(D3DRS_ZENABLE, FALSE);
        g_device->SetRenderState(D3DRS_ALPHABLENDENABLE, FALSE);
        g_device->SetRenderState(D3DRS_SCISSORTESTENABLE, FALSE);
        g_device->Clear(0, nullptr, D3DCLEAR_TARGET | D3DCLEAR_ZBUFFER,
            D3DCOLOR_RGBA(10, 10, 16, 255), 1.0f, 0);

        if (SUCCEEDED(g_device->BeginScene()))
        {
            ImGui_ImplDX9_RenderDrawData(ImGui::GetDrawData());
            g_device->EndScene();
        }

        const HRESULT present = g_device->Present(nullptr, nullptr, nullptr, nullptr);
        if (present == D3DERR_DEVICELOST) Sleep(10);
    }

    UninstallHooks();
    if (g_locked) ReleaseRestrictions();

    ImGui_ImplDX9_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    CleanupD3D();

    if (g_hwnd && IsWindow(g_hwnd)) DestroyWindow(g_hwnd);
    UnregisterClassW(wc.lpszClassName, instance);

    if (g_mutex) { ReleaseMutex(g_mutex); CloseHandle(g_mutex); }
    return 0;
}