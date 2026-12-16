#pragma once
#include <windows.h>
#include <iostream>
#include <string>
#include <intrin.h>
#include <psapi.h> // Для EnumProcesses
#include "StringEncrypt.h"

#pragma comment(lib, "psapi.lib")

// Структура PEB (упрощённая, только нужные поля)
typedef struct _PEB {
    BYTE Reserved1[2];
    BYTE BeingDebugged;
    BYTE Reserved2[1];
    PVOID Reserved3[2];
    PVOID Ldr;
    PVOID ProcessParameters;
    BYTE Reserved4[104];
    PVOID Reserved5[52];
    PVOID PostProcessInitRoutine;
    BYTE Reserved6[128];
    PVOID Reserved7[1];
    ULONG SessionId;
} PEB, * PPEB;

// Прототип функции NtQueryInformationProcess
typedef NTSTATUS(NTAPI* pNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    UINT ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
    );

class Protection {
private:
    // 1. Проверка реестра на виртуалки
    bool IsVirtualMachine() {
        HKEY hKey;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, XS("SOFTWARE\\VMware, Inc.\\VMware Tools"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            RegCloseKey(hKey); return true;
        }
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, XS("SOFTWARE\\Oracle\\VirtualBox Guest Additions"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            RegCloseKey(hKey); return true;
        }
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, XS("SYSTEM\\ControlSet001\\Services\\VBoxGuest"), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            RegCloseKey(hKey); return true;
        }
        return false;
    }

    // 2. Продвинутая проверка на отладчик (через PEB)
    bool IsDebuggerAttachedAdvanced() {
#ifdef _WIN64
        PPEB peb = (PPEB)__readgsqword(0x60);
#else
        PPEB peb = (PPEB)__readfsdword(0x30);
#endif
        if (!peb) return false;

        if (peb->BeingDebugged) return true;

        DWORD ntGlobalFlag = 0;
#ifdef _WIN64
        ntGlobalFlag = *(DWORD*)((PBYTE)peb + 0xBC);
#else
        ntGlobalFlag = *(DWORD*)((PBYTE)peb + 0x68);
#endif
        if (ntGlobalFlag & 0x70) return true;

        return false;
    }

    // 3. Проверка через NtQueryInformationProcess (DebugPort)
    bool HasDebugPort() {
        HMODULE hNtdll = GetModuleHandleA(XS("ntdll.dll"));
        if (!hNtdll) return false;

        auto NtQueryInfo = (pNtQueryInformationProcess)GetProcAddress(hNtdll, XS("NtQueryInformationProcess"));
        if (!NtQueryInfo) return false;

        DWORD debugPort = 0;
        NTSTATUS status = NtQueryInfo(GetCurrentProcess(), 7, &debugPort, sizeof(debugPort), NULL);
        return (status == 0 && debugPort != 0);
    }

    // 4. Проверка на аппаратные точки останова
    bool HasHardwareBreakpoints() {
        CONTEXT ctx = { 0 };
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (!GetThreadContext(GetCurrentThread(), &ctx)) return false;

        if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) return true;
        return false;
    }

    // 5. Проверка на наличие процессов дизассемблеров и отладчиков (по именам)
    bool IsBlacklistedProcessRunning() {
        DWORD aProcesses[1024], cbNeeded, cProcesses;
        if (!EnumProcesses(aProcesses, sizeof(aProcesses), &cbNeeded)) return false;

        cProcesses = cbNeeded / sizeof(DWORD);

        // Список запрещенных процессов (в нижнем регистре для сравнения)
        const char* blacklist[] = {
            "ida.exe", "ida64.exe", "ida32.exe", // IDA Pro
            "ghidra.exe", "ghidraRun.exe",       // Ghidra
            "binaryninja.exe",                   // Binary Ninja
            "x64dbg.exe", "x32dbg.exe",          // x64dbg
            "ollydbg.exe",                       // OllyDbg
            "windbg.exe",                        // WinDbg
            "dnspy.exe",                         // .NET отладчик
            "cheatengine.exe", "cheatengine-x86_64.exe" // Cheat Engine
        };

        for (unsigned int i = 0; i < cProcesses; i++) {
            if (aProcesses[i] != 0) {
                HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, aProcesses[i]);
                if (hProcess) {
                    char szProcessName[MAX_PATH] = { 0 };
                    if (GetModuleBaseNameA(hProcess, NULL, szProcessName, sizeof(szProcessName) / sizeof(char))) {
                        // Приводим к нижнему регистру для надежного сравнения
                        std::string name = szProcessName;
                        for (auto& c : name) c = tolower(c);

                        for (const char* badProc : blacklist) {
                            if (name == badProc) {
                                CloseHandle(hProcess);
                                return true; // Найден запрещенный процесс
                            }
                        }
                    }
                    CloseHandle(hProcess);
                }
            }
        }
        return false;
    }

    // === УДАЛЕНИЕ ПРИЛОЖЕНИЯ ===
    void KillApplication() {
        // Выводим сообщение об ошибке
        MessageBoxA(nullptr, XS("Security violation detected. The application will now close."), "Error", MB_ICONERROR | MB_OK);

        // Жесткое завершение текущего процесса
        TerminateProcess(GetCurrentProcess(), 0);
    }

public:
    // Общая проверка на отладку
    bool IsDebuggerAttached() {
        if (IsDebuggerPresent()) return true;

        BOOL isRemoteDebugger = FALSE;
        CheckRemoteDebuggerPresent(GetCurrentProcess(), &isRemoteDebugger);
        if (isRemoteDebugger) return true;

        if (IsDebuggerAttachedAdvanced()) return true;
        if (HasDebugPort()) return true;
        if (HasHardwareBreakpoints()) return true;

        return false;
    }

    // Главная функция запуска проверок
    bool RunChecks() {
        // 1. Проверка на отладчики (WinAPI + PEB + DebugPort + HardwareBreakpoints)
        if (IsDebuggerAttached()) {
            MessageBoxA(nullptr, XS("Connection to auth server failed. Error 0x80072EE4."), "Error", MB_ICONERROR);
            return false;
        }

        // 2. Проверка на запущенные процессы (IDA, x64dbg, Ghidra и т.д.)
        if (IsBlacklistedProcessRunning()) {
            KillApplication(); // Удаляем процесс
            return false;
        }

        // 3. Проверка на виртуалки
        if (IsVirtualMachine()) {
            MessageBoxA(nullptr, XS("Network adapter not found. Please check your connection."), "Error", MB_ICONERROR);
            return false;
        }

        return true;
    }
};