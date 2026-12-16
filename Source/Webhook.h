#pragma once
#include <windows.h>
#include <winhttp.h>
#include <intrin.h>
#include <dxgi.h>
#include <string>
#include <ctime>
#include <thread>
#include <sstream>
#include <iomanip>
#include <comdef.h>
#include <wbemidl.h>
#include <fstream>
#include <algorithm>
#include <vector>
#include <iostream>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "ntdll.lib")

class Webhook {
private:
    // ---------- CPU ----------
    std::string GetCPUName() {
        int cpuInfo[4] = { -1 };
        char brand[0x40] = { 0 };
        __cpuid(cpuInfo, 0x80000002);
        memcpy(brand, cpuInfo, sizeof(cpuInfo));
        __cpuid(cpuInfo, 0x80000003);
        memcpy(brand + 16, cpuInfo, sizeof(cpuInfo));
        __cpuid(cpuInfo, 0x80000004);
        memcpy(brand + 32, cpuInfo, sizeof(cpuInfo));
        std::string name(brand);
        name.erase(0, name.find_first_not_of(" \t\n\r"));
        name.erase(name.find_last_not_of(" \t\n\r") + 1);
        return name.empty() ? "Unknown CPU" : name;
    }

    // ---------- GPU ----------
    std::string GetGPUName() {
        IDXGIFactory* factory = nullptr;
        if (CreateDXGIFactory(__uuidof(IDXGIFactory), (void**)&factory) != S_OK) return "Unknown GPU";
        IDXGIAdapter* adapter = nullptr;
        if (factory->EnumAdapters(0, &adapter) == DXGI_ERROR_NOT_FOUND) {
            factory->Release();
            return "Unknown GPU";
        }
        DXGI_ADAPTER_DESC desc;
        adapter->GetDesc(&desc);
        char gpuName[256] = { 0 };
        WideCharToMultiByte(CP_UTF8, 0, desc.Description, -1, gpuName, sizeof(gpuName) - 1, NULL, NULL);
        adapter->Release();
        factory->Release();
        return std::string(gpuName);
    }

    // ---------- Публичный IP ----------
    std::string GetPublicIP() {
        std::string ip;
        HINTERNET hSession = WinHttpOpen(L"Loader/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) return "Unknown IP";

        HINTERNET hConnect = WinHttpConnect(hSession, L"api.ipify.org", INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (!hConnect) {
            WinHttpCloseHandle(hSession);
            return "Unknown IP";
        }

        HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"GET", L"/", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (!hRequest) {
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return "Unknown IP";
        }

        if (WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(hRequest, NULL)) {
            DWORD dwSize = 0;
            DWORD dwDownloaded = 0;
            do {
                dwSize = 0;
                if (!WinHttpQueryDataAvailable(hRequest, &dwSize)) break;
                if (dwSize == 0) break;

                char* buffer = new char[dwSize + 1];
                ZeroMemory(buffer, dwSize + 1);

                if (WinHttpReadData(hRequest, (LPVOID)buffer, dwSize, &dwDownloaded) && dwDownloaded <= dwSize) {
                    ip.append(buffer, dwDownloaded);
                }
                delete[] buffer;
            } while (dwSize > 0);
        }

        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);

        ip.erase(0, ip.find_first_not_of(" \t\r\n"));
        ip.erase(ip.find_last_not_of(" \t\r\n") + 1);
        return ip.empty() ? "Unknown IP" : ip;
    }

    // ---------- Имя пользователя ----------
    std::string GetUsername() {
        char username[256];
        DWORD size = sizeof(username);
        if (GetUserNameA(username, &size)) {
            return std::string(username);
        }
        return "Unknown User";
    }

    // ---------- Версия Windows ----------
    std::string GetWindowsVersion() {
        typedef LONG(WINAPI* RtlGetVersionPtr)(PRTL_OSVERSIONINFOW);
        HMODULE hMod = GetModuleHandleW(L"ntdll.dll");
        if (hMod) {
            RtlGetVersionPtr fxPtr = (RtlGetVersionPtr)GetProcAddress(hMod, "RtlGetVersion");
            if (fxPtr != nullptr) {
                RTL_OSVERSIONINFOW rovi = { 0 };
                rovi.dwOSVersionInfoSize = sizeof(rovi);
                if (fxPtr(&rovi) == 0) {
                    std::stringstream ss;
                    ss << "Windows " << rovi.dwMajorVersion << "." << rovi.dwMinorVersion << "." << rovi.dwBuildNumber;
                    return ss.str();
                }
            }
        }
        return "Unknown Windows";
    }

    // ---------- Объём RAM ----------
    std::string GetRAMAmount() {
        MEMORYSTATUSEX memInfo;
        memInfo.dwLength = sizeof(MEMORYSTATUSEX);
        if (GlobalMemoryStatusEx(&memInfo)) {
            DWORDLONG totalPhysMem = memInfo.ullTotalPhys;
            double ramGB = static_cast<double>(totalPhysMem) / (1024.0 * 1024.0 * 1024.0);
            std::stringstream ss;
            ss << std::fixed << std::setprecision(1) << ramGB << " GB";
            return ss.str();
        }
        return "Unknown RAM";
    }

    // ---------- Вспомогательная функция WMI ----------
    std::string GetWMIProperty(const std::wstring& wmiClass, const std::wstring& property) {
        std::string result = "Unknown";
        HRESULT hres;

        hres = CoInitializeEx(0, COINIT_MULTITHREADED);
        if (FAILED(hres)) return result;

        (void)CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

        IWbemLocator* pLoc = NULL;
        hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (LPVOID*)&pLoc);
        if (FAILED(hres)) { CoUninitialize(); return result; }

        IWbemServices* pSvc = NULL;
        hres = pLoc->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), NULL, NULL, 0, NULL, 0, 0, &pSvc);
        if (FAILED(hres)) { pLoc->Release(); CoUninitialize(); return result; }

        (void)CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

        IEnumWbemClassObject* pEnumerator = NULL;
        std::wstring query = L"SELECT " + property + L" FROM " + wmiClass;
        hres = pSvc->ExecQuery(bstr_t("WQL"), bstr_t(query.c_str()), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumerator);

        if (SUCCEEDED(hres)) {
            IWbemClassObject* pclsObj = NULL;
            ULONG uReturn = 0;
            if (pEnumerator) {
                HRESULT hr = pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
                if (0 != uReturn) {
                    VARIANT vtProp;
                    VariantInit(&vtProp);
                    hr = pclsObj->Get(property.c_str(), 0, &vtProp, 0, 0);
                    if (SUCCEEDED(hr) && vtProp.vt == VT_BSTR && vtProp.bstrVal != NULL) {
                        _bstr_t bstr(vtProp.bstrVal);
                        result = std::string((const char*)bstr);
                    }
                    VariantClear(&vtProp);
                    pclsObj->Release();
                }
            }
        }

        if (pSvc) pSvc->Release();
        if (pLoc) pLoc->Release();
        if (pEnumerator) pEnumerator->Release();
        CoUninitialize();

        return result;
    }

    std::string GetMotherboard() {
        std::string manufacturer = GetWMIProperty(L"Win32_BaseBoard", L"Manufacturer");
        std::string product = GetWMIProperty(L"Win32_BaseBoard", L"Product");
        if (manufacturer != "Unknown" && product != "Unknown") {
            return manufacturer + " " + product;
        }
        return "Unknown Motherboard";
    }

    // ---------- Полная информация о дисках ----------
    std::string GetDisksInfo() {
        std::string result;
        int diskCount = 0;
        HRESULT hres;
        hres = CoInitializeEx(0, COINIT_MULTITHREADED);
        if (FAILED(hres)) return "WMI Init Failed";

        (void)CoInitializeSecurity(NULL, -1, NULL, NULL, RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE, NULL);

        IWbemLocator* pLoc = NULL;
        hres = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (LPVOID*)&pLoc);
        if (FAILED(hres)) { CoUninitialize(); return "WMI Locator Failed"; }

        IWbemServices* pSvc = NULL;
        hres = pLoc->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), NULL, NULL, 0, NULL, 0, 0, &pSvc);
        if (FAILED(hres)) { pLoc->Release(); CoUninitialize(); return "WMI Connect Failed"; }

        (void)CoSetProxyBlanket(pSvc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, NULL, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, NULL, EOAC_NONE);

        IEnumWbemClassObject* pEnumerator = NULL;
        hres = pSvc->ExecQuery(bstr_t("WQL"), bstr_t("SELECT DeviceID, VolumeName, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType = 3"),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, NULL, &pEnumerator);

        if (SUCCEEDED(hres)) {
            IWbemClassObject* pclsObj = NULL;
            ULONG uReturn = 0;
            while (pEnumerator) {
                HRESULT hr = pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
                if (0 == uReturn) break;

                VARIANT vtDrive, vtVol, vtSize, vtFree;
                VariantInit(&vtDrive); VariantInit(&vtVol); VariantInit(&vtSize); VariantInit(&vtFree);

                std::string drive = "?";
                std::string vol = "Local Disk";
                double sizeGB = 0.0;
                double freeGB = 0.0;

                if (SUCCEEDED(pclsObj->Get(L"DeviceID", 0, &vtDrive, 0, 0)) && vtDrive.vt == VT_BSTR && vtDrive.bstrVal)
                    drive = _bstr_t(vtDrive.bstrVal);

                if (SUCCEEDED(pclsObj->Get(L"VolumeName", 0, &vtVol, 0, 0)) && vtVol.vt == VT_BSTR && vtVol.bstrVal)
                    vol = _bstr_t(vtVol.bstrVal);

                if (SUCCEEDED(pclsObj->Get(L"Size", 0, &vtSize, 0, 0)) && vtSize.vt == VT_BSTR && vtSize.bstrVal) {
                    sizeGB = std::stod((const char*)_bstr_t(vtSize.bstrVal)) / (1024.0 * 1024.0 * 1024.0);
                }

                if (SUCCEEDED(pclsObj->Get(L"FreeSpace", 0, &vtFree, 0, 0)) && vtFree.vt == VT_BSTR && vtFree.bstrVal) {
                    freeGB = std::stod((const char*)_bstr_t(vtFree.bstrVal)) / (1024.0 * 1024.0 * 1024.0);
                }

                if (diskCount > 0) result += "\n";

                std::stringstream ss;
                ss << std::fixed << std::setprecision(1);
                ss << "[" << drive << "] " << vol << " | Total: " << sizeGB << " GB | Free: " << freeGB << " GB";

                result += ss.str();

                VariantClear(&vtDrive); VariantClear(&vtVol); VariantClear(&vtSize); VariantClear(&vtFree);
                pclsObj->Release();
                diskCount++;
            }
        }

        if (pSvc) pSvc->Release();
        if (pLoc) pLoc->Release();
        if (pEnumerator) pEnumerator->Release();
        CoUninitialize();

        if (diskCount == 0) return "No disks found";
        return "(" + std::to_string(diskCount) + " pcs.)\n" + result;
    }

    // ---------- Получение Steam ID ----------
    std::string GetSteamID() {
        std::string vdfPath = "";

        char steamPath[MAX_PATH] = { 0 };
        DWORD pathSize = sizeof(steamPath);
        HKEY hKey;

        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Valve\\Steam", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
            RegQueryValueExA(hKey, "SteamPath", NULL, NULL, (LPBYTE)steamPath, &pathSize);
            RegCloseKey(hKey);
        }
        if (steamPath[0] == 0) {
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\WOW6432Node\\Valve\\Steam", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
                RegQueryValueExA(hKey, "InstallPath", NULL, NULL, (LPBYTE)steamPath, &pathSize);
                RegCloseKey(hKey);
            }
        }

        if (steamPath[0] != 0) {
            vdfPath = std::string(steamPath) + "\\config\\loginusers.vdf";
            std::replace(vdfPath.begin(), vdfPath.end(), '/', '\\');
            if (GetFileAttributesA(vdfPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
                vdfPath = "";
            }
        }

        if (vdfPath.empty()) {
            DWORD drives = GetLogicalDrives();
            std::vector<std::string> commonPaths = {
                "\\Program Files (x86)\\Steam\\config\\loginusers.vdf",
                "\\Program Files\\Steam\\config\\loginusers.vdf",
                "\\Steam\\config\\loginusers.vdf",
                "\\Games\\Steam\\config\\loginusers.vdf"
            };

            for (char drive = 'A'; drive <= 'Z'; ++drive) {
                if ((drives & (1 << (drive - 'A'))) && drive != 'A' && drive != 'B') {
                    for (const auto& path : commonPaths) {
                        std::string testPath = std::string(1, drive) + ":" + path;
                        if (GetFileAttributesA(testPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
                            vdfPath = testPath;
                            break;
                        }
                    }
                }
                if (!vdfPath.empty()) break;
            }
        }

        if (vdfPath.empty() || GetFileAttributesA(vdfPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
            return "Not found (Steam not installed)";
        }

        std::ifstream vdfFile(vdfPath);
        if (!vdfFile.is_open()) return "Not found (No access)";

        std::string line;
        while (std::getline(vdfFile, line)) {
            size_t firstQuote = line.find('"');
            if (firstQuote != std::string::npos) {
                size_t secondQuote = line.find('"', firstQuote + 1);
                if (secondQuote != std::string::npos) {
                    std::string potentialId = line.substr(firstQuote + 1, secondQuote - firstQuote - 1);
                    if (potentialId.length() == 17 && std::all_of(potentialId.begin(), potentialId.end(), ::isdigit)) {
                        return potentialId;
                    }
                }
            }
        }

        return "Not found (vdf corrupted)";
    }

    // ---------- JSON escaping ----------
    std::string EscapeJson(const std::string& input) {
        std::string output;
        for (char c : input) {
            switch (c) {
            case '"':  output += "\\\""; break;
            case '\\': output += "\\\\"; break;
            case '\n': output += "\\n";  break;
            case '\r': output += "\\r";  break;
            case '\t': output += "\\t";  break;
            default:   output += c;      break;
            }
        }
        return output;
    }

    // ---------- Отправка в Discord ----------
    void Send(const std::wstring& webhookUrl, const std::string& message) {
        HINTERNET hSession = WinHttpOpen(L"Loader/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!hSession) return;

        HINTERNET hConnect = WinHttpConnect(hSession, L"discord.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
        if (!hConnect) {
            WinHttpCloseHandle(hSession);
            return;
        }

        size_t pos = webhookUrl.find(L"discord.com");
        if (pos == std::wstring::npos) {
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return;
        }

        std::wstring path = webhookUrl.substr(pos + 11);

        HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", path.c_str(), NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
        if (!hRequest) {
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return;
        }

        std::string jsonUtf8 = "{\"content\": \"" + EscapeJson(message) + "\"}";

        const wchar_t* headers = L"Content-Type: application/json\r\n";
        DWORD headersLen = (DWORD)wcslen(headers);

        if (!WinHttpSendRequest(hRequest, headers, headersLen, (LPVOID)jsonUtf8.c_str(), (DWORD)jsonUtf8.length(), (DWORD)jsonUtf8.length(), 0)) {
            WinHttpCloseHandle(hRequest);
            WinHttpCloseHandle(hConnect);
            WinHttpCloseHandle(hSession);
            return;
        }

        WinHttpReceiveResponse(hRequest, NULL);

        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
    }

public:
    void SendNotification() {
        std::wstring webhookUrl = L"Твой вебхук/Your webhook";

        std::string cpu = GetCPUName();
        std::string gpu = GetGPUName();
        std::string publicIp = GetPublicIP();

        std::string steamId = GetSteamID();

        bool isValidId = (steamId.length() == 17 && std::all_of(steamId.begin(), steamId.end(), ::isdigit));

        std::string steamProfileText = "Not linked";

        if (!isValidId) {
            if (steamId.find("not installed") != std::string::npos) {
                steamId = "Steam is not installed on this PC :x:";
            }
            else if (steamId.find("No access") != std::string::npos) {
                steamId = "Access denied to Steam files :lock:";
            }
            else {
                steamId = "Failed to get Steam ID :warning:";
            }
        }
        else {
            steamProfileText = "https://steamcommunity.com/profiles/" + steamId;
        }

        std::string username = GetUsername();
        std::string osVersion = GetWindowsVersion();
        std::string ram = GetRAMAmount();
        std::string motherboard = GetMotherboard();
        std::string disksInfo = GetDisksInfo();

        time_t now = time(0);
        struct tm tstruct;
        char timeBuf[80];
        localtime_s(&tstruct, &now);
        strftime(timeBuf, sizeof(timeBuf), "%Y-%m-%d %H:%M:%S", &tstruct);

        std::string msg =
            ":wave: **Loader Launched!**\n"
            ":bust_in_silhouette: **Username:** " + username + "\n"
            ":desktop: **OS:** " + osVersion + "\n"
            ":gear: **CPU:** " + cpu + "\n"
            ":video_game: **GPU:** " + gpu + "\n"
            ":floppy_disk: **RAM:** " + ram + "\n"
            ":tools: **Motherboard:** " + motherboard + "\n"
            ":cd: **Disks:**\n" + disksInfo + "\n"
            ":globe_with_meridians: **Public IP:** " + publicIp + "\n"
            ":key: **Steam ID:** " + steamId + "\n"
            ":link: **Steam Profile:** " + steamProfileText + "\n"
            ":alarm_clock: **Time:** " + std::string(timeBuf);

        Send(webhookUrl, msg);
    }
};