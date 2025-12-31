#include "Common.hpp"
#include "FileStats.hpp"
#include <Windows.h>
#include <detours/detours.h>


#pragma comment(lib,"detours.lib")


static void Log(const wchar_t* fmt, ...)
{
    wchar_t buf[1024];
    va_list args;

    va_start(args, fmt);
    vswprintf_s(buf, fmt, args);
    va_end(args);

    wprintf(L"[NyxCache] %s\n", buf);
}


//Original funcs prototypes
static HANDLE(WINAPI* original_CreateFileW)(LPCWSTR, DWORD, DWORD,
    LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE) = CreateFileW;

static BOOL(WINAPI* original_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED) = ReadFile;
static BOOL(WINAPI* original_WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED) = WriteFile;
static BOOL(WINAPI* original_CloseHandle)(HANDLE) = CloseHandle;





static HANDLE WINAPI hookedCreateFileW(LPCWSTR lpFileName,
    DWORD dwDesiredAccess,
    DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSA,
    DWORD dwCreationDisposition,
    DWORD dwFlagsAndAttributes,
    HANDLE hTemplateFile)
{
    HANDLE result = original_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode,
        lpSA, dwCreationDisposition,
        dwFlagsAndAttributes, hTemplateFile);

    if (result != INVALID_HANDLE_VALUE) 
    {
        std::lock_guard<std::mutex> lock(g_handleMapMutex);
        g_handlesMap[result] = lpFileName;

        CountOpenFile(lpFileName);


        Log(L"[HOOK] CreateFileW (%p) %s", result, lpFileName);
    }
    else
    {
        Log(L"[HOOK] CreateFileW FAILED %s", lpFileName);
    }


    return result;
}


static BOOL WINAPI hookedReadFile(HANDLE hFile,
    LPVOID lpBuffer,
    DWORD nNumberOfBytesToRead,
    LPDWORD lpNumberOfBytesRead,
    LPOVERLAPPED lpOverlapped)
{
    std::wstring filePath;

    {
        std::lock_guard<std::mutex> lock(g_handleMapMutex);
        auto it = g_handlesMap.find(hFile);
        if (it != g_handlesMap.end()) filePath = it->second;
    }


    BOOL result = original_ReadFile(hFile, lpBuffer, nNumberOfBytesToRead,
        lpNumberOfBytesRead, lpOverlapped);

    if (result && lpNumberOfBytesRead && !filePath.empty())
    {
        CountReadFile(filePath.c_str(), *lpNumberOfBytesRead);
        Log(L"[HOOK] ReadFile (%p) %lu bytes --> %s", hFile, *lpNumberOfBytesRead, filePath.c_str());
    }
    else if (!filePath.empty())
    {
        Log(L"[HOOK] ReadFile (%p) FAILED --> %s", hFile, filePath.c_str());
    }
    else
    {
        Log(L"[HOOK] ReadFile (%p) %lu bytes (path unknown)", hFile, nNumberOfBytesToRead);
    }

    return result;
}

static BOOL WINAPI hookedWriteFile(HANDLE hFile,
    LPCVOID lpBuffer,
    DWORD nNumberOfBytesToWrite,
    LPDWORD lpNumberOfBytesWritten,
    LPOVERLAPPED lpOverlapped)
{
    std::wstring filePath;

    {
        std::lock_guard<std::mutex> lock(g_handleMapMutex);
        auto it = g_handlesMap.find(hFile);
        if (it != g_handlesMap.end()) filePath = it->second;
    }

    BOOL result = original_WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite,
        lpNumberOfBytesWritten, lpOverlapped);

    if (result && lpNumberOfBytesWritten && !filePath.empty())
    {
        CountWriteFile(filePath.c_str(), *lpNumberOfBytesWritten);
        Log(L"[HOOK] WriteFile (%p) %lu bytes --> %s", hFile, *lpNumberOfBytesWritten, filePath.c_str());
    }
    else if (!filePath.empty())
    {
        Log(L"[HOOK] WriteFile (%p) FAILED --> %s", hFile, filePath.c_str());
    }
    else
    {
        Log(L"[HOOK] WriteFile (%p) %lu bytes (path unknown)", hFile, nNumberOfBytesToWrite);
    }

    return result;
}

// No handle leaks
static BOOL WINAPI hookedCloseHandle(HANDLE h)
{
    std::lock_guard<std::mutex> lock(g_handleMapMutex);
    g_handlesMap.erase(h);

    return original_CloseHandle(h);
}


// Going full lazy mode for hooks. Detours is a great lib anyway.
static bool InstallHooks()
{
    DetourRestoreAfterWith();
    DetourTransactionBegin();

    DetourUpdateThread(GetCurrentThread());

    DetourAttach(&(PVOID&)original_CreateFileW, hookedCreateFileW);
    DetourAttach(&(PVOID&)original_ReadFile, hookedReadFile);
    DetourAttach(&(PVOID&)original_WriteFile, hookedWriteFile);
    DetourAttach(&(PVOID&)original_CloseHandle, hookedCloseHandle);


    LONG error = DetourTransactionCommit();
    if (error != NOERROR)
    {
		Log(L"DetourTransactionCommit() failed: %ld", error);
        
        error = DetourTransactionAbort();
        if (error != NOERROR)
        {
			Log(L"DetourTransactionAbort() failed: %ld", error);
        }

        Log(L"Detours failed, transaction has been aborted");

		return false;
    }

    return true;
}



int wmain()
{
    Log(L"NyxCache started...");
    Sleep(1000);

    if (!InstallHooks())
    {
        std::wcout << L"Failed to install hooks !" << '\n';
        std::wcin.ignore();

        return -1;

    }

    Log(L"Hooks installed successfully.");

    HANDLE h = CreateFileW(L"C:\\Windows\\System32\\kernel32.dll",
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);


    if (h != INVALID_HANDLE_VALUE)
    {
        char buffer[16]{};
        DWORD read{};

        if (!ReadFile(h, buffer, sizeof(buffer), &read, nullptr))
            Log(L"ReadFile failed, error %lu", GetLastError());

        CloseHandle(h);
    }

    DumpStats();


    Log(L"done !");

    return 0;

}

