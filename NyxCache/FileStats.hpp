#pragma once 
#include <cstdint>
#include <unordered_map>
#include <mutex>
#include <string>
#include <windows.h>

struct FileStats
{
	uint64_t OpenCount = 0;   
	uint64_t ReadCount = 0;    
	uint64_t WriteCount = 0;  
	uint64_t TotalBytes = 0;   

	FILETIME LastOpen;
};

static std::unordered_map<std::wstring, FileStats> g_fileStatsMap;
static std::unordered_map<HANDLE, std::wstring> g_handlesMap;

static std::mutex g_fileStatsMutex;
static std::mutex g_handleMapMutex;

static void CountOpenFile(const wchar_t* filePath)
{
	std::lock_guard<std::mutex> lock(g_fileStatsMutex);

	auto& stats = g_fileStatsMap[filePath];

	stats.OpenCount++;

	GetSystemTimeAsFileTime(&stats.LastOpen);

}


static void CountReadFile(const wchar_t* filePath, uint64_t bytesRead)
{
	std::lock_guard<std::mutex> lock(g_fileStatsMutex);

	auto& stats = g_fileStatsMap[filePath];

	stats.ReadCount++;
	stats.TotalBytes += bytesRead;
}

static void CountWriteFile(const wchar_t* filePath, uint64_t bytesWritten)
{
	std::lock_guard<std::mutex> lock(g_fileStatsMutex);

	auto& stats = g_fileStatsMap[filePath];

	stats.WriteCount++;
	stats.TotalBytes += bytesWritten;
}



// Raw dump, will improve later with sorting and filtering 
static void DumpStats() 
{
	std::lock_guard<std::mutex> lock(g_fileStatsMutex);

	for (const auto& [path, stats] : g_fileStatsMap)
		wprintf(L"[%llu opens, %llu reads, %llu B] %s\n",
			stats.OpenCount, stats.ReadCount, stats.TotalBytes, path.c_str());
}