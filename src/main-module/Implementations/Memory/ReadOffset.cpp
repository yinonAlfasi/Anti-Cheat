#include <Windows.h>
#include "../../Utils/logger.h"
#include "../../Utils/utilities.h"
#include "ReadOffset.h"
#include <iomanip> 

BOOL ReadOffsetImp(DWORD pid, PVOID address, PVOID buffer, BYTE type, std::vector<uintptr_t> offsets) {
  Logger& logger = Logger::getInstance();

#ifdef DEBUG
  LOG_CALL("pid = %lu, address = %p, buffer = %p, type = %u, offsets = %p", pid, address, buffer, type, offsets);
#endif

  SIZE_T bytesRead = 0;
  ULONG bytesReadNt = 0;

  HANDLE processHandle = OpenProcess(PROCESS_VM_READ, FALSE, pid);

  if (processHandle == NULL) {
    LOG_ERROR("Failed to open handle to process.");
    return FALSE;
  }

  BOOL success = TRUE;
  uintptr_t pointer = (uintptr_t)address;

  // For 32-bit games, pointers are 4 bytes. Try to detect by checking if address is in 32-bit range
  // If base address is below 0x7FFFFFFF, assume 32-bit process
  BOOL is32BitProcess = ((uintptr_t)address < 0x7FFFFFFF);
  SIZE_T pointerSize = is32BitProcess ? 4 : sizeof(uintptr_t);
  
  LOG_INFO("ReadOffset: Starting from address %p (assuming %s-bit process, pointer size: %zu bytes)", 
           address, is32BitProcess ? "32" : "64", pointerSize);

  for (size_t i = 0; i < offsets.size(); ++i) {
    if (i < offsets.size() - 1) {
      uintptr_t readAddress = pointer + offsets[i];
      LOG_INFO("ReadOffset: Reading pointer from address %p (base + offset 0x%llX)", (PVOID)readAddress, offsets[i]);
      if (type & kReadProcessMemory) {
        uintptr_t readValue = 0;
        BOOL readSuccess = RPM(processHandle, (LPCVOID)readAddress, (LPVOID)&readValue, pointerSize, &bytesRead);
        if (!readSuccess || bytesRead != pointerSize) {
          LOG_ERROR("ReadOffset: Failed to read pointer at step %zu. GetLastError: %lu", i, GetLastError());
          success = FALSE;
          break;
        }
        // For 32-bit, we read into the lower 32 bits
        if (is32BitProcess) {
          pointer = (uintptr_t)(DWORD)readValue; // Cast to DWORD first to ensure 32-bit
        } else {
          pointer = readValue;
        }
        LOG_INFO("ReadOffset: Read pointer value: %p", (PVOID)pointer);
      }
      else if (type & kNtReadVirtualMemory) {
        uintptr_t readValue = 0;
        BOOL readSuccess = NTRVM(processHandle, (PVOID)readAddress, (LPVOID)&readValue, (ULONG)pointerSize, &bytesReadNt);
        if (!readSuccess || bytesReadNt != pointerSize) {
          LOG_ERROR("ReadOffset: Failed to read pointer at step %zu", i);
          success = FALSE;
          break;
        }
        if (is32BitProcess) {
          pointer = (uintptr_t)(DWORD)readValue;
        } else {
          pointer = readValue;
        }
      }
    }
    else {
      pointer += offsets[i];
      LOG_INFO("ReadOffset: Adding final offset 0x%llX, final address: %p", offsets[i], (PVOID)pointer);
    }
  }

  if (success) {
    *(uintptr_t*)buffer = pointer;
    LOG_INFO("ReadOffset: Successfully calculated address: %p", (PVOID)pointer);
  } else {
    LOG_ERROR("ReadOffset: Failed to read pointer chain");
  }

  CloseHandle(processHandle);
  return success;
}
