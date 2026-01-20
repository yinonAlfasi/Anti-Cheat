#include "./Base/cheatmanager.h"
#include "./Utils/implementation_imports.h"
#include "./Utils/logger.h"
#include "./Utils/pipeclient.h"
#include "./Utils/process.h"
#include "./Utils/debug.h"
#include "./Utils/utilities.h"
#include "./Utils/loadconfig.h"
#include "./Base/variable.h"
#include <cstdint>

static bool g_running = true;

BOOL WINAPI ConsoleCtrlHandler(DWORD dwCtrlType) {
  if (dwCtrlType == CTRL_C_EVENT || dwCtrlType == CTRL_BREAK_EVENT) {
    g_running = false;
    return TRUE;
  }
  return FALSE;
}

int main(int argc, char** argv) {
  std::string config_name = "config.yaml";

  if (argc >= 2) {
    config_name = argv[1];
  }

  ////// SETUP START
  YAML::Node config = InitializeConfig(config_name);
  // extract startup info
  ProcessStartupInfo psi = GetProcessStartupInfo(config);
  // LogTypeInfo lti = GetLogSettings(config);

  Logger& logger = Logger::getInstance();
  Process* process = new Process(psi.name, psi.args, psi.working_directory);
  
  // Check if process was created successfully
  if (process->GetPid() == 0) {
    LOG_ERROR("Failed to start process. Please check the path and arguments in config.yaml");
    std::cout << "Press any key to exit..." << std::endl;
    getchar();
    return 1;
  }
  
  CheatManager* cheatManager = new CheatManager(process);

  Sleep(1000); // no callback for process creation? :(

  LPVOID base_address_p = reinterpret_cast<LPVOID>(
    utilities::GetModuleBaseAddress(process->GetPid(),
    utilities::GetExecutableName(process->GetPath()).c_str())
  );

  Variable::NewVariable<LPVOID>("base_address", base_address_p);
  if (base_address_p == nullptr || base_address_p == 0) {
    LOG_ERROR("Base address is NULL or 0! The module might not be loaded yet.");
    LOG_ERROR("Wait a bit longer for the game to load, or check if the executable name is correct.");
  } else {
    LOG_INFO("Base address: %p", base_address_p);
  }
  ////// SETUP END
  
  std::vector<Module*> modules = GetModules(config);

  // First pass: Run read modules to initialize pointers
  for (Module* module : modules) {
    if (module != nullptr) {
      std::string moduleName = module->GetName();
      if (moduleName == "Read Memory Offset" || moduleName == "Read Memory") {
        LOG_INFO("Executing module: %s", moduleName.c_str());
        cheatManager->execute(module);
      }
    }
  }

  // Check if health_pointer was set correctly and validate it
  PVOID healthPtrValue = nullptr;
  bool isValidAddress = false;
  try {
    Variable* healthPtr = Variable::GetVariable<PVOID>("health_pointer");
    healthPtrValue = healthPtr->as<PVOID>();
    LOG_INFO("Health pointer address: %p", healthPtrValue);
    
    // Validate the address - it should be a reasonable pointer value (not garbage)
    uintptr_t addrValue = (uintptr_t)healthPtrValue;
    if (healthPtrValue != nullptr && 
        addrValue >= 0x10000 && 
        addrValue < 0x7FFFFFFFFFFF) {
      isValidAddress = true;
      LOG_INFO("Health pointer address looks valid");
    } else {
      LOG_ERROR("Health pointer address is invalid! Value: %p (looks like garbage)", healthPtrValue);
      LOG_ERROR("This usually means ReadOffset failed to read the pointer chain correctly.");
      LOG_ERROR("Please check if the offsets in config.yaml are correct for this game version.");
    }
  } catch (...) {
    LOG_ERROR("Failed to get health_pointer variable");
  }

  if (!isValidAddress) {
    LOG_ERROR("Cannot continue with write operations - invalid pointer address.");
    std::cout << "Press any key to exit..." << std::endl;
    getchar();
    return 1;
  }

  // Set up Ctrl+C handler
  SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);
  
  // Second pass: Run write modules continuously
  LOG_INFO("Starting continuous write loop. Press Ctrl+C to stop.");
  while (g_running) {
    // Check if target process is still running
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, process->GetPid());
    if (hProcess == NULL) {
      LOG_INFO("Target process has exited. Stopping.");
      break;
    }
    DWORD exitCode;
    if (GetExitCodeProcess(hProcess, &exitCode) && exitCode != STILL_ACTIVE) {
      CloseHandle(hProcess);
      LOG_INFO("Target process has exited. Stopping.");
      break;
    }
    CloseHandle(hProcess);

    // Run write modules
    for (Module* module : modules) {
      if (module != nullptr && g_running) {
        std::string moduleName = module->GetName();
        if (moduleName == "Write Memory") {
          cheatManager->execute(module);
        }
      }
    }
    
    Sleep(50); // 50ms delay - write 20 times per second
  }

  LOG_INFO("Stopped.");
}
